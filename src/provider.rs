//! The Cloud Files callbacks, answered from the SFTP session.
//!
//! Read-only: listing and hydration come from the server; deletes and renames are refused.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Instant,
};

use cloud_filter::{
    error::{CResult, CloudErrorKind},
    filter::{Request, StateWatchEvent, SyncFilter, info, ticket},
    metadata::Metadata,
    placeholder::{OpenOptions, PinState, Placeholder, UpdateOptions},
    placeholder_create_info::PlaceholderCreateInfo,
    utility::{FileTime, WriteAt},
};

use crate::{
    identity::Identity,
    names,
    sftp::{self, FileType, Sftp},
    transport::Session,
};

/// Transfers must be 4 KiB multiples unless they end at end of file.
const PAGE: u64 = 4096;
/// Data handed to Windows per transfer; each one also resets the platform's 60 s timeout.
const TRANSFER: usize = 1 << 20;
/// READ requests kept in flight while hydrating.
const INFLIGHT: usize = 16;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

pub struct Provider {
    session: Session,
    remote_root: Vec<u8>,
    pins: PinQueue,
}

impl Provider {
    pub fn new(session: Session, remote_root: Vec<u8>) -> Self {
        Provider {
            session,
            remote_root,
            pins: PinQueue::start(),
        }
    }

    pub fn sftp(&self) -> &Sftp {
        &self.session.sftp
    }

    fn remote_path(&self, identity: &Identity) -> Vec<u8> {
        let mut path = self.remote_root.clone();
        if !identity.path.is_empty() {
            if !path.ends_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(&identity.path);
        }
        path
    }

    /// The placeholder's identity; the mount root itself has none.
    fn identity(request: &Request) -> CResult<Identity> {
        if request.file_blob().is_empty() {
            return Ok(Identity::root());
        }
        Identity::decode(request.file_blob()).ok_or_else(|| {
            log!(
                "!! {} has an identity this version does not understand",
                request.path().display()
            );
            CloudErrorKind::InvalidRequest
        })
    }

    fn placeholder(
        &self,
        dir: &Identity,
        entry: &sftp::DirEntry,
        name: &str,
    ) -> Option<PlaceholderCreateInfo> {
        let attrs = &entry.attrs;
        let mtime = attrs.mtime.unwrap_or(0) as u64;
        let (metadata, size) = match attrs.file_type() {
            FileType::Dir => (Metadata::directory(), 0),
            _ => (
                Metadata::file().size(attrs.size.unwrap_or(0)),
                attrs.size.unwrap_or(0),
            ),
        };
        let time = |secs: u64| FileTime::from_unix_time(secs as i64).unwrap_or_default();
        let mut metadata = metadata
            .created(time(mtime))
            .written(time(mtime))
            .changed(time(mtime))
            .accessed(time(attrs.atime.map_or(mtime, |t| t as u64)));
        if name.starts_with('.') {
            metadata = metadata.attributes(FILE_ATTRIBUTE_HIDDEN);
        }
        let identity = dir.child(&entry.name, size, mtime);
        identity.attach(
            PlaceholderCreateInfo::new(name)
                .metadata(metadata)
                .mark_in_sync(),
        )
    }
}

impl SyncFilter for Provider {
    fn fetch_placeholders(
        &self,
        request: Request,
        ticket: ticket::FetchPlaceholders,
        _info: info::FetchPlaceholders,
    ) -> CResult<()> {
        let started = Instant::now();
        let dir = Self::identity(&request)?;
        let remote = self.remote_path(&dir);
        let mut entries = self.sftp().read_dir(&remote).map_err(|e| {
            log!("!! listing {}: {e}", show(&remote));
            cloud_error(&e)
        })?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        let local_dir = request.path();
        let mut seen = HashSet::new();
        let mut skipped = 0;
        let mut placeholders = Vec::with_capacity(entries.len());
        for entry in &entries {
            let skip = |why: &dyn std::fmt::Display| {
                log!("   skipping {}/{}: {why}", show(&remote), show(&entry.name));
            };
            let name = match names::windows_name(&entry.name) {
                Ok(name) => name,
                Err(why) => {
                    skip(&why);
                    skipped += 1;
                    continue;
                }
            };
            match entry.attrs.file_type() {
                FileType::File | FileType::Dir => {}
                FileType::Symlink => {
                    skip(&"symlinks are not supported yet");
                    skipped += 1;
                    continue;
                }
                FileType::Other | FileType::Unknown => {
                    skip(&"not a regular file or directory");
                    skipped += 1;
                    continue;
                }
            }
            // Windows names are case-insensitive: the first of `README` and `readme` wins.
            if !seen.insert(name.to_uppercase()) {
                skip(&"differs only in case from another entry");
                skipped += 1;
                continue;
            }
            if local_dir.join(name).exists() {
                continue;
            }
            match self.placeholder(&dir, entry, name) {
                Some(placeholder) => placeholders.push(placeholder),
                None => {
                    skip(&"path too long to store in a placeholder");
                    skipped += 1;
                }
            }
        }

        ticket
            .pass_with_placeholder(&mut placeholders)
            .map_err(|e| {
                log!("!! creating placeholders in {}: {e}", local_dir.display());
                CloudErrorKind::Unsuccessful
            })?;
        let failed: Vec<_> = placeholders
            .iter()
            .filter_map(|p| p.result().err())
            .collect();
        log!(
            "listed {}: {} placeholders, {skipped} skipped, {} failed, {:?} (for {})",
            show(&remote),
            placeholders.len(),
            failed.len(),
            started.elapsed(),
            process(&request)
        );
        for e in failed.iter().take(3) {
            log!("!! placeholder failed: {e}");
        }
        Ok(())
    }

    fn fetch_data(
        &self,
        request: Request,
        ticket: ticket::FetchData,
        info: info::FetchData,
    ) -> CResult<()> {
        let started = Instant::now();
        let identity = Self::identity(&request)?;
        let remote = self.remote_path(&identity);
        let size = request.file_size();
        let required = info.required_file_range();
        let start = required.start / PAGE * PAGE;
        let end = required.end.div_ceil(PAGE).saturating_mul(PAGE).min(size);

        let sftp = self.sftp();
        let handle = sftp.open_read(&remote).map_err(|e| {
            if e.is_not_found() {
                log!("!! {} is gone from the server", show(&remote));
            } else {
                log!("!! opening {}: {e}", show(&remote));
            }
            cloud_error(&e)
        })?;
        let mut buf = Vec::with_capacity(TRANSFER + sftp.read_len() as usize);
        let mut position = start;
        let transfer = |data: &[u8], position: u64| -> sftp::Result<()> {
            ticket.write_at(data, position).map_err(|e| {
                // Cancelled or timed out: stop reading.
                sftp::Error::Io(std::io::Error::other(format!(
                    "transfer at {position}: {e}"
                )))
            })?;
            _ = ticket.report_progress(end - start, position + data.len() as u64 - start);
            Ok(())
        };
        let read = sftp
            .read_range(&handle, start..end, INFLIGHT, |_, data| {
                buf.extend_from_slice(data);
                if buf.len() >= TRANSFER {
                    let n = buf.len() / PAGE as usize * PAGE as usize;
                    transfer(&buf[..n], position)?;
                    position += n as u64;
                    buf.drain(..n);
                }
                Ok(())
            })
            .and_then(|_| {
                if buf.is_empty() {
                    Ok(())
                } else {
                    transfer(&buf, position)
                }
            });
        _ = sftp.close(handle);

        if let Err(e) = read {
            log!("!! reading {} {start}..{end}: {e}", show(&remote));
            return Err(cloud_error(&e));
        }
        let secs = started.elapsed().as_secs_f64();
        log!(
            "fetched {} {start}..{end} ({:.1} MiB/s, for {})",
            show(&remote),
            (end - start) as f64 / secs.max(1e-9) / (1 << 20) as f64,
            process(&request)
        );
        Ok(())
    }

    fn cancel_fetch_data(&self, request: Request, info: info::CancelFetchData) {
        log!(
            "cancelled fetch of {} {:?} (timeout: {})",
            request.path().display(),
            info.file_range(),
            info.timeout()
        );
    }

    fn dehydrate(
        &self,
        _request: Request,
        ticket: ticket::Dehydrate,
        _info: info::Dehydrate,
    ) -> CResult<()> {
        ticket.pass().map_err(|_| CloudErrorKind::Unsuccessful)
    }

    fn delete(&self, request: Request, ticket: ticket::Delete, info: info::Delete) -> CResult<()> {
        if info.is_undelete() {
            return ticket.pass().map_err(|_| CloudErrorKind::Unsuccessful);
        }
        log!(
            "refused delete of {} (read-only mount)",
            request.path().display()
        );
        Err(CloudErrorKind::AccessDenied)
    }

    fn rename(
        &self,
        request: Request,
        _ticket: ticket::Rename,
        _info: info::Rename,
    ) -> CResult<()> {
        log!(
            "refused rename of {} (read-only mount)",
            request.path().display()
        );
        Err(CloudErrorKind::AccessDenied)
    }

    fn state_changed(&self, event: StateWatchEvent) {
        match event {
            StateWatchEvent::Changed(paths) => paths.into_iter().for_each(|p| self.pins.push(p)),
            StateWatchEvent::Stopped(e) => {
                log!("!! attribute watcher stopped, pin changes are no longer seen: {e}")
            }
        }
    }
}

/// Pin changes, handled one at a time off the callback threads. Windows reports each change
/// two or three times, and dehydrating the same file concurrently fails, so repeats of a path
/// still waiting in the queue are dropped.
struct PinQueue {
    tx: mpsc::Sender<PathBuf>,
    queued: Arc<Mutex<HashSet<PathBuf>>>,
}

impl PinQueue {
    fn start() -> Self {
        let (tx, rx) = mpsc::channel::<PathBuf>();
        let queued = Arc::new(Mutex::new(HashSet::new()));
        let worker_queued = queued.clone();
        thread::Builder::new()
            .name("pins".into())
            .spawn(move || {
                for path in rx {
                    worker_queued.lock().unwrap().remove(&path);
                    apply_pin_state(&path);
                }
            })
            .expect("spawning the pin worker");
        PinQueue { tx, queued }
    }

    fn push(&self, path: PathBuf) {
        if self.queued.lock().unwrap().insert(path.clone()) {
            _ = self.tx.send(path);
        }
    }
}

/// "Always keep on this device" sets Pinned and "Free up space" sets Unpinned; acting on
/// them is the provider's job.
fn apply_pin_state(path: &Path) {
    let Some(pin) = Placeholder::open(path)
        .ok()
        .and_then(|p| p.info().ok().flatten())
        .map(|i| i.pin_state())
    else {
        return; // not a placeholder, or gone
    };
    match pin {
        PinState::Pinned if path.is_dir() => hydrate_tree(path),
        PinState::Pinned => {
            if let Err(e) = Placeholder::open(path).and_then(|mut p| p.hydrate(..)) {
                log!("!! keeping {} on this device: {e}", path.display());
            }
        }
        // For a folder, Windows marks the children too and they arrive as their own events.
        PinState::Unpinned if path.is_file() => {
            let result = OpenOptions::new()
                .write_access()
                .exclusive()
                .open(path)
                .and_then(|mut p| {
                    p.update(UpdateOptions::default().dehydrate().mark_in_sync(), None)
                        .map(|_| ())
                });
            match result {
                Ok(()) => log!("freed up {}", path.display()),
                Err(e) => log!("!! freeing up {}: {e}", path.display()),
            }
        }
        _ => {}
    }
}

/// Lists (and so populates) a pinned folder and hydrates everything in it.
fn hydrate_tree(dir: &Path) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return log!("!! keeping {} on this device: {e}", dir.display()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            hydrate_tree(&path);
        } else if let Err(e) = Placeholder::open(&path).and_then(|mut p| p.hydrate(..)) {
            log!("!! keeping {} on this device: {e}", path.display());
        }
    }
}

fn cloud_error(e: &sftp::Error) -> CloudErrorKind {
    match e {
        sftp::Error::Disconnected(_) | sftp::Error::Io(_) => CloudErrorKind::NetworkUnavailable,
        e if e.is_permission_denied() => CloudErrorKind::AccessDenied,
        _ => CloudErrorKind::Unsuccessful,
    }
}

fn process(request: &Request) -> String {
    request
        .try_process()
        .and_then(|p| p.path())
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "unknown process".into())
}

fn show(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
