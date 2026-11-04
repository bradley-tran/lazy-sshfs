//! The Cloud Files callbacks, answered from the SFTP session.
//!
//! Listing and hydration come from the server; writable mounts journal local mutations.

mod refresh;
mod thumbnails;

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use anyhow::Context;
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
    sftp::{self, Attrs, FileType, Sftp},
    transport::{Link, Session},
    writeback::{Writeback, local},
};

/// Transfers must be 4 KiB multiples unless they end at end of file.
const PAGE: u64 = 4096;
/// Data handed to Windows per transfer; each one also resets the platform's 60 s timeout.
const TRANSFER: usize = 1 << 20;
/// READ requests kept in flight while hydrating.
const INFLIGHT: usize = 16;
/// Symlinked folders followed along one path. Beyond this a link is assumed to loop
/// (`a/self -> .`), so recursive search or pinning can't run forever.
const MAX_LINK_DEPTH: u8 = 4;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

pub struct Provider {
    link: Link,
    pub(crate) remote_root: Vec<u8>,
    local_root: PathBuf,
    worker: Worker,
    pub(crate) writeback: Option<Arc<Writeback>>,
}

impl Provider {
    pub(crate) fn follow_pin(&self, path: &Path) {
        self.worker.push(Task::Pin(path.to_path_buf()));
    }
    pub fn new(
        link: Link,
        remote_root: Vec<u8>,
        local_root: PathBuf,
        writeback: Option<Arc<Writeback>>,
    ) -> Self {
        Provider {
            link,
            remote_root,
            local_root,
            worker: Worker::start(writeback.clone()),
            writeback,
        }
    }

    pub fn link(&self) -> &Link {
        &self.link
    }

    /// The live session, or a quick failure while it is down; the main loop reconnects.
    fn session(&self) -> CResult<Arc<Session>> {
        self.link
            .session()
            .ok_or(CloudErrorKind::NetworkUnavailable)
    }

    fn remote_path(&self, identity: &Identity) -> Vec<u8> {
        join(&self.remote_root, &identity.path)
    }

    /// The placeholder's identity; the mount root itself has none.
    fn identity(&self, request: &Request) -> CResult<Identity> {
        if request.file_blob().is_empty() {
            return Ok(Identity::root());
        }
        let identity = Identity::decode(request.file_blob()).ok_or_else(|| {
            log!(
                "!! {} has an identity this version does not understand",
                request.path().display()
            );
            CloudErrorKind::InvalidRequest
        })?;
        Ok(self
            .writeback
            .as_ref()
            .map_or(identity.clone(), |w| w.resolve(request.file_id(), identity)))
    }

    /// What the remote folder holds, as Explorer will show it: symlinks resolved, special files
    /// left out, names made representable and unique. Also returns how many were left out.
    fn remote_children(
        &self,
        sftp: &Sftp,
        dir: &Identity,
        log_names: bool,
    ) -> sftp::Result<(Vec<Child>, usize)> {
        let remote = self.remote_path(dir);
        let mut entries = sftp.read_dir(&remote)?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        // Symlinks show as what they point to; look all the targets up at once.
        let links: Vec<_> = entries
            .iter()
            .filter(|e| e.attrs.file_type() == FileType::Symlink)
            .map(|e| join(&remote, &e.name))
            .collect();
        let mut targets = sftp.stat_many(&links).into_iter();

        let mut skipped = 0;
        let mut shown = Vec::with_capacity(entries.len());
        for entry in &entries {
            let mut skip = |why: &dyn std::fmt::Display| {
                if log_names {
                    log!("   skipping {}: {why}", show(&join(&remote, &entry.name)));
                }
                skipped += 1;
            };
            let (attrs, via_link) = match entry.attrs.file_type() {
                FileType::File | FileType::Dir => (entry.attrs.clone(), false),
                FileType::Symlink => match targets.next().expect("one STAT per symlink") {
                    Ok(target) => (target, true),
                    Err(e) => {
                        skip(&format_args!("broken symlink ({e})"));
                        continue;
                    }
                },
                FileType::Other | FileType::Unknown => {
                    skip(&"not a regular file or directory");
                    continue;
                }
            };
            let is_dir = attrs.file_type() == FileType::Dir;
            match attrs.file_type() {
                FileType::Dir if via_link && dir.links >= MAX_LINK_DEPTH => {
                    skip(&"too many symlinked folders deep, probably a loop");
                    continue;
                }
                FileType::File | FileType::Dir => {}
                _ => {
                    skip(&"symlink to something that is not a file or directory");
                    continue;
                }
            }
            let size = if is_dir { 0 } else { attrs.size.unwrap_or(0) };
            let identity = dir.child(&entry.name, size, mtime(&attrs), is_dir && via_link);
            if identity.encode().is_none() {
                skip(&"path too long to store");
                continue;
            }
            shown.push((&entry.name, attrs, identity, via_link || dir.links > 0));
        }

        let names = names::unique(
            &shown
                .iter()
                .map(|(name, ..)| names::windows_name(name))
                .collect::<Vec<_>>(),
        );
        let children = shown
            .into_iter()
            .zip(names)
            .map(|((remote_name, attrs, identity, linked), name)| {
                if log_names && *String::from_utf8_lossy(remote_name) != *name {
                    log!("   showing {} as {name}", show(&join(&remote, remote_name)));
                }
                Child {
                    name,
                    attrs,
                    identity,
                    linked,
                }
            })
            .collect();
        Ok((children, skipped))
    }
}

/// One entry of a remote folder, as shown locally.
pub(crate) struct Child {
    /// The name in Explorer.
    pub(crate) name: String,
    /// The entry's attributes, or its target's for a symlink.
    pub(crate) attrs: Attrs,
    pub(crate) identity: Identity,
    pub(crate) linked: bool,
}

impl Child {
    pub(crate) fn is_dir(&self) -> bool {
        self.attrs.file_type() == FileType::Dir
    }

    fn placeholder(&self) -> Option<PlaceholderCreateInfo> {
        placeholder(&self.name, &self.attrs, &self.identity)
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
        let session = self.session()?;
        let dir = self.identity(&request)?;
        let remote = self.remote_path(&dir);
        let (children, skipped) = self
            .remote_children(&session.sftp, &dir, true)
            .map_err(|e| {
                log!("!! listing {}: {e}", show(&remote));
                cloud_error(&e)
            })?;

        let local_dir = request.path();
        let mut placeholders: Vec<_> = children
            .iter()
            .filter(|child| !local_dir.join(&child.name).exists())
            .filter_map(Child::placeholder)
            .collect();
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
        if let Some(w) = &self.writeback
            && let Err(e) = w.listed(&local_dir, &children)
        {
            log!("!! cataloguing placeholders: {e:#}");
            w.error(&format!("cataloguing placeholders: {e:#}"));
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
        let session = self.session()?;
        let sftp = &session.sftp;
        let identity = self.identity(&request)?;
        let remote = self.remote_path(&identity);

        // Serving a file that changed since its placeholder was made would mix old and new
        // content, or not match the size Windows expects. Refuse, and fix the placeholder so
        // the next open gets the new version.
        let attrs = sftp.stat(&remote).map_err(|e| {
            if e.is_not_found() {
                log!("{} is gone from the server; removing it", show(&remote));
                if !self.is_dirty(&request.path()) {
                    self.worker.push(Task::Remove(request.path()));
                }
            } else {
                log!("!! stat {}: {e}", show(&remote));
            }
            cloud_error(&e)
        })?;
        let now = (attrs.size.unwrap_or(0), mtime(&attrs));
        if now != (identity.size, identity.mtime) {
            if self.is_dirty(&request.path()) {
                return Err(CloudErrorKind::Unsuccessful);
            }
            log!(
                "{} changed on the server ({} -> {} bytes); refreshing it, open it again",
                show(&remote),
                identity.size,
                now.0
            );
            self.worker.push(Task::Refresh {
                path: request.path(),
                identity: Identity {
                    size: now.0,
                    mtime: now.1,
                    ..identity
                },
                attrs,
            });
            return Err(CloudErrorKind::Unsuccessful);
        }

        let size = request.file_size();
        let required = info.required_file_range();
        let start = required.start / PAGE * PAGE;
        let end = required.end.div_ceil(PAGE).saturating_mul(PAGE).min(size);
        let handle = sftp.open_read(&remote).map_err(|e| {
            log!("!! opening {}: {e}", show(&remote));
            cloud_error(&e)
        })?;
        let mut buf = Vec::with_capacity(TRANSFER + sftp.read_len() as usize);
        let mut position = start;
        let mut hash = blake3::Hasher::new();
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
                hash.update(data);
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
        if start == 0 && end == size && self.writeback.is_some() {
            // TRANSFER_DATA can release the application before this callback returns.
            // Keep durable bookkeeping off the completion path and let Windows finish
            // updating the placeholder's hydration attributes promptly.
            self.worker.push(Task::Hydrated {
                path: request.path(),
                fid: request.file_id(),
                identity: identity.clone(),
                digest: hash.finalize().to_hex().to_string(),
            });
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
        request: Request,
        ticket: ticket::Dehydrate,
        _info: info::Dehydrate,
    ) -> CResult<()> {
        if self.is_dirty(&request.path()) {
            return Err(CloudErrorKind::AccessDenied);
        }
        ticket.pass().map_err(|_| CloudErrorKind::Unsuccessful)
    }

    fn delete(&self, request: Request, ticket: ticket::Delete, info: info::Delete) -> CResult<()> {
        // Undeletes, and our own removal of files gone from the server, go through.
        let ours = request.try_process().map(|p| p.id()) == Some(std::process::id());
        if info.is_undelete() || ours {
            return ticket.pass().map_err(|_| CloudErrorKind::Unsuccessful);
        }
        if let Some(w) = &self.writeback {
            let id = w
                .prepare(self, &request.path(), None, info.is_directory())
                .map_err(|e| {
                    log!("!! delete: {e:#}");
                    CloudErrorKind::AccessDenied
                })?;
            return ticket.pass().map_err(|_| {
                w.cancel_intent(id);
                CloudErrorKind::Unsuccessful
            });
        }
        log!(
            "refused delete of {} (read-only mount)",
            request.path().display()
        );
        Err(CloudErrorKind::AccessDenied)
    }

    fn rename(&self, request: Request, ticket: ticket::Rename, info: info::Rename) -> CResult<()> {
        if request.try_process().map(|p| p.id()) == Some(std::process::id()) {
            return ticket.pass().map_err(|_| CloudErrorKind::Unsuccessful);
        }
        if let Some(w) = &self.writeback {
            if !info.source_in_scope() || !info.target_in_scope() {
                return Err(CloudErrorKind::AccessDenied);
            }
            let id = w
                .prepare(
                    self,
                    &request.path(),
                    Some(&info.target_path()),
                    info.is_directory(),
                )
                .map_err(|e| {
                    log!("!! rename: {e:#}");
                    CloudErrorKind::AccessDenied
                })?;
            return ticket.pass().map_err(|_| {
                w.cancel_intent(id);
                CloudErrorKind::Unsuccessful
            });
        }
        log!(
            "refused rename of {} (read-only mount)",
            request.path().display()
        );
        Err(CloudErrorKind::AccessDenied)
    }

    fn state_changed(&self, event: StateWatchEvent) {
        match event {
            StateWatchEvent::Changed(paths) => paths
                .into_iter()
                .for_each(|p| self.worker.push(Task::Pin(p))),
            StateWatchEvent::Stopped(e) => {
                log!("!! attribute watcher stopped, pin changes are no longer seen: {e}")
            }
        }
    }

    fn closed(&self, _request: Request, _info: info::Closed) {
        if let Some(w) = &self.writeback {
            w.wake();
        }
    }
    fn deleted(&self, request: Request, _info: info::Deleted) {
        if let Some(w) = &self.writeback {
            w.completed(&request.path(), None, true);
        }
    }
    fn renamed(&self, request: Request, info: info::Renamed) {
        if let Some(w) = &self.writeback {
            w.completed(&request.path(), Some(&info.source_path()), false);
        }
    }
}

impl Provider {
    fn is_dirty(&self, path: &Path) -> bool {
        // CfOpenFileWithOplock on the file currently awaiting FETCH_DATA can deadlock
        // its hydration. Callback checks use the catalog; workers recheck the disk.
        self.writeback
            .as_ref()
            .is_some_and(|w| w.pending_path(path))
    }
}

pub(crate) fn placeholder(
    name: &str,
    attrs: &Attrs,
    identity: &Identity,
) -> Option<PlaceholderCreateInfo> {
    let info = PlaceholderCreateInfo::new(name)
        .metadata(metadata(attrs, name.starts_with('.')))
        .mark_in_sync();
    identity.attach(info)
}

fn metadata(attrs: &Attrs, hidden: bool) -> Metadata {
    let mtime = mtime(attrs);
    let time = |secs: u64| FileTime::from_unix_time(secs as i64).unwrap_or_default();
    let metadata = match attrs.file_type() {
        FileType::Dir => Metadata::directory(),
        _ => Metadata::file().size(attrs.size.unwrap_or(0)),
    }
    .created(time(mtime))
    .written(time(mtime))
    .changed(time(mtime))
    .accessed(time(attrs.atime.map_or(mtime, |t| t as u64)));
    if hidden {
        metadata.attributes(FILE_ATTRIBUTE_HIDDEN)
    } else {
        metadata
    }
}

fn mtime(attrs: &Attrs) -> u64 {
    attrs.mtime.unwrap_or(0) as u64
}

/// Work that must not run on a callback thread, done one task at a time.
enum Task {
    Hydrated {
        path: PathBuf,
        fid: i64,
        identity: Identity,
        digest: String,
    },
    /// A placeholder's attributes changed; act on its pin state.
    Pin(PathBuf),
    /// The file changed on the server: give the placeholder the new size and identity, and
    /// drop the stale data.
    Refresh {
        path: PathBuf,
        identity: Identity,
        attrs: Attrs,
    },
    /// The file is gone from the server.
    Remove(PathBuf),
}

impl Task {
    /// Tasks with the same key do the same work.
    fn key(&self) -> (u8, PathBuf) {
        match self {
            Task::Hydrated { path, .. } => (3, path.clone()),
            Task::Pin(path) => (0, path.clone()),
            Task::Refresh { path, .. } => (1, path.clone()),
            Task::Remove(path) => (2, path.clone()),
        }
    }
}

/// Windows reports each pin change two or three times, and a file that changed on the server
/// fails every open until it is refreshed, so a task whose twin is still waiting in the queue
/// is dropped.
struct Worker {
    tx: mpsc::Sender<Task>,
    queued: Arc<Mutex<HashSet<(u8, PathBuf)>>>,
}

impl Worker {
    fn start(writeback: Option<Arc<Writeback>>) -> Self {
        let (tx, rx) = mpsc::channel::<Task>();
        let queued = Arc::new(Mutex::new(HashSet::new()));
        let worker_queued = queued.clone();
        thread::Builder::new()
            .name("placeholders".into())
            .spawn(move || {
                for task in rx {
                    let key = task.key();
                    if let Task::Hydrated {
                        fid,
                        identity,
                        digest,
                        ..
                    } = &task
                    {
                        if let Some(w) = &writeback {
                            w.hydrated(*fid, identity, digest.clone());
                        }
                        worker_queued.lock().unwrap().remove(&key);
                        continue;
                    }
                    let path = match &task {
                        Task::Hydrated { path, .. } => path,
                        Task::Pin(p) | Task::Remove(p) | Task::Refresh { path: p, .. } => p,
                    };
                    let _gate = if matches!(&task, Task::Pin(_)) {
                        None
                    } else {
                        writeback.as_ref().map(|w| w.gate.lock().unwrap())
                    };
                    if !matches!(&task, Task::Pin(_))
                        && (local::dirty(path)
                            || writeback.as_ref().is_some_and(|w| w.pending_path(path)))
                    {
                        worker_queued.lock().unwrap().remove(&key);
                        continue;
                    }
                    if matches!(&task, Task::Pin(_))
                        && writeback.as_ref().is_some_and(|w| w.pending_path(path))
                    {
                        worker_queued.lock().unwrap().remove(&key);
                        continue;
                    }
                    match task {
                        Task::Hydrated { .. } => {
                            unreachable!("hash records are handled before filesystem tasks")
                        }
                        // Forget pins before acting: a change made meanwhile must be seen.
                        Task::Pin(path) => {
                            worker_queued.lock().unwrap().remove(&key);
                            apply_pin_state(&path);
                        }
                        // Forget the rest after: repeats while it runs are the same work.
                        Task::Refresh {
                            path,
                            identity,
                            attrs,
                        } => {
                            if refresh(&path, &identity, &attrs) {
                                if let Some(w) = &writeback
                                    && let Err(e) = w.refreshed(&path, &identity, &attrs)
                                {
                                    log!("!! recording refreshed placeholder: {e:#}");
                                }
                                apply_pin_state(&path);
                            }
                        }
                        Task::Remove(path) => {
                            remove(&path);
                            if !path.exists()
                                && let Some(w) = &writeback
                                && let Err(e) = w.forget(&path)
                            {
                                log!("!! forgetting removed placeholder: {e:#}");
                            }
                        }
                    }
                    worker_queued.lock().unwrap().remove(&key);
                }
            })
            .expect("spawning the placeholder worker");
        Worker { tx, queued }
    }

    fn push(&self, task: Task) {
        if self.queued.lock().unwrap().insert(task.key()) {
            _ = self.tx.send(task);
        }
    }
}

/// "Always keep on this device" sets Pinned and "Free up space" sets Unpinned; acting on
/// them is the provider's job.
fn apply_pin_state(path: &Path) {
    if local::dirty(path) {
        return;
    }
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
                    if p.info()?
                        .is_some_and(|i| !i.is_in_sync() || i.modified_data_size() > 0)
                    {
                        return Err(windows::core::Error::from_hresult(
                            windows::Win32::Foundation::ERROR_CLOUD_FILE_NOT_IN_SYNC.to_hresult(),
                        ));
                    }
                    p.update(
                        UpdateOptions::default()
                            .update_if_in_sync()
                            .dehydrate()
                            .mark_in_sync(),
                        None,
                    )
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

/// Lists (and so populates) a pinned folder and hydrates everything in it. Symlink loops end
/// at [MAX_LINK_DEPTH], where listing stops showing deeper links.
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

fn refresh(path: &Path, identity: &Identity, attrs: &Attrs) -> bool {
    retry("refreshing", path, || {
        update_placeholder(path, identity, attrs)
    })
}

/// Gives a file placeholder new metadata and identity and drops its data, so the next read
/// fetches the current version.
fn update_placeholder(path: &Path, identity: &Identity, attrs: &Attrs) -> anyhow::Result<()> {
    let blob = identity.encode().context("path too long to store")?;
    let hidden = path
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with('.'));
    // Like freeing up space, this needs an exclusive handle; with a shared one the update
    // fails with "the handle is invalid".
    let mut opened = OpenOptions::new().write_access().exclusive().open(path)?;
    anyhow::ensure!(
        opened
            .info()?
            .is_some_and(|i| i.is_in_sync() && i.modified_data_size() == 0),
        "local changes appeared before refresh; preserved"
    );
    opened.update(
        UpdateOptions::default()
            .update_if_in_sync()
            .metadata(metadata(attrs, hidden))
            .blob(&blob)
            .dehydrate()
            .mark_in_sync(),
        None,
    )?;
    Ok(())
}

fn remove(path: &Path) {
    retry("removing", path, || local::remove_clean(path));
}

/// Placeholder changes fail while an app still has the file open; try for a few seconds.
/// True if it worked.
fn retry(what: &str, path: &Path, mut f: impl FnMut() -> anyhow::Result<()>) -> bool {
    const ATTEMPTS: u32 = 5;
    for attempt in 1..=ATTEMPTS {
        match f() {
            Ok(()) => {
                log!("done {what} {}", path.display());
                return true;
            }
            Err(e) if attempt == ATTEMPTS => {
                log!("!! {what} {} failed: {e:#}", path.display());
            }
            Err(_) => thread::sleep(Duration::from_secs(2)),
        }
    }
    false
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

/// `dir/name`, or `dir` when `name` is empty.
pub(crate) fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = dir.to_vec();
    if !name.is_empty() {
        if !path.is_empty() && !path.ends_with(b"/") {
            path.push(b'/');
        }
        path.extend_from_slice(name);
    }
    path
}

fn show(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
