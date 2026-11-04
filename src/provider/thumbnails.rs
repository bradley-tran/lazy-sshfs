//! File contents for the thumbnail helper, read from the server without touching placeholders.
//!
//! Explorer's handler runs in another process (see src/bin/lazy-sshfs-thumbs), which decodes
//! untrusted images so this one never has to. Reading here reuses the authenticated session, and
//! means nothing is hydrated. Limits keep a folder of images from crowding out files being
//! opened, which share the SFTP session.

use std::{
    ffi::c_void,
    mem::{offset_of, size_of},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Component,
    sync::{
        Condvar,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context, bail};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::{
            CloudFilters::{
                CF_PLACEHOLDER_INFO_STANDARD, CF_PLACEHOLDER_MAX_FILE_IDENTITY_LENGTH,
                CF_PLACEHOLDER_STANDARD_INFO, CfGetPlaceholderInfo,
            },
            FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX},
        },
        System::Pipes::{
            CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
            PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
        },
    },
    core::HSTRING,
};

use super::*;
use crate::thumbs_protocol::{MAX_BYTES, MAX_READ, Pipe, Request, error_reply, ok_reply};

/// Thumbnails read at once. Others wait their turn, so opening a file stays responsive.
const MAX_ACTIVE: usize = 3;
/// How long one thumbnail may take, waiting for its turn included.
const DEADLINE: Duration = Duration::from_secs(20);
/// READ requests in flight per thumbnail: far fewer than hydration's.
const THUMBNAIL_INFLIGHT: usize = 4;
const PIPE_BUFFER: u32 = 64 * 1024;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_SHARE_ALL: u32 = 7;

/// Limits how many thumbnails are being read.
#[derive(Default)]
struct Slots {
    active: Mutex<usize>,
    freed: Condvar,
}

struct Slot<'a>(&'a Slots);

impl Slots {
    /// A turn, unless `stop` or the deadline comes first.
    fn acquire(&self, deadline: Instant, stop: &dyn Fn() -> bool) -> Option<Slot<'_>> {
        let mut active = self.active.lock().unwrap();
        while *active >= MAX_ACTIVE {
            if stop() || Instant::now() >= deadline {
                return None;
            }
            active = self
                .freed
                .wait_timeout(active, Duration::from_millis(100))
                .unwrap()
                .0;
        }
        *active += 1;
        Some(Slot(self))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *self.0.active.lock().unwrap() -= 1;
        self.0.freed.notify_one();
    }
}

/// What a read may fetch: within the file, one message, and the thumbnail's byte budget. `None`
/// once the budget is spent.
fn allowed_read(served: u64, size: u64, offset: u64, len: u32) -> Option<std::ops::Range<u64>> {
    let start = offset.min(size);
    let wanted = (len.min(MAX_READ) as u64).min(size - start);
    if wanted > 0 && served.saturating_add(wanted) > MAX_BYTES {
        return None;
    }
    Some(start..start + wanted)
}

/// Whether `path` is inside `root`, compared the way Windows compares names. `..` is refused
/// rather than resolved: nothing legitimate sends one.
fn is_under(root: &Path, path: &Path) -> bool {
    let name = |c: Component| c.as_os_str().to_string_lossy().to_lowercase();
    if path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    let mut path = path.components();
    let inside = root
        .components()
        .all(|part| path.next().is_some_and(|p| name(p) == name(part)));
    inside && path.next().is_some()
}

/// The file identity and id a placeholder holds. Asks for attributes only: this neither hydrates
/// nor, unlike `Placeholder::open`, takes an oplock that could deadlock a file being fetched.
fn read_placeholder(path: &Path) -> anyhow::Result<(i64, Identity)> {
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_ALL)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let bytes = size_of::<CF_PLACEHOLDER_STANDARD_INFO>()
        + CF_PLACEHOLDER_MAX_FILE_IDENTITY_LENGTH as usize;
    // u64s for the structure's alignment.
    let mut buffer = vec![0u64; bytes.div_ceil(size_of::<u64>())];
    let capacity = buffer.len() * size_of::<u64>();
    unsafe {
        CfGetPlaceholderInfo(
            HANDLE(file.as_raw_handle()),
            CF_PLACEHOLDER_INFO_STANDARD,
            buffer.as_mut_ptr() as *mut c_void,
            capacity as u32,
            None,
        )
    }
    .with_context(|| format!("{} is not a placeholder", path.display()))?;
    let (file_id, blob) = unsafe {
        let info = &*(buffer.as_ptr() as *const CF_PLACEHOLDER_STANDARD_INFO);
        let start = (buffer.as_ptr() as *const u8)
            .add(offset_of!(CF_PLACEHOLDER_STANDARD_INFO, FileIdentity));
        let len = (info.FileIdentityLength as usize)
            .min(CF_PLACEHOLDER_MAX_FILE_IDENTITY_LENGTH as usize);
        (info.FileId, std::slice::from_raw_parts(start, len))
    };
    let identity = Identity::decode(blob)
        .with_context(|| format!("{} has an unknown identity", path.display()))?;
    Ok((file_id, identity))
}

/// A pipe instance only this user can open. `first` fails if someone else already holds the name,
/// so another user can't sit between Explorer and this mount.
fn create_instance(name: &str, sid: &str, first: bool) -> anyhow::Result<Pipe> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(format!("O:{sid}D:P(A;;GA;;;{sid})")),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .context("building the pipe's permissions")?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let mut mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let handle = unsafe {
        CreateNamedPipeW(
            &HSTRING::from(name),
            mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            Some(&attributes),
        )
    };
    let error = windows::core::Error::from_win32();
    unsafe {
        let _ = LocalFree(HLOCAL(descriptor.0));
    }
    if handle.is_invalid() {
        return Err(error).context("creating the thumbnail pipe");
    }
    Ok(Pipe::new(handle)?)
}

impl Provider {
    /// Answers the helper until `cancel`. Failing to serve costs thumbnails, not the mount.
    pub(crate) fn serve_thumbnails<'scope>(
        &'scope self,
        scope: &'scope thread::Scope<'scope, '_>,
        name: String,
        sid: String,
        cancel: &'scope AtomicBool,
    ) {
        scope.spawn(move || {
            let slots = Arc::new(Slots::default());
            let stop = || cancel.load(Ordering::Relaxed);
            let mut first = true;
            while !stop() {
                let pipe = match create_instance(&name, &sid, first) {
                    Ok(pipe) => pipe,
                    Err(e) => {
                        log!("!! thumbnails unavailable: {e:#}");
                        return;
                    }
                };
                first = false;
                match pipe.accept(&stop) {
                    Ok(()) => {
                        let slots = slots.clone();
                        scope.spawn(move || self.serve_thumbnail(pipe, &slots, cancel));
                    }
                    Err(_) if stop() => return,
                    Err(e) => {
                        log!("!! thumbnail pipe: {e}");
                        thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        });
    }

    fn serve_thumbnail(&self, pipe: Pipe, slots: &Slots, cancel: &AtomicBool) {
        let deadline = Instant::now() + DEADLINE;
        let stop = || cancel.load(Ordering::Relaxed);
        let path = match pipe
            .read_message(deadline, &stop)
            .ok()
            .and_then(|message| Request::decode(&message))
        {
            Some(Request::Open(path)) => {
                use std::os::windows::ffi::OsStringExt;
                PathBuf::from(std::ffi::OsString::from_wide(&path))
            }
            _ => return,
        };
        let Some(_slot) = slots.acquire(deadline, &stop) else {
            _ = pipe.write_message(&error_reply("busy"), deadline, &stop);
            return;
        };
        let started = Instant::now();
        let opened = self.open_thumbnail(&path).and_then(|(session, remote)| {
            let attrs = session.sftp.stat(&remote)?;
            if attrs.file_type() != FileType::File {
                bail!("not a file");
            }
            let handle = session.sftp.open_read(&remote)?;
            Ok((session, remote, handle, attrs.size.unwrap_or(0)))
        });
        let (session, remote, handle, size) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                log!("thumbnail of {}: {e:#}", path.display());
                _ = pipe.write_message(&error_reply(&format!("{e:#}")), deadline, &stop);
                return;
            }
        };
        let sftp = &session.sftp;
        let mut served = 0u64;
        if pipe
            .write_message(&ok_reply(&size.to_le_bytes()), deadline, &stop)
            .is_ok()
        {
            // The helper hanging up is the normal end.
            while let Some(Request::Read { offset, len }) = pipe
                .read_message(deadline, &stop)
                .ok()
                .and_then(|message| Request::decode(&message))
            {
                let reply = match allowed_read(served, size, offset, len) {
                    None => error_reply("this file needs too many bytes for a thumbnail"),
                    Some(range) => {
                        let mut data = Vec::with_capacity((range.end - range.start) as usize);
                        match sftp.read_range(&handle, range, THUMBNAIL_INFLIGHT, |_, chunk| {
                            data.extend_from_slice(chunk);
                            Ok(())
                        }) {
                            Ok(()) => {
                                served += data.len() as u64;
                                ok_reply(&data)
                            }
                            Err(e) => error_reply(&e.to_string()),
                        }
                    }
                };
                if pipe.write_message(&reply, deadline, &stop).is_err() {
                    break;
                }
            }
        }
        _ = sftp.close(handle);
        log!(
            "thumbnail of {}: read {served} of {size} bytes in {:.1?}",
            show(&remote),
            started.elapsed()
        );
    }

    /// The session and remote path for a local placeholder.
    fn open_thumbnail(&self, path: &Path) -> anyhow::Result<(Arc<Session>, Vec<u8>)> {
        if !is_under(&self.local_root, path) {
            bail!("outside this mount");
        }
        let (file_id, identity) = read_placeholder(path)?;
        // As for callbacks: a rename not uploaded yet is still at its old path on the server.
        let identity = self
            .writeback
            .as_ref()
            .map_or(identity.clone(), |w| w.resolve(file_id, identity));
        let session = self.link.session().context("not connected")?;
        Ok((session, self.remote_path(&identity)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_stay_inside_the_file_and_message() {
        assert_eq!(allowed_read(0, 100, 10, 20), Some(10..30));
        assert_eq!(allowed_read(0, 100, 90, 20), Some(90..100));
        assert_eq!(allowed_read(0, 100, 500, 20), Some(100..100));
        assert_eq!(
            allowed_read(0, u64::MAX, 0, u32::MAX),
            Some(0..MAX_READ as u64)
        );
    }

    #[test]
    fn the_byte_budget_ends_reading() {
        let size = MAX_BYTES * 2;
        assert_eq!(
            allowed_read(MAX_BYTES - 10, size, 0, 10),
            Some(0..10),
            "exactly the budget is allowed"
        );
        assert_eq!(allowed_read(MAX_BYTES - 10, size, 0, 11), None);
        assert_eq!(allowed_read(MAX_BYTES, size, 0, 1), None);
        // Past the end costs nothing, so it isn't refused.
        assert_eq!(allowed_read(MAX_BYTES, 100, 100, 1), Some(100..100));
    }

    #[test]
    fn only_paths_inside_the_root_are_served() {
        let root = Path::new(r"C:\Users\Me\LazySSHFS\dev");
        assert!(is_under(
            root,
            Path::new(r"C:\Users\Me\LazySSHFS\dev\a.png")
        ));
        assert!(is_under(
            root,
            Path::new(r"c:\users\me\lazysshfs\DEV\sub\a.png")
        ));
        assert!(!is_under(root, root), "the root itself is not a file");
        assert!(!is_under(
            root,
            Path::new(r"C:\Users\Me\LazySSHFS\dev2\a.png")
        ));
        assert!(!is_under(root, Path::new(r"C:\Users\Me\a.png")));
        assert!(!is_under(
            root,
            Path::new(r"C:\Users\Me\LazySSHFS\dev\..\other\a.png")
        ));
    }

    #[test]
    fn slots_limit_concurrency_and_free_up() {
        let slots = Slots::default();
        let never = || false;
        let far = Instant::now() + Duration::from_secs(60);
        let held: Vec<_> = (0..MAX_ACTIVE)
            .map(|_| slots.acquire(far, &never).unwrap())
            .collect();
        let soon = Instant::now() + Duration::from_millis(1);
        assert!(
            slots.acquire(soon, &never).is_none(),
            "deadline ends the wait"
        );
        assert!(slots.acquire(far, &|| true).is_none(), "stop ends the wait");
        drop(held);
        assert!(slots.acquire(far, &never).is_some());
    }

    #[test]
    fn a_plain_file_is_not_a_placeholder() {
        let path =
            std::env::temp_dir().join(format!("lazy-sshfs-thumb-{}", crate::runtime::token()));
        fs::write(&path, b"x").unwrap();
        let error = read_placeholder(&path).unwrap_err();
        fs::remove_file(&path).unwrap();
        assert!(
            format!("{error:#}").contains("not a placeholder"),
            "{error:#}"
        );
    }
}
