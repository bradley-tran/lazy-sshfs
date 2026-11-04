//! Explorer's thumbnail handler for LazySSHFS mounts. COM starts it on demand.
//!
//! A separate process so a malformed remote image can only crash this, not Explorer or a mount,
//! and windowless because COM would otherwise flash a console at each start. Explorer asks about
//! every placeholder in a mount, whatever its type or state (see docs/findings.md):
//!
//! - Hydrated: goes to the handler Windows normally uses for that type, so it looks as it would
//!   anywhere else, and shows local edits.
//! - Dehydrated: images are decoded from the server through the running mount, reading as little
//!   as possible. Anything else fails, which makes Explorer draw the type's icon.
//!
//! A dehydrated file is never opened for reading here. A read would hydrate it, whatever flags it
//! was opened with, and antivirus can do the same on a plain open.

#![windows_subsystem = "windows"]

#[macro_use]
#[allow(dead_code)]
#[path = "../../logging.rs"]
mod logging;
#[allow(dead_code)]
#[path = "../../thumbs_protocol.rs"]
mod thumbs_protocol;

mod decode;
mod delegate;
mod remote;

use std::{
    env,
    ffi::c_void,
    fs, io,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
    process::ExitCode,
    sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, UNIX_EPOCH},
};

use windows::{
    Win32::{
        Foundation::{BOOL, CLASS_E_NOAGGREGATION, E_FAIL, E_INVALIDARG, E_UNEXPECTED},
        Graphics::Gdi::HBITMAP,
        Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES},
        System::Com::{
            CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoInitializeEx, CoRegisterClassObject,
            CoRevokeClassObject, CoTaskMemFree, IClassFactory, IClassFactory_Impl,
            REGCLS_MULTIPLEUSE,
        },
        UI::Shell::{
            IInitializeWithItem, IInitializeWithItem_Impl, IShellItem, IThumbnailProvider,
            IThumbnailProvider_Impl, SIGDN_FILESYSPATH, WTS_ALPHATYPE, WTSAT_ARGB,
        },
    },
    core::{GUID, HSTRING, IUnknown, Interface, Result as WinResult, implement},
};

use thumbs_protocol::HANDLER_CLSID;

/// Exit this long after the last request. Explorer asks in bursts and restarting costs little,
/// whereas a running helper locks its executable against upgrades and rebuilds.
const IDLE_EXIT: Duration = Duration::from_secs(10);
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x40000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x400000;
const FILE_SHARE_ALL: u32 = 7;

static LAST_REQUEST: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

fn clock() -> u64 {
    UNIX_EPOCH.elapsed().unwrap_or_default().as_secs()
}

/// Whether reading a file with these attributes would have to fetch data.
fn is_dehydrated(attributes: u32) -> bool {
    attributes
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0
}

#[implement(IClassFactory)]
struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Option<&IUnknown>,
        riid: *const GUID,
        object: *mut *mut c_void,
    ) -> WinResult<()> {
        LAST_REQUEST.store(clock(), Ordering::Relaxed);
        if outer.is_some() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let handler: IUnknown = Handler::default().into();
        unsafe { handler.query(riid, object).ok() }
    }

    fn LockServer(&self, _lock: BOOL) -> WinResult<()> {
        Ok(())
    }
}

#[implement(IInitializeWithItem, IThumbnailProvider)]
#[derive(Default)]
struct Handler {
    path: Mutex<Option<PathBuf>>,
}

impl IInitializeWithItem_Impl for Handler_Impl {
    fn Initialize(&self, item: Option<&IShellItem>, _mode: u32) -> WinResult<()> {
        let item = item.ok_or(E_INVALIDARG)?;
        let path = unsafe {
            let name = item.GetDisplayName(SIGDN_FILESYSPATH)?;
            let path = PathBuf::from(String::from_utf16_lossy(name.as_wide()));
            CoTaskMemFree(Some(name.0 as *const c_void));
            path
        };
        *self.path.lock().unwrap() = Some(path);
        Ok(())
    }
}

impl IThumbnailProvider_Impl for Handler_Impl {
    fn GetThumbnail(
        &self,
        size: u32,
        bitmap: *mut HBITMAP,
        alpha: *mut WTS_ALPHATYPE,
    ) -> WinResult<()> {
        if bitmap.is_null() || alpha.is_null() {
            return Err(E_INVALIDARG.into());
        }
        let path = self.path.lock().unwrap().clone().ok_or(E_UNEXPECTED)?;
        ACTIVE.fetch_add(1, Ordering::SeqCst);
        let result = thumbnail(&path, size);
        LAST_REQUEST.store(clock(), Ordering::Relaxed);
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
        // Failing is safe: Explorer draws the type's icon and asks again next time.
        let (image, image_alpha) = result?;
        unsafe {
            *bitmap = image;
            *alpha = image_alpha;
        }
        Ok(())
    }
}

fn thumbnail(path: &std::path::Path, size: u32) -> WinResult<(HBITMAP, WTS_ALPHATYPE)> {
    // By name: this doesn't open the file.
    let attributes = unsafe { GetFileAttributesW(&HSTRING::from(path)) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(E_FAIL.into());
    }
    if !is_dehydrated(attributes) {
        // Asked again on an open handle, in case "Free up space" got there first: the handler's
        // read would download it again. Reading nothing yet, opening is safe. Shared fully, so
        // this doesn't get in the way of uploads or unmounting.
        if let Ok(guard) = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_ALL)
            .open(path)
            && guard
                .metadata()
                .is_ok_and(|m| !is_dehydrated(m.file_attributes()))
        {
            return delegate::thumbnail(path, size);
        }
    }
    if !decode::can_decode(path) {
        return Err(E_FAIL.into());
    }
    let started = Instant::now();
    let (stream, length) = remote::open(path).map_err(|e| {
        // A stopped mount has no pipe. That's normal, and the icon says enough.
        if e.kind() != io::ErrorKind::NotFound {
            log!("{}: {e}", path.display());
        }
        windows::core::Error::from(E_FAIL)
    })?;
    let image = decode::thumbnail(&stream, length, size).inspect_err(|e| {
        log!("{}: {e} after {:.1?}", path.display(), started.elapsed());
    })?;
    Ok((image, WTSAT_ARGB))
}

fn log_path() -> Option<PathBuf> {
    let state = match env::var_os("LAZY_SSHFS_STATE_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env::var_os("LOCALAPPDATA")?).join("lazy-sshfs"),
    };
    Some(state.join("logs").join("thumbnails.log"))
}

fn serve() -> WinResult<()> {
    LAST_REQUEST.store(clock(), Ordering::Relaxed);
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        let factory: IClassFactory = Factory.into();
        let cookie = CoRegisterClassObject(
            &HANDLER_CLSID,
            &factory,
            CLSCTX_LOCAL_SERVER,
            REGCLS_MULTIPLEUSE,
        )?;
        while ACTIVE.load(Ordering::SeqCst) > 0
            || clock().saturating_sub(LAST_REQUEST.load(Ordering::Relaxed)) < IDLE_EXIT.as_secs()
        {
            thread::sleep(Duration::from_millis(250));
        }
        // A request arriving now fails, and Explorer asks again later.
        CoRevokeClassObject(cookie)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    logging::quiet();
    // Only COM has a reason to start this; it passes -Embedding.
    let embedded = env::args().skip(1).any(|arg| {
        arg.eq_ignore_ascii_case("-embedding") || arg.eq_ignore_ascii_case("/embedding")
    });
    if !embedded {
        return ExitCode::FAILURE;
    }
    if let Some(path) = log_path() {
        _ = logging::to_file(&path);
    }
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log!("!! thumbnail helper: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dehydrated_attributes_are_recognized() {
        const ARCHIVE: u32 = 0x20;
        assert!(!is_dehydrated(ARCHIVE));
        assert!(is_dehydrated(
            ARCHIVE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        ));
        assert!(is_dehydrated(FILE_ATTRIBUTE_RECALL_ON_OPEN));
        assert!(is_dehydrated(FILE_ATTRIBUTE_OFFLINE));
    }
}
