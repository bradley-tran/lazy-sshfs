//! Thumbnail spike: can an unpackaged, unelevated sync root use a COM local server as its
//! thumbnail handler? The handler draws solid magenta, so a thumbnail proves it ran, and logs
//! every call to `%LOCALAPPDATA%\lazy-sshfs-thumbs-spike\spike.log`.
//!
//! Run against the fake provider, from a second terminal while it is up:
//!
//! ```text
//! cargo run --example m0_spike -- run --hydration progressive --block-implicit
//! thumbs_spike setup m0-spike        registers the class and the root's ThumbnailProvider value
//! thumbs_spike mode ok|fail|pending  what the handler answers next
//! thumbs_spike probe <path> [size]   forces a thumbnail extraction; reports hydration
//! thumbs_spike cached <path> [size]  asks as a folder view does, allowing the cache
//! thumbs_spike noread <path>         reads with FILE_FLAG_OPEN_NO_RECALL; reports hydration
//! thumbs_spike delegate <path>       hands a local file to its type's normal handler
//! thumbs_spike teardown m0-spike     removes the class, the value and the spike's files
//! ```
//!
//! Windowless like the real helper: COM would otherwise flash a console on each activation.
//! Output still reaches an inherited pipe, so it shows up when run from a shell that captures it.

#![windows_subsystem = "windows"]

use std::{
    env,
    ffi::c_void,
    fs,
    io::Write,
    mem::size_of,
    path::PathBuf,
    process::ExitCode,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cloud_filter::root::{SecurityId, SyncRootIdBuilder};
use windows::{
    Win32::{
        Foundation::{
            BOOL, CLASS_E_NOAGGREGATION, E_FAIL, E_INVALIDARG, GENERIC_READ, HANDLE, SIZE,
            WIN32_ERROR,
        },
        Graphics::Gdi::{
            BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateDIBSection, DIB_RGB_COLORS, DeleteObject,
            GetDC, GetDIBits, HBITMAP, HGDIOBJ, ReleaseDC,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_FLAG_OPEN_NO_RECALL,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW,
            INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, ReadFile,
        },
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED,
                COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoRegisterClassObject,
                CoRevokeClassObject, IClassFactory, IClassFactory_Impl, REGCLS_MULTIPLEUSE,
                STGM_READ, STGM_SHARE_DENY_NONE,
            },
            Registry::{
                HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW,
                RegDeleteTreeW, RegGetValueW, RegSetKeyValueW,
            },
        },
        UI::Shell::{
            ASSOCF_NONE, ASSOCSTR_SHELLEXTENSION, AssocQueryStringW, IInitializeWithItem,
            IInitializeWithItem_Impl, ISharedBitmap, IShellItem, IShellItemImageFactory,
            IThumbnailCache, IThumbnailProvider, IThumbnailProvider_Impl, LocalThumbnailCache,
            PropertiesSystem::{IInitializeWithFile, IInitializeWithStream},
            SHCreateItemFromParsingName, SHCreateStreamOnFileEx, SIGDN_FILESYSPATH,
            SIIGBF_RESIZETOFIT, SIIGBF_THUMBNAILONLY, WTS_ALPHATYPE, WTS_CACHEFLAGS,
            WTS_E_EXTRACTIONPENDING, WTS_EXTRACT, WTS_FORCEEXTRACTION, WTSAT_ARGB,
        },
    },
    core::{GUID, HSTRING, IUnknown, Interface, PCWSTR, PWSTR, Result as WinResult, implement, w},
};

/// Only the spike uses this class; the real helper gets its own.
const CLSID: GUID = GUID::from_u128(0x7c1f7a52_3b0e_4f6a_9d21_5e8a4c3b9f10);
const SYNC_ROOTS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager";
const IDLE_EXIT_SECS: u64 = 60;

static LAST_CALL: AtomicU64 = AtomicU64::new(0);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn dir() -> PathBuf {
    PathBuf::from(env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA is set"))
        .join("lazy-sshfs-thumbs-spike")
}

/// To the log, because a COM-launched server has nowhere else to write, and to any inherited pipe.
fn log(line: &str) {
    println!("{line}");
    let _ = fs::create_dir_all(dir());
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir().join("spike.log"))
    {
        let _ = writeln!(f, "[{} pid {}] {line}", now(), std::process::id());
    }
}

fn clsid_string() -> String {
    format!("{{{CLSID:?}}}").to_lowercase()
}

fn class_key() -> String {
    format!(r"Software\Classes\CLSID\{}", clsid_string())
}

fn attrs(path: &str) -> String {
    let value = unsafe { GetFileAttributesW(&HSTRING::from(path)) };
    if value == INVALID_FILE_ATTRIBUTES {
        return "unreadable".into();
    }
    let recall = value & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0 != 0;
    format!("attrs={value:#x} recall_on_access={recall}")
}

// ---------------------------------------------------------------------------------------------
// The handler
// ---------------------------------------------------------------------------------------------

#[implement(IClassFactory)]
struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Option<&IUnknown>,
        riid: *const GUID,
        out: *mut *mut c_void,
    ) -> WinResult<()> {
        LAST_CALL.store(now(), Ordering::Relaxed);
        if outer.is_some() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let riid_value = unsafe { *riid };
        log(&format!("CreateInstance riid={riid_value:?}"));
        let unknown: IUnknown = Handler {
            path: Mutex::new(String::new()),
        }
        .into();
        unsafe { unknown.query(riid, out).ok() }
    }

    fn LockServer(&self, _lock: BOOL) -> WinResult<()> {
        Ok(())
    }
}

#[implement(IInitializeWithItem, IThumbnailProvider)]
struct Handler {
    path: Mutex<String>,
}

impl IInitializeWithItem_Impl for Handler_Impl {
    fn Initialize(&self, item: Option<&IShellItem>, mode: u32) -> WinResult<()> {
        LAST_CALL.store(now(), Ordering::Relaxed);
        let item = item.ok_or(E_INVALIDARG)?;
        let path = unsafe {
            let name = item.GetDisplayName(SIGDN_FILESYSPATH)?;
            let path = name.to_string().unwrap_or_default();
            windows::Win32::System::Com::CoTaskMemFree(Some(name.0 as *const c_void));
            path
        };
        log(&format!(
            "Initialize mode={mode:#x} path={path} {}",
            attrs(&path)
        ));
        *self.path.lock().unwrap() = path;
        Ok(())
    }
}

impl IThumbnailProvider_Impl for Handler_Impl {
    fn GetThumbnail(
        &self,
        cx: u32,
        bitmap: *mut HBITMAP,
        alpha: *mut WTS_ALPHATYPE,
    ) -> WinResult<()> {
        LAST_CALL.store(now(), Ordering::Relaxed);
        let path = self.path.lock().unwrap().clone();
        let mode = fs::read_to_string(dir().join("mode")).unwrap_or_else(|_| "ok".into());
        log(&format!(
            "GetThumbnail cx={cx} mode={} path={path}",
            mode.trim()
        ));
        match mode.trim() {
            "fail" => return Err(E_FAIL.into()),
            "pending" => return Err(WTS_E_EXTRACTIONPENDING.into()),
            _ => {}
        }
        unsafe {
            *bitmap = magenta(cx.clamp(1, 1024) as i32)?;
            *alpha = WTSAT_ARGB;
        }
        Ok(())
    }
}

fn magenta(size: i32) -> WinResult<HBITMAP> {
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            biHeight: -size,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut bits: *mut c_void = std::ptr::null_mut();
    unsafe {
        let bitmap = CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0)?;
        let pixels = std::slice::from_raw_parts_mut(bits as *mut u32, (size * size) as usize);
        pixels.fill(0xFFFF00FF);
        Ok(bitmap)
    }
}

fn serve() -> Result<(), String> {
    log(&format!(
        "server started: {:?}",
        env::args().collect::<Vec<_>>()
    ));
    LAST_CALL.store(now(), Ordering::Relaxed);
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED)
            .ok()
            .map_err(|e| e.to_string())?;
        let factory: IClassFactory = Factory.into();
        let cookie =
            CoRegisterClassObject(&CLSID, &factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE)
                .map_err(|e| e.to_string())?;
        while now().saturating_sub(LAST_CALL.load(Ordering::Relaxed)) < IDLE_EXIT_SECS {
            thread::sleep(Duration::from_secs(1));
        }
        let _ = CoRevokeClassObject(cookie);
    }
    log("server idle, exiting");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

fn root_key(name: &str) -> Result<String, String> {
    let sid = SecurityId::current_user().map_err(|e| e.to_string())?;
    let id = SyncRootIdBuilder::new("LazySSHFS")
        .user_security_id(sid)
        .account_name(name)
        .build();
    Ok(format!(
        r"{SYNC_ROOTS}\{}",
        id.to_os_string().to_string_lossy()
    ))
}

fn set_string(
    hive: windows::Win32::System::Registry::HKEY,
    key: &str,
    name: Option<&str>,
    value: &str,
) -> WIN32_ERROR {
    let wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
    let name = name.map(HSTRING::from);
    unsafe {
        RegSetKeyValueW(
            hive,
            &HSTRING::from(key),
            name.as_ref().map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr())),
            REG_SZ.0,
            Some(wide.as_ptr() as *const c_void),
            (wide.len() * 2) as u32,
        )
    }
}

fn setup(name: &str) -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let class = class_key();
    let server = format!(r"{class}\LocalServer32");
    let result = set_string(HKEY_CURRENT_USER, &server, None, &exe.to_string_lossy());
    println!("HKCU class {server} -> {}: {result:?}", exe.display());
    if result.is_err() {
        return Err("could not write the class".into());
    }

    let key = root_key(name)?;
    let result = set_string(
        HKEY_LOCAL_MACHINE,
        &key,
        Some("ThumbnailProvider"),
        &clsid_string(),
    );
    println!("HKLM {key}\\ThumbnailProvider: {result:?}");
    if result.is_err() {
        return Err(format!(
            "unelevated write to the root's key failed ({result:?}): this is the stop-and-re-plan case"
        ));
    }

    let mut buffer = [0u16; 128];
    let mut bytes = size_of_val(&buffer) as u32;
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(key.as_str()),
            &HSTRING::from("ThumbnailProvider"),
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr() as *mut c_void),
            Some(&mut bytes),
        )
    };
    let len = buffer.iter().position(|&c| c == 0).unwrap_or(0);
    println!(
        "read back: {read:?} {}",
        String::from_utf16_lossy(&buffer[..len])
    );
    Ok(())
}

fn teardown(name: &str) -> Result<(), String> {
    let key = root_key(name)?;
    let value = unsafe {
        RegDeleteKeyValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(key.as_str()),
            &HSTRING::from("ThumbnailProvider"),
        )
    };
    let class = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &HSTRING::from(class_key())) };
    println!("removed value: {value:?}, class: {class:?}");
    let _ = fs::remove_dir_all(dir());
    Ok(())
}

/// `force` skips the cache. Without it this asks the way a folder view does, so repeating it
/// shows whether an earlier failure was remembered.
fn probe(path: &str, size: u32, force: bool) -> Result<(), String> {
    println!("before: {}", attrs(path));
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|e| e.to_string())?;
        let item: IShellItem = SHCreateItemFromParsingName(&HSTRING::from(path), None)
            .map_err(|e| format!("parsing {path}: {e}"))?;

        let cache: IThumbnailCache =
            CoCreateInstance(&LocalThumbnailCache, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| e.to_string())?;
        let mut shared: Option<ISharedBitmap> = None;
        let mut flags = WTS_CACHEFLAGS(0);
        let request = if force {
            WTS_FORCEEXTRACTION
        } else {
            WTS_EXTRACT
        };
        match cache.GetThumbnail(
            &item,
            size,
            request,
            Some(&mut shared),
            Some(&mut flags),
            None,
        ) {
            Ok(()) => {
                let bitmap = shared.as_ref().ok_or("no bitmap")?;
                let handle = bitmap.GetSharedBitmap().map_err(|e| e.to_string())?;
                println!("IThumbnailCache: ok flags={flags:?} {}", describe(handle));
            }
            Err(e) => println!("IThumbnailCache: {e}"),
        }

        let factory: IShellItemImageFactory = item.cast().map_err(|e| e.to_string())?;
        match factory.GetImage(
            SIZE {
                cx: size as i32,
                cy: size as i32,
            },
            SIIGBF_THUMBNAILONLY,
        ) {
            Ok(handle) => {
                println!("IShellItemImageFactory: ok {}", describe(handle));
                let _ = DeleteObject(HGDIOBJ(handle.0));
            }
            Err(e) => println!("IShellItemImageFactory: {e}"),
        }
        // No THUMBNAILONLY: what a view gets when the thumbnail fails. The normal icon?
        match factory.GetImage(
            SIZE {
                cx: size as i32,
                cy: size as i32,
            },
            SIIGBF_RESIZETOFIT,
        ) {
            Ok(handle) => {
                println!("  with icon fallback: ok {}", describe(handle));
                let _ = DeleteObject(HGDIOBJ(handle.0));
            }
            Err(e) => println!("  with icon fallback: {e}"),
        }
    }
    println!("after:  {}", attrs(path));
    Ok(())
}

/// The size and centre pixel; magenta means the spike's handler drew it.
fn describe(bitmap: HBITMAP) -> String {
    unsafe {
        let dc = GetDC(None);
        let mut info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                ..Default::default()
            },
            ..Default::default()
        };
        GetDIBits(dc, bitmap, 0, 0, None, &mut info, DIB_RGB_COLORS);
        let (w, h) = (info.bmiHeader.biWidth, info.bmiHeader.biHeight.abs());
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB.0;
        info.bmiHeader.biHeight = -h;
        let mut pixels = vec![0u32; (w * h).max(0) as usize];
        GetDIBits(
            dc,
            bitmap,
            0,
            h as u32,
            Some(pixels.as_mut_ptr() as *mut c_void),
            &mut info,
            DIB_RGB_COLORS,
        );
        ReleaseDC(None, dc);
        let centre = pixels
            .get((h / 2 * w + w / 2) as usize)
            .copied()
            .unwrap_or(0);
        let magenta = centre & 0x00FF_FFFF == 0x00FF_00FF;
        format!("{w}x{h} centre={centre:#010x} from_spike_handler={magenta}")
    }
}

/// The thumbnail handler Windows has for `path`'s type. The association API rather than reading
/// keys: it also follows ProgIDs and perceived types, as the shell does.
fn registered_handler(path: &str) -> Option<(String, GUID)> {
    let extension = format!(".{}", std::path::Path::new(path).extension()?.to_str()?);
    let mut buffer = [0u16; 64];
    let mut len = buffer.len() as u32;
    unsafe {
        AssocQueryStringW(
            ASSOCF_NONE,
            ASSOCSTR_SHELLEXTENSION,
            &HSTRING::from(extension.as_str()),
            w!("{e357fccd-a995-4576-b01f-234630154e96}"),
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()
    .ok()?;
    let end = buffer.iter().position(|&c| c == 0)?;
    let clsid = String::from_utf16_lossy(&buffer[..end]);
    let hex = clsid.trim_matches(['{', '}']).replace('-', "");
    let guid = GUID::from_u128(u128::from_str_radix(&hex, 16).ok()?);
    Some((format!("AssocQueryString({extension})"), guid))
}

/// Hands a local file straight to its normal handler: what a hydrated file has to get, since
/// the sync root's handler is asked about everything and binding the same item would recurse.
fn delegate(path: &str, size: u32) -> Result<(), String> {
    let (key, clsid) = registered_handler(path).ok_or("no registered thumbnail handler")?;
    println!("handler {clsid:?} from {key}");
    println!("before: {}", attrs(path));
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED)
            .ok()
            .map_err(|e| e.to_string())?;
        let provider: IThumbnailProvider = CoCreateInstance(&clsid, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("creating the handler: {e}"))?;
        let wide = HSTRING::from(path);
        let how = if let Ok(init) = provider.cast::<IInitializeWithStream>() {
            let stream =
                SHCreateStreamOnFileEx(&wide, (STGM_READ | STGM_SHARE_DENY_NONE).0, 0, false, None)
                    .map_err(|e| format!("opening: {e}"))?;
            init.Initialize(&stream, STGM_READ.0)
                .map_err(|e| format!("stream init: {e}"))?;
            "IInitializeWithStream"
        } else if let Ok(init) = provider.cast::<IInitializeWithItem>() {
            let item: IShellItem =
                SHCreateItemFromParsingName(&wide, None).map_err(|e| format!("parsing: {e}"))?;
            init.Initialize(&item, STGM_READ.0)
                .map_err(|e| format!("item init: {e}"))?;
            "IInitializeWithItem"
        } else if let Ok(init) = provider.cast::<IInitializeWithFile>() {
            init.Initialize(&wide, STGM_READ.0)
                .map_err(|e| format!("file init: {e}"))?;
            "IInitializeWithFile"
        } else {
            return Err("handler takes no initialization we can give".into());
        };
        let mut bitmap = HBITMAP::default();
        let mut alpha = WTS_ALPHATYPE(0);
        match provider.GetThumbnail(size, &mut bitmap, &mut alpha) {
            Ok(()) => {
                println!("{how}: ok alpha={alpha:?} {}", describe(bitmap));
                let _ = DeleteObject(HGDIOBJ(bitmap.0));
            }
            Err(e) => println!("{how}: GetThumbnail failed: {e}"),
        }
    }
    println!("after:  {}", attrs(path));
    Ok(())
}

/// Whether a read that asks not to recall really leaves a dehydrated file alone.
fn noread(path: &str) -> Result<(), String> {
    println!("before: {}", attrs(path));
    unsafe {
        match CreateFileW(
            &HSTRING::from(path),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_NO_RECALL,
            HANDLE::default(),
        ) {
            Ok(handle) => {
                let mut buffer = [0u8; 4096];
                let mut got = 0;
                let result = ReadFile(handle, Some(&mut buffer), Some(&mut got), None);
                let nonzero = buffer[..got as usize].iter().filter(|&&b| b != 0).count();
                println!("open ok; read: {result:?} got={got} nonzero={nonzero}");
                let _ = windows::Win32::Foundation::CloseHandle(handle);
            }
            Err(e) => println!("open failed: {e}"),
        }
    }
    println!("after:  {}", attrs(path));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str);
    // COM launches local servers with `-Embedding`.
    let result = match arg(0) {
        Some(a) if a.eq_ignore_ascii_case("-embedding") || a.eq_ignore_ascii_case("/embedding") => {
            serve()
        }
        Some("setup") => setup(arg(1).unwrap_or("m0-spike")),
        Some("teardown") => teardown(arg(1).unwrap_or("m0-spike")),
        Some("mode") => fs::create_dir_all(dir())
            .and_then(|()| fs::write(dir().join("mode"), arg(1).unwrap_or("ok")))
            .map_err(|e| e.to_string()),
        Some(command @ ("probe" | "cached")) => match arg(1) {
            Some(path) => probe(
                path,
                arg(2).and_then(|s| s.parse().ok()).unwrap_or(256),
                command == "probe",
            ),
            None => Err("probe needs a path".into()),
        },
        Some("delegate") => match arg(1) {
            Some(path) => delegate(path, arg(2).and_then(|s| s.parse().ok()).unwrap_or(256)),
            None => Err("delegate needs a path".into()),
        },
        Some("noread") => match arg(1) {
            Some(path) => noread(path),
            None => Err("noread needs a path".into()),
        },
        _ => Err("usage: thumbs_spike <setup|teardown|mode|probe|noread>".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log(&format!("error: {e}"));
            ExitCode::FAILURE
        }
    }
}
