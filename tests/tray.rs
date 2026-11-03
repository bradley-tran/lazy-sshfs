//! Native manager lifecycle and provider controls, isolated from the user's state.
mod common;

use common::{LocalDir, Mount, stderr, stdout, unique_name, wait_for};
use std::{
    fs,
    io::Write,
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use windows::Win32::{
    Foundation::{BOOL, HWND, LPARAM, RECT, WPARAM},
    UI::{
        HiDpi::{
            AreDpiAwarenessContextsEqual, DPI_AWARENESS_CONTEXT,
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetWindowDpiAwarenessContext,
            SetThreadDpiAwarenessContext,
        },
        Shell::{
            NIF_TIP, NIM_DELETE, NIM_MODIFY, NIN_SELECT, NINF_KEY, NOTIFYICONDATAW,
            NOTIFYICONIDENTIFIER, Shell_NotifyIconGetRect, Shell_NotifyIconW,
        },
        WindowsAndMessaging::{
            EnumThreadWindows, EnumWindows, GUI_INMENUMODE, GUITHREADINFO, GetClassNameW,
            GetGUIThreadInfo, GetWindowRect, GetWindowThreadProcessId, IsWindowVisible,
            PostMessageW, RegisterWindowMessageW, WM_APP, WM_CANCELMODE, WM_CLOSE, WM_CONTEXTMENU,
        },
    },
};
use windows::core::w;

struct Manager {
    child: Child,
    hwnd: HWND,
}

impl Manager {
    fn start(state: &Path, args: &[&str]) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_lazy-sshfs"))
            .env("LAZY_SSHFS_STATE_DIR", state)
            .args(args)
            .creation_flags(0x0800_0000)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut manager = Self {
            child,
            hwnd: HWND::default(),
        };
        wait_for("native tray window", Duration::from_secs(15), || {
            assert!(
                manager.child.try_wait().unwrap().is_none(),
                "tray exited before creating its window"
            );
            manager.hwnd = window_for(manager.child.id());
            !manager.hwnd.is_invalid()
        });
        manager
    }

    fn close(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            unsafe {
                PostMessageW(self.hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)).unwrap();
            }
            wait_for("tray exit", Duration::from_secs(10), || {
                self.child.try_wait().unwrap().is_some()
            });
            assert!(self.child.wait().unwrap().success());
        }
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            unsafe {
                let _ = PostMessageW(self.hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            for _ in 0..50 {
                if self.child.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn window_for(pid: u32) -> HWND {
    struct Search {
        pid: u32,
        hwnd: HWND,
    }
    unsafe extern "system" fn visit(hwnd: HWND, param: LPARAM) -> BOOL {
        unsafe {
            let search = &mut *(param.0 as *mut Search);
            let mut pid = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            let mut class = [0u16; 80];
            let len = GetClassNameW(hwnd, &mut class);
            if pid == search.pid
                && String::from_utf16_lossy(&class[..len.max(0) as usize]) == "LazySSHFS.Tray"
            {
                search.hwnd = hwnd;
            }
            BOOL(1)
        }
    }
    let mut search = Search {
        pid,
        hwnd: HWND::default(),
    };
    unsafe {
        EnumWindows(Some(visit), LPARAM((&mut search as *mut Search) as isize)).unwrap();
    }
    search.hwnd
}

fn menu_rect(thread: u32) -> Option<RECT> {
    unsafe extern "system" fn visit(hwnd: HWND, param: LPARAM) -> BOOL {
        unsafe {
            let mut class = [0u16; 80];
            let len = GetClassNameW(hwnd, &mut class);
            if String::from_utf16_lossy(&class[..len.max(0) as usize]) == "#32768"
                && IsWindowVisible(hwnd).as_bool()
            {
                let mut rect = RECT::default();
                if GetWindowRect(hwnd, &mut rect).is_ok() {
                    *(param.0 as *mut Option<RECT>) = Some(rect);
                }
            }
            BOOL(1)
        }
    }
    let mut rect: Option<RECT> = None;
    unsafe {
        EnumThreadWindows(
            thread,
            Some(visit),
            LPARAM((&mut rect as *mut Option<RECT>) as isize),
        )
        .unwrap();
    }
    rect
}

#[test]
fn default_launch_singleton_and_taskbar_recreation() {
    // Inspect icon and popup rectangles in physical pixels, including on scaled displays.
    struct Dpi(DPI_AWARENESS_CONTEXT);
    impl Drop for Dpi {
        fn drop(&mut self) {
            unsafe {
                SetThreadDpiAwarenessContext(self.0);
            }
        }
    }
    let _dpi =
        Dpi(unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) });
    let first = LocalDir::new(&unique_name("tray-first"));
    let other = LocalDir::new(&unique_name("tray-other"));
    let mut manager = Manager::start(&first.0, &[]);
    assert!(
        unsafe {
            AreDpiAwarenessContextsEqual(
                GetWindowDpiAwarenessContext(manager.hwnd),
                DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
            )
        }
        .as_bool()
    );
    let duplicate = Command::new(env!("CARGO_BIN_EXE_lazy-sshfs"))
        .env("LAZY_SSHFS_STATE_DIR", &first.0)
        .arg("tray")
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(duplicate.status.success(), "{}", stderr(&duplicate));
    let mut isolated = Manager::start(&other.0, &["tray"]);
    unsafe {
        // Simulate loss of this test's icon, without restarting the user's Explorer.
        let nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: manager.hwnd,
            uID: 1,
            ..Default::default()
        };
        assert!(Shell_NotifyIconW(NIM_DELETE, &nid).as_bool());
        PostMessageW(
            manager.hwnd,
            RegisterWindowMessageW(w!("TaskbarCreated")),
            WPARAM(0),
            LPARAM(0),
        )
        .unwrap();
    }
    wait_for(
        "restored notification icon",
        Duration::from_secs(5),
        || unsafe {
            let nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: manager.hwnd,
                uID: 1,
                uFlags: NIF_TIP,
                ..Default::default()
            };
            Shell_NotifyIconW(NIM_MODIFY, &nid).as_bool()
        },
    );
    assert!(manager.child.try_wait().unwrap().is_none());
    let thread_id = unsafe { GetWindowThreadProcessId(manager.hwnd, None) };
    let menu_open = || unsafe {
        let mut info = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        GetGUIThreadInfo(thread_id, &mut info).is_ok() && (info.flags & GUI_INMENUMODE).0 != 0
    };
    for event in [WM_CONTEXTMENU, NIN_SELECT | NINF_KEY] {
        let icon = NOTIFYICONIDENTIFIER {
            cbSize: std::mem::size_of::<NOTIFYICONIDENTIFIER>() as u32,
            hWnd: manager.hwnd,
            uID: 1,
            ..Default::default()
        };
        let icon_rect = unsafe { Shell_NotifyIconGetRect(&icon).unwrap() };
        unsafe {
            PostMessageW(
                manager.hwnd,
                WM_APP + 1,
                WPARAM(0), // WM_CONTEXTMENU has no documented coordinates.
                LPARAM(((1 << 16) | event) as isize),
            )
            .unwrap();
        }
        wait_for(
            "native mouse/keyboard tray menu",
            Duration::from_secs(5),
            menu_open,
        );
        wait_for(
            "menu aligned with tray icon",
            Duration::from_secs(5),
            || {
                menu_rect(thread_id).is_some_and(|rect| {
                    let center = icon_rect.left + (icon_rect.right - icon_rect.left) / 2;
                    let gap = (rect.bottom - icon_rect.top)
                        .abs()
                        .min((rect.top - icon_rect.bottom).abs());
                    rect.left <= center && center <= rect.right && gap <= 16
                })
            },
        );
        unsafe {
            PostMessageW(manager.hwnd, WM_CANCELMODE, WPARAM(0), LPARAM(0)).unwrap();
        }
        wait_for("menu dismissal", Duration::from_secs(5), || !menu_open());
    }
    manager.close();
    isolated.close();
    let mut reopened = Manager::start(&first.0, &["tray"]);
    reopened.close();
}

#[test]
fn background_mounts_survive_tray_exit_and_stop_preserves_edits() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("printf original > file.txt");
    let state = LocalDir::new(&unique_name("tray-mounts"));
    let mut first = Mount::start_in(
        &server,
        &remote,
        "tray-write",
        Some(&unique_name("tray-write")),
        Some(&state.0),
        &[],
    );
    let mut second = Mount::start_in(
        &server,
        &remote,
        "tray-read",
        Some(&unique_name("tray-read")),
        Some(&state.0),
        &["--read-only"],
    );
    first.stop();
    second.stop();
    let config_before = fs::read(state.0.join("mounts.toml")).unwrap();
    let modified_before = fs::metadata(state.0.join("mounts.toml"))
        .unwrap()
        .modified()
        .unwrap();
    first.start_background();
    second.start_background();
    assert_eq!(
        fs::read(state.0.join("mounts.toml")).unwrap(),
        config_before
    );
    assert_eq!(
        fs::metadata(state.0.join("mounts.toml"))
            .unwrap()
            .modified()
            .unwrap(),
        modified_before
    );
    let duplicate = first.cli(&["__mount", &first.name]);
    assert!(!duplicate.status.success());
    assert!(stderr(&duplicate).contains("already running"));
    let mut manager = Manager::start(&state.0, &["tray"]);
    manager.close();
    assert_eq!(fs::read(first.path("file.txt")).unwrap(), b"original");
    assert_eq!(fs::read(second.path("file.txt")).unwrap(), b"original");
    assert!(stdout(&first.cli(&["status", &first.name])).contains("connected"));
    let mut reopened = Manager::start(&state.0, &[]);
    reopened.close();
    stdout(&first.cli(&["refresh", &first.name]));
    stdout(&second.cli(&["refresh", &second.name]));
    assert!(!second.cli(&["sync", &second.name]).status.success());

    // Hold a writer open so a sync remains pending until we explicitly Stop.
    let mut writer = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .share_mode(0)
        .open(first.path("queued.txt"))
        .unwrap();
    writer.write_all(b"retained edit").unwrap();
    let mut sync = Command::new(env!("CARGO_BIN_EXE_lazy-sshfs"))
        .env("LAZY_SSHFS_STATE_DIR", &state.0)
        .args(["sync", &first.name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let client_lock = state.0.join("run").join("clients").join(format!(
        "{}-sync.lock",
        blake3::hash(first.name.as_bytes()).to_hex()
    ));
    wait_for("sync client lock", Duration::from_secs(10), || {
        fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&client_lock)
            .is_err_and(|e| e.raw_os_error() == Some(32))
    });
    let duplicate = first.cli(&["sync", &first.name]);
    assert!(!duplicate.status.success());
    assert!(stderr(&duplicate).contains("already in progress"));
    first.stop();
    wait_for("sync cancellation", Duration::from_secs(5), || {
        sync.try_wait().unwrap().is_some()
    });
    assert!(!sync.wait_with_output().unwrap().status.success());
    drop(writer);
    assert_eq!(
        fs::read(first.path("queued.txt")).unwrap(),
        b"retained edit"
    );
    assert!(first.dir.exists());
    assert!(
        state
            .0
            .join("writeback")
            .join(&first.name)
            .join("state.sqlite")
            .exists()
    );
    assert!(!first.cli(&["unmount", &first.name]).status.success());
    assert!(stdout(&second.cli(&["status", &second.name])).contains("connected"));
    first.start_background();
    stdout(&first.cli(&["sync", &first.name]));
    assert_eq!(remote.run("cat queued.txt"), b"retained edit");
    first.stop();
    second.stop();
}

#[test]
fn background_worker_rejects_unknown_mounts_and_logs_authentication_failure() {
    let state = LocalDir::new(&unique_name("tray-auth"));
    let run = |name| {
        Command::new(env!("CARGO_BIN_EXE_lazy-sshfs"))
            .env("LAZY_SSHFS_STATE_DIR", &state.0)
            .args(["__mount", name])
            .creation_flags(0x0800_0000)
            .output()
            .unwrap()
    };
    assert!(!run("unknown").status.success());
    let config = r#"[mounts.auth]
remote = 'nobody@127.0.0.1:/unused'
dir = 'C:\unused-lazy-sshfs-auth-test'
options = ['BatchMode=no', 'ProxyCommand=C:/Windows/System32/cmd.exe /c exit 1']
"#;
    fs::write(state.0.join("mounts.toml"), config).unwrap();
    let failure = run("auth");
    assert!(!failure.status.success());
    let log = fs::read_to_string(state.0.join("logs").join("auth.log")).unwrap();
    assert!(
        log.contains("ssh exited") && log.contains("starting mount auth"),
        "{log}"
    );
    assert!(!state.0.join("run").join("auth.instance").exists());
    assert_eq!(
        fs::read_to_string(state.0.join("mounts.toml")).unwrap(),
        config
    );
}

#[test]
fn background_authentication_failure_never_prompts() {
    let server = server_or_skip!();
    let state = LocalDir::new(&unique_name("tray-no-key"));
    let mut config: toml::Value = toml::from_str(
        "[mounts.auth]\nremote = 'unused'\ndir = 'C:\\unused-lazy-sshfs-auth-test'\n",
    )
    .unwrap();
    let auth = config["mounts"]["auth"].as_table_mut().unwrap();
    auth.insert("remote".into(), format!("{}:/", server.destination).into());
    if let Some(port) = server.port {
        auth.insert("port".into(), i64::from(port).into());
    }
    let mut options: Vec<String> = [
        "IdentityAgent=none",
        "IdentityFile=none",
        "IdentitiesOnly=yes",
        "PreferredAuthentications=publickey",
        "BatchMode=no",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    options.extend(server.options);
    auth.insert(
        "options".into(),
        toml::Value::Array(options.into_iter().map(toml::Value::String).collect()),
    );
    fs::write(
        state.0.join("mounts.toml"),
        toml::to_string(&config).unwrap(),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_lazy-sshfs"))
        .env("LAZY_SSHFS_STATE_DIR", &state.0)
        .args(["__mount", "auth"])
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(
        "noninteractive authentication failure",
        Duration::from_secs(20),
        || child.try_wait().unwrap().is_some(),
    );
    assert!(!child.wait_with_output().unwrap().status.success());
    let log = fs::read_to_string(state.0.join("logs").join("auth.log")).unwrap();
    assert!(log.contains("Permission denied"), "{log}");
    assert!(!state.0.join("run").join("auth.instance").exists());
}
