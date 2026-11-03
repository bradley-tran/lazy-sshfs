//! Native notification-area UI. Providers outlive this process; only snapshots cross into UI.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::windows::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use windows::{
    Win32::{
        Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM},
        System::{
            Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
            Console::FreeConsole,
            LibraryLoader::GetModuleHandleW,
            Threading::CREATE_NO_WINDOW,
        },
        UI::{
            HiDpi::{
                DPI_AWARENESS_CONTEXT, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
                SetThreadDpiAwarenessContext,
            },
            Shell::*,
            WindowsAndMessaging::*,
        },
    },
    core::{HSTRING, w},
};

use crate::{
    config::{self, MountLock},
    mounts::{self, MountSnapshot},
    runtime::ExclusiveLock,
};

const CALLBACK: u32 = WM_APP + 1;
const CLASS: windows::core::PCWSTR = w!("LazySSHFS.Tray");

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Action {
    Status,
    Start,
    Stop,
    OpenFolder,
    Refresh,
    Sync,
    ViewLog,
}

#[derive(Clone)]
struct View {
    mount: MountSnapshot,
    folder_exists: bool,
    log_exists: bool,
}

enum Update {
    Snapshots(Result<Vec<View>, String>),
    Finished(String, Action, Result<(), String>),
}

struct State {
    views: Vec<View>,
    busy: BTreeSet<(String, Action)>,
    errors: BTreeMap<String, String>,
    config_error: Option<String>,
    rx: Receiver<Update>,
    tx: Sender<Update>,
    stop: Sender<()>,
    icon: HICON,
    taskbar_created: u32,
}

impl Drop for State {
    fn drop(&mut self) {
        let _ = self.stop.send(());
    }
}

impl State {
    fn drain(&mut self) -> Vec<String> {
        let mut dialogs = Vec::new();
        while let Ok(update) = self.rx.try_recv() {
            match update {
                Update::Snapshots(Ok(views)) => {
                    self.views = views;
                    self.config_error = None;
                }
                Update::Snapshots(Err(error)) => {
                    self.config_error = Some(error);
                }
                Update::Finished(name, action, result) => {
                    self.busy.remove(&(name.clone(), action));
                    match result {
                        Ok(()) => {
                            self.errors.remove(&name);
                        }
                        Err(error) => {
                            let message = format!("{name}: {error}");
                            self.errors.insert(name, error);
                            dialogs.push(message);
                        }
                    }
                }
            }
        }
        dialogs
    }

    fn dispatch(&mut self, command: MenuCommand) -> Option<String> {
        match command {
            MenuCommand::Exit => {
                unsafe {
                    PostQuitMessage(0);
                }
                None
            }
            MenuCommand::Error(error) => Some(error),
            MenuCommand::Mount(view, Action::Status) => {
                let m = &view.mount;
                let mut text = format!(
                    "{}\n{}\n{}\n\nMode: {}\nConnection: {}\nPending: {}\nErrors: {}",
                    m.name,
                    m.saved.remote,
                    m.saved.dir.display(),
                    if m.saved.writable {
                        "write"
                    } else {
                        "read-only"
                    },
                    m.connection,
                    m.pending,
                    m.errors.len()
                );
                for error in &m.errors {
                    text.push_str(&format!("\n\n{error}"));
                }
                if let Some(error) = &m.status_error {
                    text.push_str(&format!("\n\nStatus unavailable: {error}"));
                }
                if let Some(error) = self.errors.get(&m.name) {
                    text.push_str(&format!("\n\nLast action: {error}"));
                }
                Some(text)
            }
            MenuCommand::Mount(view, action) => {
                let name = view.mount.name.clone();
                if !self.busy.insert((name.clone(), action)) {
                    return None;
                }
                let tx = self.tx.clone();
                thread::spawn(move || {
                    let result = perform(&view.mount, action).map_err(|e| format!("{e:#}"));
                    let _ = tx.send(Update::Finished(name, action, result));
                });
                None
            }
        }
    }
}

fn perform(mount: &MountSnapshot, action: Action) -> anyhow::Result<()> {
    match action {
        Action::Start => start_saved(&mount.name),
        Action::Stop => mounts::stop(&mount.name),
        Action::Refresh => mounts::refresh_mount(&mount.name).map(|_| ()),
        Action::Sync => mounts::synchronize(&mount.name).map(|_| ()),
        Action::OpenFolder => open_path(&mount.saved.dir),
        Action::ViewLog => open_path(&config::log_path(&mount.name)?),
        Action::Status => Ok(()),
    }
}

pub fn start_saved(name: &str) -> anyhow::Result<()> {
    if !config::Config::load()?.mounts.contains_key(name) {
        bail!("unknown saved mount");
    }
    if MountLock::is_held(name) {
        bail!("mount is already running");
    }
    let mut child = Command::new(std::env::current_exe()?)
        .args(["__mount", name])
        .env(
            "LAZY_SSHFS_STATE_DIR",
            std::path::absolute(config::state_dir()?)?,
        )
        .creation_flags(CREATE_NO_WINDOW.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting background provider")?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let instance_prefix = format!("Local\\lazy-sshfs-stop-{}-", child.id());
    loop {
        if child.try_wait()?.is_some() {
            let output = child.wait_with_output()?;
            if output.status.success() {
                return Ok(());
            }
            let error = String::from_utf8_lossy(&output.stderr);
            let log = config::log_path(name)?;
            bail!(
                "Could not start mount. Connect from a terminal first to confirm the host key and set up a key or SSH agent.\n\n{}\n{}\n\nLog: {}",
                error.trim(),
                log_tail(&log).unwrap_or_default(),
                log.display()
            );
        }
        let identity =
            std::fs::read_to_string(config::run_file(name, "instance")?).unwrap_or_default();
        let state =
            std::fs::read_to_string(config::run_file(name, "connection")?).unwrap_or_default();
        if identity.starts_with(&instance_prefix)
            && matches!(state.as_str(), "connected" | "disconnected")
        {
            // Dropping Child closes our handles; it does not terminate the provider.
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "provider is still starting; check Status and View log. It has been left running"
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn log_tail(path: &Path) -> anyhow::Result<String> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(8192)))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<_> = text.lines().collect();
    Ok(lines[lines.len().saturating_sub(12)..].join("\n"))
}

fn open_path(path: &Path) -> anyhow::Result<()> {
    if !path.exists() {
        bail!("{} does not exist", path.display());
    }
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe {
                CoUninitialize();
            }
        }
    }
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
    }
    let _apartment = Apartment;
    let path = HSTRING::from(path.as_os_str());
    let result = unsafe { ShellExecuteW(None, w!("open"), &path, None, None, SW_SHOWNORMAL) };
    if result.0 as isize <= 32 {
        bail!(
            "Windows could not open the path (shell error {})",
            result.0 as isize
        );
    }
    Ok(())
}

pub fn show_error(message: &str) {
    unsafe {
        MessageBoxW(
            None,
            &HSTRING::from(message),
            w!("Lazy SSHFS"),
            MB_OK | MB_ICONERROR,
        );
    }
}

pub fn run() -> anyhow::Result<()> {
    // Shell icon rectangles use physical screen coordinates. Create the owner window in
    // the same coordinate space so scaled and mixed-DPI displays do not shift its menus.
    let _dpi = DpiContext::enter()?;
    // Detach only our process; a terminal sharing this console stays open.
    unsafe {
        let _ = FreeConsole();
    }
    let _lock = match ExclusiveLock::try_acquire(&config::state_dir()?.join("tray.lock"))? {
        Some(lock) => lock,
        None => return Ok(()),
    };
    let icon = Icon::load()?;
    let (tx, rx) = mpsc::channel();
    let (stop, cancel) = mpsc::channel();
    let poll_tx = tx.clone();
    thread::spawn(move || {
        loop {
            let result = mounts::snapshots()
                .map(|mounts| {
                    mounts
                        .into_iter()
                        .map(|mount| View {
                            folder_exists: mount.saved.dir.is_dir(),
                            log_exists: config::log_path(&mount.name).is_ok_and(|p| p.is_file()),
                            mount,
                        })
                        .collect()
                })
                .map_err(|e| format!("{e:#}"));
            if poll_tx.send(Update::Snapshots(result)).is_err() {
                break;
            }
            match cancel.recv_timeout(Duration::from_secs(2)) {
                Err(mpsc::RecvTimeoutError::Timeout) => (),
                _ => break,
            }
        }
    });
    let taskbar_created = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) };
    if taskbar_created == 0 {
        return Err(windows::core::Error::from_win32().into());
    }
    let mut state = Box::new(State {
        views: Vec::new(),
        busy: BTreeSet::new(),
        errors: BTreeMap::new(),
        config_error: None,
        rx,
        tx,
        stop,
        icon: icon.handle,
        taskbar_created,
    });
    unsafe {
        let module = GetModuleHandleW(None)?;
        let class = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: HINSTANCE(module.0),
            lpszClassName: CLASS,
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 {
            return Err(windows::core::Error::from_win32().into());
        }
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            CLASS,
            w!("Lazy SSHFS"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            HINSTANCE(module.0),
            Some((&mut *state as *mut State).cast()),
        )?;
        let _window = Window(hwnd);
        add_icon(hwnd, icon.handle)?;
        if SetTimer(hwnd, 1, 250, None) == 0 {
            return Err(windows::core::Error::from_win32().into());
        }
        let mut msg = MSG::default();
        loop {
            let result = GetMessageW(&mut msg, None, 0, 0).0;
            if result == -1 {
                return Err(windows::core::Error::from_win32().into());
            }
            if result == 0 {
                break;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

struct DpiContext(DPI_AWARENESS_CONTEXT);
impl DpiContext {
    fn enter() -> anyhow::Result<Self> {
        let previous =
            unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
        // DPI_AWARENESS_CONTEXT_UNAWARE is -1, which is a valid previous context.
        if previous.0.is_null() {
            return Err(windows::core::Error::from_win32().into());
        }
        Ok(Self(previous))
    }
}
impl Drop for DpiContext {
    fn drop(&mut self) {
        unsafe {
            SetThreadDpiAwarenessContext(self.0);
        }
    }
}

struct Icon {
    handle: HICON,
    owned: bool,
}
impl Icon {
    fn load() -> anyhow::Result<Self> {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let path = std::path::PathBuf::from(root)
            .join("System32")
            .join("imageres.dll");
        let mut small = HICON::default();
        unsafe {
            if ExtractIconExW(
                &HSTRING::from(path.as_os_str()),
                -1043,
                None,
                Some(&mut small),
                1,
            ) > 0
                && !small.is_invalid()
            {
                return Ok(Self {
                    handle: small,
                    owned: true,
                });
            }
            Ok(Self {
                handle: LoadIconW(None, IDI_APPLICATION)?,
                owned: false,
            })
        }
    }
}
impl Drop for Icon {
    fn drop(&mut self) {
        if self.owned {
            unsafe {
                let _ = DestroyIcon(self.handle);
            }
        }
    }
}

struct Window(HWND);
impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            let nid = icon_data(self.0, HICON::default());
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            let _ = DestroyWindow(self.0);
        }
    }
}

fn icon_data(hwnd: HWND, icon: HICON) -> NOTIFYICONDATAW {
    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
        uCallbackMessage: CALLBACK,
        hIcon: icon,
        ..Default::default()
    };
    for (target, source) in nid.szTip.iter_mut().zip("Lazy SSHFS".encode_utf16()) {
        *target = source;
    }
    nid
}

fn add_icon(hwnd: HWND, icon: HICON) -> anyhow::Result<()> {
    let mut nid = icon_data(hwnd, icon);
    unsafe {
        if !Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
            bail!("could not add notification-area icon");
        }
        nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        if !Shell_NotifyIconW(NIM_SETVERSION, &nid).as_bool() {
            bail!("could not set notification-area icon version");
        }
    }
    Ok(())
}

// Native menus and dialogs pump nested messages. Never keep a reference to State across them.
unsafe extern "system" fn wndproc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        if message == WM_NCCREATE {
            let create = &*(lparam.0 as *const CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
        }
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut State;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, message, wparam, lparam);
        }
        if message == (*ptr).taskbar_created {
            if let Err(e) = add_icon(hwnd, (*ptr).icon) {
                show_error(&format!("{e:#}"));
            }
            return LRESULT(0);
        }
        match message {
            WM_TIMER => {
                let dialogs = (&mut *ptr).drain();
                for message in dialogs {
                    show_error(&message);
                }
                LRESULT(0)
            }
            CALLBACK => {
                let event = lparam.0 as u32 & 0xffff;
                if event == WM_CONTEXTMENU
                    || event == NIN_SELECT
                    || event == (NIN_SELECT | NINF_KEY)
                {
                    let menu = build_menu(&*ptr);
                    // WM_CONTEXTMENU leaves wParam undefined; only selection notifications
                    // provide a documented anchor. Prefer the actual icon rectangle below.
                    let point = (event != WM_CONTEXTMENU).then_some(POINT {
                        x: (wparam.0 as u16 as i16) as i32,
                        y: ((wparam.0 >> 16) as u16 as i16) as i32,
                    });
                    match menu.and_then(|menu| menu.show(hwnd, point)) {
                        Ok(Some(command)) => {
                            let is_status =
                                matches!(&command, MenuCommand::Mount(_, Action::Status));
                            let text = (&mut *ptr).dispatch(command);
                            if let Some(text) = text {
                                if is_status {
                                    MessageBoxW(
                                        hwnd,
                                        &HSTRING::from(text),
                                        w!("Lazy SSHFS status"),
                                        MB_OK | MB_ICONINFORMATION,
                                    );
                                } else {
                                    show_error(&text);
                                }
                            }
                        }
                        Ok(None) => (),
                        Err(e) => show_error(&format!("{e:#}")),
                    }
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            WM_NCDESTROY => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                DefWindowProcW(hwnd, message, wparam, lparam)
            }
            _ => DefWindowProcW(hwnd, message, wparam, lparam),
        }
    }
}

enum MenuCommand {
    Mount(Box<View>, Action),
    Error(String),
    Exit,
}

struct Menu(HMENU);
impl Menu {
    fn new() -> anyhow::Result<Self> {
        Ok(Self(unsafe { CreatePopupMenu()? }))
    }
    fn append(&self, flags: MENU_ITEM_FLAGS, id: usize, label: &str) -> anyhow::Result<()> {
        unsafe {
            AppendMenuW(self.0, flags, id, &HSTRING::from(label))?;
        }
        Ok(())
    }
}
impl Drop for Menu {
    fn drop(&mut self) {
        unsafe {
            let _ = DestroyMenu(self.0);
        }
    }
}

struct Popup {
    menu: Menu,
    commands: Vec<MenuCommand>,
}
impl Popup {
    fn item(
        &mut self,
        menu: &Menu,
        label: &str,
        enabled: bool,
        command: MenuCommand,
    ) -> anyhow::Result<()> {
        self.commands.push(command);
        menu.append(
            if enabled {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED
            },
            self.commands.len(),
            label,
        )
    }
    fn show(self, hwnd: HWND, anchor: Option<POINT>) -> anyhow::Result<Option<MenuCommand>> {
        unsafe {
            let icon = NOTIFYICONIDENTIFIER {
                cbSize: std::mem::size_of::<NOTIFYICONIDENTIFIER>() as u32,
                hWnd: hwnd,
                uID: 1,
                ..Default::default()
            };
            let rect = Shell_NotifyIconGetRect(&icon).ok();
            let point = if let Some(rect) = rect {
                POINT {
                    x: rect.left + (rect.right - rect.left) / 2,
                    y: rect.top,
                }
            } else if let Some(anchor) = anchor.filter(|p| p.x != -1 || p.y != -1) {
                anchor
            } else {
                let mut cursor = POINT::default();
                GetCursorPos(&mut cursor)?;
                cursor
            };
            let exclude = rect.map(|rect| TPMPARAMS {
                cbSize: std::mem::size_of::<TPMPARAMS>() as u32,
                rcExclude: rect,
            });
            let _ = SetForegroundWindow(hwnd);
            let id = TrackPopupMenuEx(
                self.menu.0,
                (TPM_RETURNCMD
                    | TPM_NONOTIFY
                    | TPM_RIGHTBUTTON
                    | TPM_CENTERALIGN
                    | TPM_BOTTOMALIGN
                    | TPM_VERTICAL
                    | TPM_WORKAREA)
                    .0,
                point.x,
                point.y,
                hwnd,
                exclude.as_ref().map(|p| p as *const TPMPARAMS),
            )
            .0 as usize;
            let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
            let nid = icon_data(hwnd, HICON::default());
            let _ = Shell_NotifyIconW(NIM_SETFOCUS, &nid);
            Ok(if id == 0 {
                None
            } else {
                self.commands.into_iter().nth(id - 1)
            })
        }
    }
}

fn enabled(view: &View, action: Action, busy: &BTreeSet<(String, Action)>) -> bool {
    let m = &view.mount;
    let doing = |a| busy.contains(&(m.name.clone(), a));
    let transitioning = doing(Action::Start)
        || doing(Action::Stop)
        || matches!(m.connection.as_str(), "starting" | "stopping");
    match action {
        Action::Status => true,
        Action::Start => !m.running && !transitioning,
        Action::Stop => m.running && !doing(Action::Stop) && m.connection != "stopping",
        Action::OpenFolder => view.folder_exists,
        Action::ViewLog => view.log_exists,
        Action::Refresh => m.running && !transitioning && !doing(Action::Refresh),
        Action::Sync => m.running && m.saved.writable && !transitioning && !doing(Action::Sync),
    }
}

fn build_menu(state: &State) -> anyhow::Result<Popup> {
    let mut popup = Popup {
        menu: Menu::new()?,
        commands: Vec::new(),
    };
    if let Some(error) = &state.config_error {
        popup.commands.push(MenuCommand::Error(error.clone()));
        popup.menu.append(
            MF_STRING,
            popup.commands.len(),
            "Unable to read saved mounts…",
        )?;
    }
    if state.views.is_empty() {
        popup.menu.append(
            MF_STRING | MF_GRAYED,
            0,
            "No saved mount. Create one using the CLI",
        )?;
    }
    for view in &state.views {
        let submenu = Menu::new()?;
        let mount = &view.mount;
        let connection = if state.busy.contains(&(mount.name.clone(), Action::Stop)) {
            "stopping"
        } else if state.busy.contains(&(mount.name.clone(), Action::Start)) {
            "starting"
        } else {
            &mount.connection
        };
        let unavailable = if mount.status_error.is_some() {
            " (status unavailable)"
        } else {
            ""
        };
        let label = format!(
            "{} - {connection}{unavailable}",
            mount.name.replace('&', "&&")
        );
        for (label, action) in [
            ("Status…", Action::Status),
            (
                if mount.running { "Stop" } else { "Start" },
                if mount.running {
                    Action::Stop
                } else {
                    Action::Start
                },
            ),
            ("Open folder", Action::OpenFolder),
            ("Refresh", Action::Refresh),
            ("Sync", Action::Sync),
            ("View log", Action::ViewLog),
        ] {
            popup.item(
                &submenu,
                label,
                enabled(view, action, &state.busy),
                MenuCommand::Mount(Box::new(view.clone()), action),
            )?;
        }
        popup.menu.append(MF_POPUP, submenu.0.0 as usize, &label)?;
        std::mem::forget(submenu); // parent menu owns it now
    }
    popup.menu.append(MF_SEPARATOR, 0, "")?;
    popup.commands.push(MenuCommand::Exit);
    popup.menu.append(
        MF_STRING,
        popup.commands.len(),
        "Exit tray (mounts keep running)",
    )?;
    Ok(popup)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view() -> View {
        View {
            mount: MountSnapshot {
                name: "dev".into(),
                saved: config::MountConfig {
                    remote: "dev:/srv".into(),
                    dir: "C:\\mount".into(),
                    port: None,
                    ssh: None,
                    options: vec![],
                    refresh_every: None,
                    writable: true,
                },
                running: false,
                connection: "stopped".into(),
                pending: 0,
                errors: vec![],
                status_error: None,
            },
            folder_exists: true,
            log_exists: false,
        }
    }

    #[test]
    fn menu_actions_follow_state_mode_and_pending_operations() {
        let mut v = view();
        let mut busy = BTreeSet::new();
        assert!(enabled(&v, Action::Start, &busy));
        assert!(!enabled(&v, Action::Stop, &busy));
        assert!(!enabled(&v, Action::Refresh, &busy));
        assert!(!enabled(&v, Action::ViewLog, &busy));
        v.mount.running = true;
        v.mount.connection = "connected".into();
        assert!(enabled(&v, Action::Stop, &busy));
        assert!(enabled(&v, Action::Sync, &busy));
        busy.insert(("dev".into(), Action::Sync));
        assert!(!enabled(&v, Action::Sync, &busy));
        assert!(enabled(&v, Action::Stop, &busy));
        busy.clear();
        v.mount.saved.writable = false;
        assert!(!enabled(&v, Action::Sync, &busy));
        v.mount.connection = "starting".into();
        assert!(!enabled(&v, Action::Refresh, &busy));
        assert!(enabled(&v, Action::Stop, &busy));
    }

    #[test]
    fn action_failure_is_retained_without_losing_other_mounts() {
        let (tx, rx) = mpsc::channel();
        let (stop, _cancel) = mpsc::channel();
        let mut state = State {
            views: vec![view(), view()],
            busy: BTreeSet::new(),
            errors: BTreeMap::new(),
            config_error: None,
            rx,
            tx: tx.clone(),
            stop,
            icon: HICON::default(),
            taskbar_created: 0,
        };
        tx.send(Update::Finished(
            "dev".into(),
            Action::Start,
            Err("authentication failed".into()),
        ))
        .unwrap();
        assert_eq!(state.drain().len(), 1);
        assert_eq!(state.views.len(), 2);
        assert!(state.errors.contains_key("dev"));
        let popup = build_menu(&state).unwrap();
        state.views.clear(); // A menu already open must keep its original command targets.
        let command = popup
            .commands
            .into_iter()
            .find(|c| matches!(c, MenuCommand::Mount(_, Action::Status)))
            .unwrap();
        let status = state.dispatch(command).unwrap();
        assert!(status.starts_with("dev\n"));
        assert!(status.contains("authentication failed"));
    }
}
