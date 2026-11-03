//! Harness for the integration tests: a test SSH server, remote scratch folders, and mounts
//! that clean up after themselves. See tests/README.md for setting up a server.

#![allow(dead_code)] // each test binary uses a different part

use std::{
    env, fs,
    io::Write,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    thread,
    time::{Duration, Instant},
};

const SSH: &str = r"C:\Windows\System32\OpenSSH\ssh.exe";

/// The names Windows can't hold, case collisions, symlinks of every kind and a FIFO, plus
/// `sub/deeper/leaf.txt`. Each `name: …` file holds its own remote name.
pub const FIXTURE: &str = r#"
mkdir -p sub/deeper
for n in "a:b" "what?" 'back\slash' "trailing." "trailing " "CON" "nul.txt" "README" "readme" "Readme" $'tab\tin'; do
    printf 'name: %s\n' "$n" > "$n"
done
printf 'latin1\n' > "$(printf 'caf\xe9')"
printf 'plain file\n' > plain.txt
ln -s . self
ln -s missing broken
ln -s plain.txt link-to-file
ln -s sub link-to-dir
mkfifo fifo
printf 'deep\n' > sub/deeper/leaf.txt
"#;
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x40000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x400000;

/// The server's settings, or skip the test when none are configured.
#[macro_export]
macro_rules! server_or_skip {
    () => {
        match common::Server::from_env() {
            Some(server) => server,
            None => {
                eprintln!("skipped: set LAZY_SSHFS_TEST_REMOTE to run (see tests/README.md)");
                return;
            }
        }
    };
}

pub struct Server {
    /// `[user@]host`.
    pub destination: String,
    pub port: Option<u16>,
    pub options: Vec<String>,
}

impl Server {
    /// Optional second account on the same host, using the primary SSH settings.
    pub fn second_account(&self) -> Option<Server> {
        let destination = env::var("LAZY_SSHFS_TEST_REMOTE_2").ok()?;
        let (first_user, first_host) = self
            .destination
            .rsplit_once('@')
            .expect("LAZY_SSHFS_TEST_REMOTE must include user@host for the two-account test");
        let (second_user, second_host) = destination
            .rsplit_once('@')
            .expect("LAZY_SSHFS_TEST_REMOTE_2 must include user@host");
        assert_eq!(
            first_host, second_host,
            "account fixtures must use the same host"
        );
        assert_ne!(
            first_user, second_user,
            "account fixtures need distinct usernames"
        );
        Some(Server {
            destination,
            port: self.port,
            options: self.options.clone(),
        })
    }

    /// `LAZY_SSHFS_TEST_REMOTE` (required), `LAZY_SSHFS_TEST_PORT`, and
    /// `LAZY_SSHFS_TEST_OPTIONS` (ssh `-o` options separated by `;`).
    pub fn from_env() -> Option<Server> {
        let destination = env::var("LAZY_SSHFS_TEST_REMOTE").ok()?;
        let port = env::var("LAZY_SSHFS_TEST_PORT")
            .ok()
            .map(|p| p.parse().expect("port"));
        let options = env::var("LAZY_SSHFS_TEST_OPTIONS")
            .map(|o| {
                o.split(';')
                    .filter(|o| !o.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        Some(Server {
            destination,
            port,
            options,
        })
    }

    /// Options as both ssh and lazy-sshfs take them.
    fn ssh_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(port) = self.port {
            args.extend(["-p".into(), port.to_string()]);
        }
        for option in &self.options {
            args.extend(["-o".into(), option.clone()]);
        }
        args
    }

    /// Runs a bash script on the server and returns its stdout; panics if it fails.
    pub fn run(&self, script: &str) -> Vec<u8> {
        // ssh exits with 255 when it can't connect, which happens when parallel tests open
        // more connections at once than sshd's MaxStartups allows; try again.
        let mut attempt = 0;
        let out = loop {
            let mut child = Command::new(SSH)
                .args(self.ssh_args())
                .args(["-oBatchMode=yes", "--", &self.destination, "bash", "-s"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("starting ssh");
            child
                .stdin
                .take()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            attempt += 1;
            if out.status.code() != Some(255) || attempt == 5 {
                break out;
            }
            thread::sleep(Duration::from_millis(300 * attempt));
        };
        assert!(
            out.status.success(),
            "remote script failed ({}):\n{script}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    /// A fresh folder on the server, deleted when dropped.
    pub fn scratch(&self) -> RemoteDir<'_> {
        let path = String::from_utf8(self.run("mktemp -d /tmp/lazy-sshfs-test.XXXXXX"))
            .unwrap()
            .trim()
            .to_string();
        RemoteDir { server: self, path }
    }

    /// Runs lazy-sshfs with this server's ssh options and `state` as its state folder.
    pub fn lazy(&self, state: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_lazy-sshfs"))
            .env("LAZY_SSHFS_STATE_DIR", state)
            .args(self.ssh_args())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("running lazy-sshfs")
    }
}

pub struct RemoteDir<'a> {
    server: &'a Server,
    pub path: String,
}

impl RemoteDir<'_> {
    /// Runs a bash script inside the folder.
    pub fn run(&self, script: &str) -> Vec<u8> {
        self.server
            .run(&format!("set -e\ncd '{}'\n{script}", self.path))
    }

    /// `[user@]host:path` for lazy-sshfs.
    pub fn remote(&self) -> String {
        format!("{}:{}", self.server.destination, self.path)
    }
}

impl Drop for RemoteDir<'_> {
    fn drop(&mut self) {
        _ = std::panic::catch_unwind(|| {
            self.server.run(&format!(
                "chmod -R u+rwX '{}' 2>/dev/null; rm -rf '{}'",
                self.path, self.path
            ))
        });
    }
}

/// A local folder for one test, deleted when dropped.
pub struct LocalDir(pub PathBuf);

impl LocalDir {
    /// Under %TEMP%, for state and logs.
    pub fn new(name: &str) -> LocalDir {
        LocalDir::under(&env::temp_dir(), name)
    }

    /// Under %USERPROFILE%: Windows hides sync roots inside AppData, %TEMP% included.
    pub fn for_mount(name: &str) -> LocalDir {
        LocalDir::under(Path::new(&env::var_os("USERPROFILE").unwrap()), name)
    }

    fn under(base: &Path, name: &str) -> LocalDir {
        let dir = base.join("lazy-sshfs-tests").join(name);
        _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        LocalDir(dir)
    }
}

impl Drop for LocalDir {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.0);
        // The shared `lazy-sshfs-tests` folder goes with the last test using it.
        _ = fs::remove_dir(self.0.parent().unwrap());
    }
}

/// A unique mount name per test, so tests can run in parallel.
pub fn unique_name(test: &str) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    format!(
        "lazy-test-{test}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// A running `lazy-sshfs mount`, stopped and unmounted when dropped.
pub struct Mount<'a> {
    server: &'a Server,
    pub name: String,
    pub dir: PathBuf,
    pub state: PathBuf,
    console: PathBuf,
    child: Option<Child>,
    unmounted: bool,
    // Dropped after `drop` unmounts.
    _scratch: LocalDir,
    _parent: LocalDir,
}

impl<'a> Mount<'a> {
    pub fn start(server: &'a Server, remote: &RemoteDir, test: &str, extra: &[&str]) -> Mount<'a> {
        let name = unique_name(test);
        Self::start_in(server, remote, test, Some(&name), None, extra)
    }

    /// Share saved mounts/runtime state; omit `name` to exercise the default naming.
    pub fn start_in(
        server: &'a Server,
        remote: &RemoteDir,
        test: &str,
        name: Option<&str>,
        state: Option<&Path>,
        extra: &[&str],
    ) -> Mount<'a> {
        let scratch_name = unique_name(test);
        let explicit_name = name.is_some();
        let name = name.map(str::to_owned).unwrap_or_else(|| {
            server
                .destination
                .chars()
                .filter(|c| !matches!(c, '[' | ']'))
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect()
        });
        assert!(
            !is_registered(&name),
            "test mount {name:?} already exists; refusing to touch it"
        );
        let scratch = LocalDir::new(&scratch_name);
        let parent = LocalDir::for_mount(&scratch_name);
        let mut mount = Mount {
            server,
            dir: parent.0.join("mount"),
            state: state
                .map(Path::to_path_buf)
                .unwrap_or_else(|| scratch.0.join("state")),
            console: scratch.0.join("console.log"),
            name,
            child: None,
            unmounted: false,
            _scratch: scratch,
            _parent: parent,
        };
        let remote = remote.remote();
        let name = mount.name.clone();
        let dir = mount.dir.to_string_lossy().into_owned();
        let mut args = vec!["mount", &remote, "--dir", &dir];
        if explicit_name {
            args.extend(["--name", &name]);
        }
        args.extend_from_slice(extra);
        mount.spawn(&args);
        mount
    }

    /// Starts `lazy-sshfs <args>` as this mount's process and waits until it has mounted.
    pub fn spawn(&mut self, args: &[&str]) {
        for attempt in 1.. {
            let console = fs::File::create(&self.console).unwrap();
            let child = Command::new(env!("CARGO_BIN_EXE_lazy-sshfs"))
                .env("LAZY_SSHFS_STATE_DIR", &self.state)
                .args(self.server.ssh_args())
                .args(args)
                .stdin(Stdio::null())
                .stdout(console.try_clone().unwrap())
                .stderr(console)
                .spawn()
                .expect("starting lazy-sshfs mount");
            self.child = Some(child);
            let deadline = Instant::now() + Duration::from_secs(30);
            let exited = loop {
                if self.console().contains(" mounted ") {
                    return;
                }
                if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                    break Some(status);
                }
                if Instant::now() >= deadline {
                    break None;
                }
                thread::sleep(Duration::from_millis(100));
            };
            // As in Server::run, sshd may turn away connections when tests crowd it.
            let crowded = self.console().contains("ssh exited (exit code: 255)");
            assert!(
                exited.is_some() && crowded && attempt < 5,
                "mount did not start ({exited:?}):\n{}",
                self.console()
            );
            self.child = None;
            thread::sleep(Duration::from_millis(300 * attempt));
        }
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.dir.join(relative)
    }

    /// Everything the mount printed so far.
    pub fn console(&self) -> String {
        fs::read_to_string(&self.console).unwrap_or_default()
    }

    /// Runs another lazy-sshfs command against this mount's state.
    pub fn cli(&self, args: &[&str]) -> Output {
        self.server.lazy(&self.state, args)
    }

    pub fn pid(&self) -> u32 {
        self.child.as_ref().expect("running").id()
    }

    pub fn stop(&mut self) {
        stdout(&self.cli(&["stop", &self.name]));
        if let Some(mut child) = self.child.take() {
            wait_for(
                "provider to exit after stop",
                Duration::from_secs(5),
                || child.try_wait().unwrap().is_some(),
            );
        }
    }

    /// The same saved-only worker used by the tray, without a console window.
    pub fn start_background(&mut self) {
        use std::os::windows::process::CommandExt;
        assert!(self.child.is_none());
        let console = fs::File::create(&self.console).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_lazy-sshfs"))
            .env("LAZY_SSHFS_STATE_DIR", &self.state)
            .args(["__mount", &self.name])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(console)
            .spawn()
            .unwrap();
        let identity = format!("Local\\lazy-sshfs-stop-{}-", child.id());
        wait_for(
            "background provider readiness",
            Duration::from_secs(30),
            || {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "background start failed: {}",
                    self.console()
                );
                fs::read_to_string(
                    self.state
                        .join("run")
                        .join(format!("{}.instance", self.name)),
                )
                .is_ok_and(|s| s.starts_with(&identity))
                    && fs::read_to_string(
                        self.state
                            .join("run")
                            .join(format!("{}.connection", self.name)),
                    )
                    .is_ok_and(|s| s == "connected")
            },
        );
        self.child = Some(child);
    }

    /// Stops the mount process, like a crash (Ctrl+C can't be sent to it).
    pub fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            _ = child.kill();
            _ = child.wait();
        }
    }

    pub fn unmount_clean(&mut self) {
        self.kill();
        stdout(&self.cli(&["unmount", &self.name]));
        self.unmounted = true;
    }

    /// The ssh.exe this mount is running, if any.
    pub fn ssh_pid(&self) -> Option<u32> {
        let script = format!(
            "(Get-CimInstance Win32_Process -Filter \"ParentProcessId={} and Name='ssh.exe'\").ProcessId",
            self.pid()
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .lines()
            .next()?
            .parse()
            .ok()
    }
}

impl Drop for Mount<'_> {
    fn drop(&mut self) {
        if self.unmounted {
            return;
        }
        if thread::panicking() {
            eprintln!("mount console:\n{}", self.console());
        }
        self.kill();
        let out = self.cli(&["unmount", &self.name, "--discard-local"]);
        if thread::panicking() {
            return;
        }
        assert!(
            out.status.success(),
            "unmount failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !is_registered(&self.name),
            "unmount left {} registered",
            self.name
        );
    }
}

/// Whether Windows still has a LazySSHFS sync root of this name, straight from the registry
/// (Windows' own lookups miss some roots).
pub fn is_registered(name: &str) -> bool {
    let out = Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager",
        ])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).lines().any(|key| {
        key.starts_with(r"HKEY_LOCAL_MACHINE\")
            && key.contains("\\LazySSHFS!")
            && key
                .to_lowercase()
                .ends_with(&format!("!{}", name.to_lowercase()))
    })
}

/// Polls `check` until it holds; panics after `timeout`.
pub fn wait_for(what: &str, timeout: Duration, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(100));
    }
}

/// Whether the file's data is on this machine, from its attributes (reads nothing).
pub fn is_local(path: &Path) -> bool {
    let attributes = fs::metadata(path).unwrap().file_attributes();
    attributes
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        == 0
}

/// Runs `attrib` (for the pinned / unpinned attributes Explorer's menu sets).
pub fn attrib(flags: &[&str], path: &Path) {
    let status = Command::new("attrib")
        .args(flags)
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "attrib {flags:?} {}", path.display());
}

/// What Explorer's "Free up space" does, then waits for the data to be gone.
pub fn free_up(path: &Path) {
    attrib(&["-P", "+U"], path);
    wait_for("the file to be freed up", Duration::from_secs(10), || {
        !is_local(path)
    });
}

pub fn stdout(out: &Output) -> String {
    assert!(
        out.status.success(),
        "lazy-sshfs failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}
