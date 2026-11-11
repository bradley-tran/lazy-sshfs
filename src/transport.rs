//! Runs the SFTP subsystem through the system `ssh.exe`, the way sshfs does on Linux, so
//! `~/.ssh/config`, the agent, ProxyJump and known_hosts all behave exactly as for `ssh`.

use std::{
    io,
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, RwLock},
};

use crate::sftp::{self, Sftp};

/// Windows' own OpenSSH client. Git for Windows puts its MSYS `ssh.exe` first on PATH, but that
/// one uses MSYS paths and its own agent, so prefer this.
const SYSTEM_SSH: &str = r"C:\Windows\System32\OpenSSH\ssh.exe";

/// Where to connect: `[user@]host[:path]`, where host may be a `~/.ssh/config` alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub destination: String,
    /// Empty means the login directory.
    pub path: String,
}

impl Remote {
    pub fn parse(spec: &str) -> Result<Self, String> {
        // `[::1]:path` style IPv6 literals keep their colons.
        let host_end = match spec.find('[') {
            Some(open) => open + spec[open..].find(']').ok_or("missing ] in IPv6 address")?,
            None => 0,
        };
        let split = spec[host_end..].find(':').map(|i| host_end + i);
        let (destination, path) = match split {
            Some(i) => (&spec[..i], &spec[i + 1..]),
            None => (spec, ""),
        };
        if destination.is_empty() || destination.ends_with('@') {
            return Err(format!("no host in {spec:?}"));
        }
        Ok(Remote {
            destination: destination.to_string(),
            path: path.to_string(),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct SshOptions {
    /// `ssh.exe` to run; defaults to Windows' OpenSSH, then whatever `ssh` is on PATH.
    pub program: Option<PathBuf>,
    pub port: Option<u16>,
    /// Passes `-v` to ssh.
    pub verbose: bool,
    /// Extra `-o` options for ssh, e.g. `UserKnownHostsFile=...`.
    pub options: Vec<String>,
    /// No console or authentication prompts for a tray-started provider.
    pub background: bool,
}

/// An SFTP session over a running `ssh.exe`; dropping it ends the process.
pub struct Session {
    pub sftp: Sftp,
    child: Child,
}

impl Session {
    pub fn connect(destination: &str, opts: &SshOptions) -> anyhow::Result<Self> {
        let mut cmd = ssh_command(destination, opts);
        crate::askpass::configure(&mut cmd, opts.background)?;
        if opts.background {
            cmd.stderr(Stdio::from(crate::logging::stderr_file()?));
        }
        let program = cmd.get_program().to_owned();
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow::anyhow!("starting {}: {e}", program.to_string_lossy()))?;
        let stdout = child.stdout.take().expect("stdout is piped");
        let stdin = child.stdin.take().expect("stdin is piped");
        match Sftp::new(stdout, stdin) {
            Ok(sftp) => Ok(Session { sftp, child }),
            Err(e) => Err(handshake_error(&mut child, e)),
        }
    }
}

fn ssh_command(destination: &str, opts: &SshOptions) -> Command {
    let program = opts.program.clone().unwrap_or_else(|| {
        let system = PathBuf::from(SYSTEM_SSH);
        if system.exists() {
            system
        } else {
            PathBuf::from("ssh")
        }
    });
    let mut cmd = Command::new(&program);
    if opts.background {
        // OpenSSH takes the first value, including when saved options say BatchMode=no.
        cmd.arg("-oBatchMode=yes");
        cmd.creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0);
    }
    // ssh keeps the first value it sees for an option, so the user's go before ours.
    for option in &opts.options {
        cmd.arg(format!("-o{option}"));
    }
    // As sshfs: no X11 or agent forwarding, no port forwards from config, no tty, and
    // keepalives so a dead link is noticed instead of hanging. A bounded connect so a
    // reconnect attempt can't stall for minutes.
    cmd.args(["-x", "-a", "-T", "-oClearAllForwardings=yes"])
        .args(["-oServerAliveInterval=15", "-oServerAliveCountMax=3"])
        .arg("-oConnectTimeout=15");
    if let Some(port) = opts.port {
        cmd.arg("-p").arg(port.to_string());
    }
    if opts.verbose {
        cmd.arg("-v");
    }
    // `--` so a destination starting with `-` can't be taken as an option.
    cmd.args(["-s", "--", destination, "sftp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // ssh's prompts and errors go straight to the user's console.
        .stderr(Stdio::inherit());

    cmd
}

impl Drop for Session {
    fn drop(&mut self) {
        _ = self.child.kill();
        _ = self.child.wait();
    }
}

/// The session a mount currently uses, replaced by [Link::reconnect] after it drops. Requests
/// in flight keep the old session alive until they finish.
pub struct Link {
    destination: String,
    opts: SshOptions,
    current: RwLock<Arc<Session>>,
}

impl Link {
    pub fn new(destination: String, opts: SshOptions, session: Session) -> Self {
        Link {
            destination,
            opts,
            current: RwLock::new(Arc::new(session)),
        }
    }

    /// The session, if it is still connected.
    pub fn session(&self) -> Option<Arc<Session>> {
        let session = self.current.read().unwrap().clone();
        session.sftp.disconnected().is_none().then_some(session)
    }

    /// Why the session ended, if it has.
    pub fn down(&self) -> Option<String> {
        self.current.read().unwrap().sftp.disconnected()
    }

    /// Opens a new session in place of the current one.
    pub fn reconnect(&self) -> anyhow::Result<()> {
        let session = Session::connect(&self.destination, &self.opts)?;
        *self.current.write().unwrap() = Arc::new(session);
        Ok(())
    }
}

/// A failed handshake usually means ssh itself gave up (auth, host key, DNS); say so.
fn handshake_error(child: &mut Child, e: sftp::Error) -> anyhow::Error {
    let eof = matches!(&e, sftp::Error::Io(io) if io.kind() == io::ErrorKind::UnexpectedEof);
    match child.wait() {
        Ok(status) if eof => anyhow::anyhow!("ssh exited ({status}) before SFTP started"),
        _ => {
            _ = child.kill();
            anyhow::anyhow!("SFTP handshake failed: {e}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_authentication_policy_precedes_saved_overrides() {
        let mut options = SshOptions {
            background: true,
            options: vec!["BatchMode=no".into(), "Port=2222".into()],
            ..Default::default()
        };
        let command = ssh_command("dev", &options);
        let args: Vec<_> = command
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            &args[..3],
            ["-oBatchMode=yes", "-oBatchMode=no", "-oPort=2222"]
        );
        options.background = false;
        let command = ssh_command("dev", &options);
        assert_eq!(command.get_args().next().unwrap(), "-oBatchMode=no");
    }

    fn parse(spec: &str) -> (String, String) {
        let r = Remote::parse(spec).unwrap();
        (r.destination, r.path)
    }

    #[test]
    fn parses_remote_specs() {
        assert_eq!(parse("Dev"), ("Dev".into(), "".into()));
        assert_eq!(parse("Dev:/etc"), ("Dev".into(), "/etc".into()));
        assert_eq!(
            parse("me@host:rel/dir"),
            ("me@host".into(), "rel/dir".into())
        );
        assert_eq!(parse("host:"), ("host".into(), "".into()));
        assert_eq!(parse("[::1]:/tmp"), ("[::1]".into(), "/tmp".into()));
        assert_eq!(parse("me@[fe80::1]"), ("me@[fe80::1]".into(), "".into()));
    }

    #[test]
    fn rejects_missing_host() {
        assert!(Remote::parse(":/etc").is_err());
        assert!(Remote::parse("me@:/etc").is_err());
        assert!(Remote::parse("[::1").is_err());
    }
}
