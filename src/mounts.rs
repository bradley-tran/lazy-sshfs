//! Mount lifecycle, snapshots, and controls shared by the CLI and tray manager.

use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};

use crate::{
    config::{self, Config, MountConfig, MountLock},
    logging,
    provider::Provider,
    runtime::{self, Instance, StopTarget},
    sftp::FileType,
    sync_root::{self, MountSource},
    transport::{Link, Remote, Session, SshOptions},
    writeback::{self, Writeback},
};

const RECONNECT_FIRST: Duration = Duration::from_secs(2);
const RECONNECT_MAX: Duration = Duration::from_secs(60);
/// How long `refresh` waits for the mount to report back.
const REFRESH_WAIT: Duration = Duration::from_secs(600);

pub struct MountArgs {
    /// A saved mount's name, or `[user@]host[:path]`.
    pub target: String,
    pub name: Option<String>,
    pub dir: Option<PathBuf>,
    pub refresh_every: Option<u64>,
    pub ssh: SshOptions,
    pub writable: Option<bool>,
}

pub fn mount(args: MountArgs) -> anyhow::Result<()> {
    mount_impl(args, false)
}

pub fn mount_background(name: &str) -> anyhow::Result<()> {
    config::run_file(name, "instance")?;
    logging::quiet();
    mount_impl(
        MountArgs {
            target: name.into(),
            name: None,
            dir: None,
            refresh_every: None,
            ssh: SshOptions::default(),
            writable: None,
        },
        true,
    )
}

fn mount_impl(args: MountArgs, background: bool) -> anyhow::Result<()> {
    let mut config = Config::load()?;
    let (name, mut saved) = if background {
        (
            args.target.clone(),
            config
                .mounts
                .get(&args.target)
                .context("unknown saved mount")?
                .clone(),
        )
    } else {
        resolve(&config, &args)?
    };
    if let Some(writable) = args.writable {
        saved.writable = writable;
    }
    // Options given now replace the saved ones and are saved with the mount.
    if args.ssh.port.is_some() {
        saved.port = args.ssh.port;
    }
    if args.ssh.program.is_some() {
        saved.ssh = args.ssh.program.clone();
    }
    if !args.ssh.options.is_empty() {
        saved.options = args.ssh.options.clone();
    }
    if args.refresh_every.is_some() {
        saved.refresh_every = args.refresh_every.filter(|&secs| secs > 0);
    }
    if let Some(dir) = &args.dir {
        saved.dir = std::path::absolute(dir)?;
    }

    let _lock = MountLock::acquire(&name)?;
    let log_path = config::log_path(&name)?;
    logging::to_file(&log_path).with_context(|| format!("opening {}", log_path.display()))?;
    log!("starting mount {name} (log: {})", log_path.display());
    let instance = Instance::new(&name)?;
    let (tx, rx) = mpsc::channel();
    if !background {
        ctrlc::set_handler(move || _ = tx.send(()))?;
    }

    let remote = Remote::parse(&saved.remote).map_err(anyhow::Error::msg)?;
    let opts = SshOptions {
        program: saved.ssh.clone(),
        port: saved.port,
        verbose: args.ssh.verbose,
        options: saved.options.clone(),
        background,
    };
    let session = Session::connect(&remote.destination, &opts)?;
    if instance.stopping() || rx.try_recv().is_ok() {
        return Ok(());
    }
    if saved.writable {
        writeback::require_atomic(&session.sftp)?;
    }
    let root = session
        .sftp
        .realpath(if remote.path.is_empty() {
            b"."
        } else {
            remote.path.as_bytes()
        })
        .with_context(|| format!("resolving {:?}", remote.path))?;
    let attrs = session
        .sftp
        .stat(&root)
        .with_context(|| format!("stat {}", show(&root)))?;
    if attrs.file_type() != FileType::Dir {
        bail!("{} is not a directory", show(&root));
    }

    let source = MountSource {
        destination: remote.destination.clone(),
        remote_root: root.clone(),
    };
    if instance.stopping() || rx.try_recv().is_ok() {
        return Ok(());
    }
    sync_root::ensure_registered(&name, &saved.dir, &source)?;
    if config.mounts.get(&name) != Some(&saved) {
        config.mounts.insert(name.clone(), saved.clone());
        config.save()?;
    }

    // M0: without blocking implicit hydration, antivirus scanning our own handles re-downloads
    // files we just freed up.
    let link = Link::new(remote.destination.clone(), opts, session);
    let writeback = if saved.writable {
        Some(Arc::new(Writeback::new(&name, &saved.dir)?))
    } else {
        None
    };
    let connection = cloud_filter::root::Session::new()
        .block_implicit_hydration()
        .connect(
            &saved.dir,
            Provider::new(link, root, saved.dir.clone(), writeback),
        )
        .context("connecting to the sync root")?;
    log!(
        "mounted {} at {} (Ctrl+C to stop)",
        sync_root::describe(&source),
        saved.dir.display()
    );

    instance.state("connected")?;
    let provider = connection.filter();
    let cancel = AtomicBool::new(false);
    let refreshing = AtomicBool::new(false);
    let syncing = AtomicBool::new(false);
    let every = saved.refresh_every.map(Duration::from_secs);
    thread::scope(|scope| {
        // Also cancel workers if a runtime-file error unwinds the control loop.
        struct CancelOnDrop<'a>(&'a AtomicBool);
        impl Drop for CancelOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let _cancel_on_drop = CancelOnDrop(&cancel);
        match sync_root::thumbnail_endpoint(&name) {
            Ok((pipe, sid)) => provider.serve_thumbnails(scope, pipe, sid, &cancel),
            Err(e) => log!("!! thumbnails unavailable: {e:#}"),
        }
        let mut reconnect = Reconnect::new();
        let mut next_refresh = every.map(|every| Instant::now() + every);
        loop {
            if rx.recv_timeout(Duration::from_secs(1)).is_ok() || instance.stopping() {
                cancel.store(true, Ordering::Relaxed);
                log!("stopping; downloaded files stay available offline");
                if let Some(w) = &provider.writeback {
                    w.connected(false);
                }
                instance.state("stopping")?;
                return Ok(());
            }
            reconnect.tick(provider.link());
            let connected = provider.link().session().is_some();
            if let Some(w) = &provider.writeback {
                w.connected(connected);
            }
            let state = if connected {
                "connected"
            } else {
                "disconnected"
            };
            let path = config::run_file(&name, "connection")?;
            if std::fs::read_to_string(&path).ok().as_deref() != Some(state) {
                instance.state(state)?;
            }
            if !syncing.load(Ordering::Relaxed) {
                let request = config::run_file(&name, "sync")?;
                let token = std::fs::read_to_string(&request).ok();
                if token.as_ref().is_some_and(|t| {
                    t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                }) {
                    std::fs::remove_file(&request)?;
                    log!("!! discarded invalid sync request");
                    continue;
                }
                let due = provider.writeback.as_ref().is_some_and(|w| w.due());
                if token.is_some() || due {
                    if token.is_some() {
                        std::fs::remove_file(&request)?;
                    }
                    syncing.store(true, Ordering::Relaxed);
                    let (syncing, cancel, name) = (&syncing, &cancel, &name);
                    scope.spawn(move || {
                        let result = (|| -> anyhow::Result<()> {
                            let w = provider
                                .writeback
                                .as_ref()
                                .context("mount is read-only; remount with --write")?;
                            w.active.store(true, Ordering::Relaxed);
                            let deadline = Instant::now() + REFRESH_WAIT;
                            loop {
                                if cancel.load(Ordering::Relaxed) {
                                    bail!("mount is stopping; changes remain queued");
                                }
                                w.cycle(provider)?;
                                let status = writeback::status(name)?;
                                if token.is_none() || status.pending == 0 {
                                    break;
                                }
                                if !status.errors.is_empty() && !status.retryable {
                                    bail!("{}", status.errors.join("\n"));
                                }
                                if Instant::now() >= deadline {
                                    bail!("sync timed out; changes remain queued");
                                }
                                thread::sleep(Duration::from_millis(100));
                            }
                            Ok(())
                        })();
                        if let Some(w) = &provider.writeback {
                            if let Err(e) = &result {
                                w.error(&format!("{e:#}"));
                            }
                            w.active.store(false, Ordering::Relaxed);
                        }
                        if let Some(token) = token {
                            let outcome = match result {
                                Ok(()) => "ok: synchronized".into(),
                                Err(e) => format!("error: {e:#}"),
                            };
                            if let Ok(path) = config::run_file(name, &format!("synced-{token}")) {
                                let tmp = path.with_extension("tmp");
                                if std::fs::write(&tmp, outcome).is_ok() {
                                    let _ = std::fs::rename(tmp, path);
                                }
                            }
                        }
                        syncing.store(false, Ordering::Relaxed);
                    });
                }
            }

            // A request arriving mid-refresh waits in its file for the next round.
            if refreshing.load(Ordering::Relaxed) {
                continue;
            }
            let requested = config::take_refresh_request(&name);
            let due = next_refresh.is_some_and(|at| Instant::now() >= at);
            if !(requested.is_some() || due) {
                continue;
            }
            next_refresh = every.map(|every| Instant::now() + every);
            refreshing.store(true, Ordering::Relaxed);
            let (name, cancel, refreshing) = (&name, &cancel, &refreshing);
            scope.spawn(move || {
                let started = Instant::now();
                let outcome = match provider.refresh(cancel) {
                    Ok(stats) => format!("{stats}, in {:.1?}", started.elapsed()),
                    Err(e) => format!("refresh failed: {e:#}"),
                };
                log!("refresh: {outcome}");
                if let Some(token) = requested {
                    config::report_refresh(name, &token, &outcome);
                }
                refreshing.store(false, Ordering::Relaxed);
            });
        }
    })
}

/// Which saved mount `mount` means, or the new one it describes.
fn resolve(config: &Config, args: &MountArgs) -> anyhow::Result<(String, MountConfig)> {
    resolve_with(config, args, sync_root::mount)
}

/// Keep registry access injectable so resolution can be checked without registering roots.
fn resolve_with(
    config: &Config,
    args: &MountArgs,
    mut lookup: impl FnMut(&str) -> anyhow::Result<Option<sync_root::Mount>>,
) -> anyhow::Result<(String, MountConfig)> {
    let (name, saved) = resolve_candidate(config, args, &mut lookup)?;
    for existing in config.mounts.keys() {
        check_name_case(&name, existing)?;
    }
    if let Some(registered) = lookup(&name)? {
        check_name_case(&name, &registered.name)?;
    }
    Ok((name, saved))
}

fn check_name_case(name: &str, existing: &str) -> anyhow::Result<()> {
    if name != existing && name.to_lowercase() == existing.to_lowercase() {
        bail!(
            "mount name {name:?} differs only in case from {existing:?}; use the saved name, or pick another --name"
        );
    }
    Ok(())
}

fn resolve_candidate(
    config: &Config,
    args: &MountArgs,
    lookup: &mut impl FnMut(&str) -> anyhow::Result<Option<sync_root::Mount>>,
) -> anyhow::Result<(String, MountConfig)> {
    if args.name.is_none() {
        if let Some(saved) = config.mounts.get(&args.target) {
            return Ok((args.target.clone(), saved.clone()));
        }
        // Registered before mounts were saved: adopt the registration.
        if !args.target.contains([':', '/', '\\', '!'])
            && let Some(mount) = lookup(&args.target)?
            && let Some(source) = &mount.source
        {
            check_name_case(&args.target, &mount.name)?;
            let saved = MountConfig {
                remote: sync_root::describe(source),
                dir: mount.path.clone(),
                port: None,
                ssh: None,
                options: Vec::new(),
                refresh_every: None,
                writable: false,
            };
            return Ok((mount.name, saved));
        }
    }

    let remote = Remote::parse(&args.target).map_err(anyhow::Error::msg)?;
    let name = match &args.name {
        Some(name) => name.clone(),
        None => default_mount_name(&remote.destination),
    };
    if let Some(saved) = config.mounts.get(&name) {
        if saved.remote != args.target {
            bail!(
                "a mount named {name:?} already exists for {}; pick another --name, or unmount it first",
                saved.remote
            );
        }
        return Ok((name, saved.clone()));
    }
    // Keep old hostname-named mounts, their cached files and queued edits together.
    // An account-qualified name above takes precedence, including a conflicting one.
    if args.name.is_none() {
        let host = remote.destination.rsplit('@').next().unwrap();
        let legacy_name = default_mount_name(host);
        if let Some(saved) = config.mounts.get(&legacy_name)
            && saved.remote == args.target
        {
            return Ok((legacy_name, saved.clone()));
        }
    }
    let dir = match &args.dir {
        Some(dir) => std::path::absolute(dir)?,
        None => sync_root::default_path(&name)?,
    };
    Ok((
        name,
        MountConfig {
            remote: args.target.clone(),
            dir,
            port: None,
            ssh: None,
            options: Vec::new(),
            refresh_every: None,
            writable: true,
        },
    ))
}

/// Reconnects after the SSH connection drops, waiting longer after each failure. Meanwhile
/// callbacks fail at once; files not downloaded show "network unavailable".
struct Reconnect {
    delay: Duration,
    next_attempt: Instant,
    down: bool,
}

impl Reconnect {
    fn new() -> Self {
        Reconnect {
            delay: RECONNECT_FIRST,
            next_attempt: Instant::now(),
            down: false,
        }
    }

    fn tick(&mut self, link: &Link) {
        let Some(reason) = link.down() else {
            return;
        };
        if !self.down {
            log!("lost the SSH connection ({reason}); reconnecting");
            self.down = true;
        }
        if Instant::now() < self.next_attempt {
            return;
        }
        match link.reconnect() {
            Ok(()) => {
                log!("reconnected");
                *self = Reconnect::new();
            }
            Err(e) => {
                log!(
                    "!! reconnecting failed: {e:#}; next try in {:?}",
                    self.delay
                );
                self.next_attempt = Instant::now() + self.delay;
                self.delay = (self.delay * 2).min(RECONNECT_MAX);
            }
        }
    }
}

pub fn unmount(name: &str, discard_local: bool) -> anyhow::Result<()> {
    if MountLock::is_held(name) {
        bail!("mount {name:?} is still running; stop it (Ctrl+C) first");
    }
    let mut config = Config::load()?;
    let saved = config.mounts.get(name);
    if saved.is_none() && sync_root::mount(name)?.is_none() {
        bail!("no mount named {name:?}");
    }
    if !discard_local {
        let state = writeback::status(name)?;
        let registered = sync_root::mount(name)?;
        let dir = saved
            .map(|s| s.dir.as_path())
            .or_else(|| registered.as_ref().map(|m| m.path.as_path()));
        if state.pending > 0
            || dir.is_some_and(|p| writeback::local::has_unsynced(p).unwrap_or(true))
        {
            bail!(
                "mount {name:?} has unsynchronized local data or operations; mount and sync it first, or use --discard-local to delete them"
            );
        }
    }
    match sync_root::unregister(name, saved.map(|s| s.dir.as_path()))? {
        Some(path) => println!("unmounted {name} and deleted {}", path.display()),
        None => println!("unmounted {name}"),
    }
    if config.mounts.remove(name).is_some() {
        config.save()?;
    }
    let state = writeback::directory(name)?;
    if state.exists() {
        std::fs::remove_dir_all(&state)?;
    }
    Ok(())
}

pub fn list() -> anyhow::Result<()> {
    let config = Config::load()?;
    // The full list can miss roots (see sync_root::mount), so saved ones are looked up by id.
    let mut registered = sync_root::mounts()?;
    for name in config.mounts.keys() {
        if !registered.iter().any(|m| &m.name == name)
            && let Some(mount) = sync_root::mount(name)?
        {
            registered.push(mount);
        }
    }
    let names: BTreeSet<_> = config
        .mounts
        .keys()
        .cloned()
        .chain(registered.iter().map(|m| m.name.clone()))
        .collect();
    if names.is_empty() {
        println!("no mounts");
        return Ok(());
    }
    println!(
        "{:<20} {:<12} {:<10} {:<8} {:<7} {:<40} FOLDER",
        "NAME", "STATE", "MODE", "PENDING", "ERRORS", "REMOTE"
    );
    for name in names {
        let saved = config.mounts.get(&name);
        let mount = registered.iter().find(|m| m.name == name);
        let state = match (MountLock::is_held(&name), mount) {
            (true, _) => "running",
            (false, Some(_)) => "stopped",
            (false, None) => "unregistered",
        };
        let remote = saved.map(|s| s.remote.clone()).or_else(|| {
            mount
                .and_then(|m| m.source.as_ref())
                .map(sync_root::describe)
        });
        let dir = saved
            .map(|s| s.dir.clone())
            .or_else(|| mount.map(|m| m.path.clone()));
        let writable = saved.is_some_and(|s| s.writable);
        let status = writeback::status(&name)?;
        println!(
            "{name:<20} {state:<12} {:<10} {:<8} {:<7} {:<40} {}",
            if writable { "write" } else { "read-only" },
            status.pending,
            status.errors.len(),
            remote.as_deref().unwrap_or("?"),
            dir.map_or("?".into(), |d| d.display().to_string())
        );
    }
    Ok(())
}

pub fn status(name: &str) -> anyhow::Result<()> {
    let config = Config::load()?;
    let saved = config.mounts.get(name).context("unknown saved mount")?;
    let state = snapshot(name, saved);
    if let Some(error) = &state.status_error {
        bail!("{error}");
    }
    println!(
        "{name}: {}, {}, {} pending, {} errors",
        if saved.writable { "write" } else { "read-only" },
        state.connection,
        state.pending,
        state.errors.len()
    );
    for error in state.errors {
        println!("  {error}");
    }
    Ok(())
}

pub fn sync(name: &str) -> anyhow::Result<()> {
    println!("{}", synchronize(name)?);
    Ok(())
}

pub fn synchronize(name: &str) -> anyhow::Result<String> {
    let _client = runtime::operation_lock(name, "sync")?;
    let config = Config::load()?;
    let saved = config.mounts.get(name).context("unknown saved mount")?;
    if !saved.writable {
        bail!("mount {name:?} is read-only; remount with --write");
    }
    if !MountLock::is_held(name) {
        bail!("mount {name:?} is not running");
    }
    let token = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    );
    use std::io::Write;
    let path = config::run_file(name, "sync")?;
    let temporary = config::run_file(name, &format!("sync-{token}.pending"))?;
    let mut request = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .context("another sync request is pending")?;
    request.write_all(token.as_bytes())?;
    request.sync_all()?;
    drop(request);
    if let Err(error) = std::fs::rename(&temporary, &path) {
        let _ = std::fs::remove_file(temporary);
        return Err(error).context("another sync request is pending");
    }
    let report = config::run_file(name, &format!("synced-{token}"))?;
    let deadline = Instant::now() + REFRESH_WAIT;
    loop {
        if let Ok(outcome) = std::fs::read_to_string(&report) {
            let _ = std::fs::remove_file(&report);
            if let Some(error) = outcome.strip_prefix("error: ") {
                bail!("{error}");
            }
            return Ok(outcome);
        }
        if !MountLock::is_held(name) {
            bail!("mount stopped; pending changes were retained");
        }
        if Instant::now() >= deadline {
            bail!("sync timed out; pending changes were retained");
        }
        thread::sleep(Duration::from_millis(100));
    }
}

pub fn refresh(name: &str) -> anyhow::Result<()> {
    eprintln!("refreshing {name}...");
    println!("{}", refresh_mount(name)?);
    Ok(())
}

pub fn refresh_mount(name: &str) -> anyhow::Result<String> {
    let _client = runtime::operation_lock(name, "refresh")?;
    if !MountLock::is_held(name) {
        bail!("mount {name:?} is not running; start it with `lazy-sshfs mount {name}`");
    }
    // Providers predating instance controls still use the original report filename.
    let token = if config::run_file(name, "instance")?.exists() {
        runtime::token()
    } else {
        String::new()
    };
    config::request_refresh(name, &token)?;
    let deadline = Instant::now() + REFRESH_WAIT;
    while Instant::now() < deadline {
        if let Some(outcome) = config::take_refresh_report(name, &token) {
            if outcome.starts_with("refresh failed:") {
                bail!("{outcome}");
            }
            return Ok(outcome);
        }
        if !MountLock::is_held(name) {
            bail!("the mount stopped before the refresh finished");
        }
        thread::sleep(Duration::from_millis(200));
    }
    bail!("no answer from the mount after {REFRESH_WAIT:?}; see its log")
}

pub fn stop(name: &str) -> anyhow::Result<()> {
    if !MountLock::is_held(name) {
        bail!("mount {name:?} is not running");
    }
    let target = StopTarget::open(name)?;
    target.signal()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while !target.finished() {
        if !MountLock::is_held(name) {
            break;
        }
        if Instant::now() >= deadline {
            bail!(
                "stop timed out; provider may still be stopping; cached files and pending changes were retained"
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct MountSnapshot {
    pub name: String,
    pub saved: MountConfig,
    pub running: bool,
    pub connection: String,
    pub pending: usize,
    pub errors: Vec<String>,
    pub status_error: Option<String>,
}

pub fn snapshots() -> anyhow::Result<Vec<MountSnapshot>> {
    Ok(Config::load()?
        .mounts
        .iter()
        .map(|(name, saved)| snapshot(name, saved))
        .collect())
}

fn snapshot(name: &str, saved: &MountConfig) -> MountSnapshot {
    let running = MountLock::is_held(name);
    let (status, status_error) = match writeback::status(name) {
        Ok(status) => (status, None),
        Err(e) => (writeback::Status::default(), Some(format!("{e:#}"))),
    };
    let connection = if running {
        config::run_file(name, "connection")
            .ok()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .unwrap_or_else(|| {
                if status.connected {
                    "connected"
                } else {
                    "starting"
                }
                .into()
            })
    } else {
        "stopped".into()
    };
    MountSnapshot {
        name: name.into(),
        saved: saved.clone(),
        running,
        connection,
        pending: status.pending,
        errors: status.errors,
        status_error,
    }
}

/// Keep explicit accounts distinct, safe for a folder and a sync root id.
fn default_mount_name(destination: &str) -> String {
    destination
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
}

fn show(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_names_keep_accounts_and_are_safe() {
        assert_eq!(
            default_mount_name("me@build.example.com"),
            "me@build.example.com"
        );
        assert_ne!(
            default_mount_name("alice@host"),
            default_mount_name("bob@host")
        );
        assert_eq!(default_mount_name("Dev"), "Dev");
        assert_eq!(default_mount_name("[fe80::1]"), "fe80--1");
        assert_eq!(default_mount_name("me@[fe80::1]"), "me@fe80--1");
        assert_eq!(default_mount_name("a+b@host"), "a-b@host");
        assert_eq!(default_mount_name("a!b@host"), "a-b@host");
    }

    fn args(target: &str) -> MountArgs {
        MountArgs {
            target: target.into(),
            name: None,
            dir: Some(r"C:\mount-tests\new".into()),
            refresh_every: None,
            ssh: SshOptions::default(),
            writable: None,
        }
    }

    fn saved(remote: &str) -> MountConfig {
        MountConfig {
            remote: remote.into(),
            dir: r"C:\mount-tests\saved".into(),
            port: Some(2222),
            ssh: Some("custom-ssh.exe".into()),
            options: vec!["UserKnownHostsFile=known_hosts".into()],
            refresh_every: Some(10),
            writable: false,
        }
    }

    fn resolve_saved(config: &Config, args: &MountArgs) -> anyhow::Result<(String, MountConfig)> {
        resolve_with(config, args, |_| Ok(None))
    }

    #[test]
    fn new_accounts_get_separate_names_and_remote_paths() {
        let config = Config::default();
        for user in ["alice", "bob"] {
            let target = format!("{user}@host:/data");
            let (name, mount) = resolve_saved(&config, &args(&target)).unwrap();
            assert_eq!(name, format!("{user}@host"));
            assert_eq!(mount.remote, target);
            assert!(mount.writable);
        }
    }

    #[test]
    fn default_folder_uses_the_account_name() {
        let mut request = args("alice@host:/data");
        request.dir = None;
        let (name, mount) = resolve_saved(&Config::default(), &request).unwrap();
        assert_eq!(name, "alice@host");
        assert_eq!(mount.dir, sync_root::default_path("alice@host").unwrap());
    }

    #[test]
    fn exact_saved_account_name_resumes_its_saved_path_and_options() {
        let mut config = Config::default();
        let mount = saved("alice@host:/data");
        config.mounts.insert("alice@host".into(), mount.clone());
        let (name, resumed) = resolve_saved(&config, &args("alice@host")).unwrap();
        assert_eq!(name, "alice@host");
        assert_eq!(resumed, mount);
    }

    #[test]
    fn legacy_mount_is_reused_only_for_the_exact_remote() {
        let mut config = Config::default();
        let mount = saved("alice@host:/data");
        config.mounts.insert("host".into(), mount.clone());
        let (name, resumed) = resolve_saved(&config, &args(&mount.remote)).unwrap();
        assert_eq!(name, "host");
        assert_eq!(resumed, mount);
        assert_eq!(resolve_saved(&config, &args("host")).unwrap().1, mount);
        for remote in ["bob@host:/data", "alice@host:/other"] {
            let (name, new) = resolve_saved(&config, &args(remote)).unwrap();
            assert_ne!(name, "host");
            assert_eq!(new.remote, remote);
        }
    }

    #[test]
    fn account_qualified_mount_takes_precedence_over_legacy() {
        let mut config = Config::default();
        config
            .mounts
            .insert("host".into(), saved("alice@host:/data"));
        let mut account = saved("alice@host:/data");
        account.dir = r"C:\mount-tests\account".into();
        config.mounts.insert("alice@host".into(), account.clone());
        assert_eq!(
            resolve_saved(&config, &args("alice@host:/data")).unwrap(),
            ("alice@host".into(), account)
        );
        config.mounts.get_mut("alice@host").unwrap().remote = "alice@host:/other".into();
        assert!(resolve_saved(&config, &args("alice@host:/data")).is_err());
    }

    #[test]
    fn explicit_name_bypasses_legacy_and_saved_target_lookup() {
        let mut config = Config::default();
        config.mounts.insert("host".into(), saved("host:/data"));
        let mut request = args("host");
        request.name = Some("second".into());
        let (name, mount) = resolve_saved(&config, &request).unwrap();
        assert_eq!(name, "second");
        assert_eq!(mount.remote, "host");
        request.name = Some("host".into());
        assert!(resolve_saved(&config, &request).is_err());
    }

    #[test]
    fn case_and_sanitization_collisions_are_rejected() {
        let mut config = Config::default();
        config
            .mounts
            .insert("alice@host".into(), saved("alice@host:/data"));
        let error = resolve_saved(&config, &args("Alice@host:/data")).unwrap_err();
        assert!(error.to_string().contains("differs only in case"));
        config
            .mounts
            .insert("a-b@host".into(), saved("a+b@host:/data"));
        let error = resolve_saved(&config, &args("a-b@host:/data")).unwrap_err();
        assert!(error.to_string().contains("pick another --name"));
    }

    #[test]
    fn registered_account_names_are_adopted_without_enabling_writes() {
        let (name, mount) = resolve_with(&Config::default(), &args("alice@host"), |_| {
            Ok(Some(sync_root::Mount {
                name: "alice@host".into(),
                path: r"C:\mount-tests\registered".into(),
                source: Some(MountSource {
                    destination: "alice@host".into(),
                    remote_root: b"/data".to_vec(),
                }),
            }))
        })
        .unwrap();
        assert_eq!(name, "alice@host");
        assert_eq!(mount.remote, "alice@host:/data");
        assert!(!mount.writable);
    }

    #[test]
    fn registry_only_case_collision_is_rejected_before_runtime_files() {
        for target in ["Alice@host", "Alice@host:/data"] {
            let error = resolve_with(&Config::default(), &args(target), |_| {
                Ok(Some(sync_root::Mount {
                    name: "alice@host".into(),
                    path: r"C:\mount-tests\registered".into(),
                    source: Some(MountSource {
                        destination: "alice@host".into(),
                        remote_root: b"/data".to_vec(),
                    }),
                }))
            })
            .unwrap_err();
            assert!(error.to_string().contains("differs only in case"));
        }
    }
}
