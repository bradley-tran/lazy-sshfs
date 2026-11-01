//! The `mount`, `unmount`, `list` and `refresh` commands.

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
    let mut config = Config::load()?;
    let (name, mut saved) = resolve(&config, &args)?;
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

    let remote = Remote::parse(&saved.remote).map_err(anyhow::Error::msg)?;
    let opts = SshOptions {
        program: saved.ssh.clone(),
        port: saved.port,
        verbose: args.ssh.verbose,
        options: saved.options.clone(),
    };
    let session = Session::connect(&remote.destination, &opts)?;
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
    sync_root::ensure_registered(&name, &saved.dir, &source)?;
    config.mounts.insert(name.clone(), saved.clone());
    config.save()?;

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

    let (tx, rx) = mpsc::channel();
    ctrlc::set_handler(move || _ = tx.send(()))?;
    let provider = connection.filter();
    let cancel = AtomicBool::new(false);
    let refreshing = AtomicBool::new(false);
    let syncing = AtomicBool::new(false);
    let every = saved.refresh_every.map(Duration::from_secs);
    thread::scope(|scope| {
        let mut reconnect = Reconnect::new();
        let mut next_refresh = every.map(|every| Instant::now() + every);
        loop {
            if rx.recv_timeout(Duration::from_secs(1)).is_ok() {
                cancel.store(true, Ordering::Relaxed);
                log!("stopping; downloaded files stay available offline");
                if let Some(w) = &provider.writeback {
                    w.connected(false);
                }
                let _ = std::fs::write(config::run_file(&name, "connection")?, "stopped");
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
                std::fs::write(path, state)?;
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
            if !(requested || due) {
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
                if requested {
                    config::report_refresh(name, &outcome);
                }
                refreshing.store(false, Ordering::Relaxed);
            });
        }
    })
}

/// Which saved mount `mount` means, or the new one it describes.
fn resolve(config: &Config, args: &MountArgs) -> anyhow::Result<(String, MountConfig)> {
    let plain_name = !args.target.contains([':', '@']);
    if plain_name {
        if let Some(saved) = config.mounts.get(&args.target) {
            return Ok((args.target.clone(), saved.clone()));
        }
        // Registered before mounts were saved: adopt the registration.
        if let Some(mount) = sync_root::mount(&args.target)?
            && let Some(source) = &mount.source
        {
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
    let state = writeback::status(name)?;
    let connection = if MountLock::is_held(name) {
        std::fs::read_to_string(config::run_file(name, "connection")?).unwrap_or_else(|_| {
            if state.connected {
                "connected".into()
            } else {
                "starting".into()
            }
        })
    } else {
        "stopped".into()
    };
    println!(
        "{name}: {}, {connection}, {} pending, {} errors",
        if saved.writable { "write" } else { "read-only" },
        state.pending,
        state.errors.len()
    );
    for error in state.errors {
        println!("  {error}");
    }
    Ok(())
}

pub fn sync(name: &str) -> anyhow::Result<()> {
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
            println!("{outcome}");
            return Ok(());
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
    if !MountLock::is_held(name) {
        bail!("mount {name:?} is not running; start it with `lazy-sshfs mount {name}`");
    }
    config::request_refresh(name)?;
    eprintln!("refreshing {name}...");
    let deadline = Instant::now() + REFRESH_WAIT;
    while Instant::now() < deadline {
        if let Some(outcome) = config::take_refresh_report(name) {
            println!("{outcome}");
            return Ok(());
        }
        if !MountLock::is_held(name) {
            bail!("the mount stopped before the refresh finished");
        }
        thread::sleep(Duration::from_millis(200));
    }
    bail!("no answer from the mount after {REFRESH_WAIT:?}; see its log")
}

/// `me@build.example.com` → `build.example.com`, safe for a folder and a sync root id.
fn default_mount_name(destination: &str) -> String {
    let host = destination.rsplit('@').next().unwrap_or(destination);
    host.chars()
        .filter(|c| !matches!(c, '[' | ']'))
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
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
    fn default_names_are_safe_hosts() {
        assert_eq!(
            default_mount_name("me@build.example.com"),
            "build.example.com"
        );
        assert_eq!(default_mount_name("Dev"), "Dev");
        assert_eq!(default_mount_name("[fe80::1]"), "fe80--1");
    }
}
