#[macro_use]
mod logging;
mod identity;
mod names;
mod provider;
mod sftp;
mod sync_root;
mod transport;

use std::{
    io::{self, BufWriter, Write},
    path::PathBuf,
    process::ExitCode,
    sync::mpsc,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};

use provider::Provider;
use sftp::{Attrs, FileType, Sftp};
use sync_root::MountSource;
use transport::{Link, Remote, Session, SshOptions};

/// Access files on any SSH server from Windows Explorer.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// ssh.exe to run (default: Windows' OpenSSH).
    #[arg(long, global = true)]
    ssh: Option<PathBuf>,

    /// SSH port, if not set in ~/.ssh/config.
    #[arg(short, long, global = true)]
    port: Option<u16>,

    /// Show ssh's debug output.
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Pass an option to ssh, as `ssh -o` (repeatable).
    #[arg(short = 'o', value_name = "OPTION", global = true)]
    ssh_options: Vec<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Show a remote directory in Explorer until Ctrl+C. Files download when opened.
    Mount {
        /// [user@]host[:path]
        remote: String,
        /// Mount name (default: the host).
        #[arg(long)]
        name: Option<String>,
        /// Local folder (default: %USERPROFILE%\LazySSHFS\<name>).
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Remove a mount and delete its local folder, including downloaded copies.
    Unmount { name: String },
    /// Show registered mounts.
    List,
    /// List a remote directory.
    Ls {
        /// [user@]host[:path]
        remote: String,
        /// Show type, permissions, size and modification time.
        #[arg(short)]
        long: bool,
    },
    /// Show a remote path's attributes (following symlinks).
    Stat {
        /// [user@]host[:path]
        remote: String,
    },
    /// Print a remote file, or part of it.
    Cat {
        /// [user@]host:path
        remote: String,
        /// Start at this byte.
        #[arg(long, default_value_t = 0)]
        offset: u64,
        /// Read at most this many bytes.
        #[arg(long)]
        len: Option<u64>,
        /// Throw the data away and report throughput instead.
        #[arg(long)]
        discard: bool,
        /// READ requests kept in flight.
        #[arg(long, default_value_t = 16)]
        inflight: usize,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        // Output piped into something like `head` that stopped reading.
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lazy-sshfs: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let opts = SshOptions {
        program: cli.ssh,
        port: cli.port,
        verbose: cli.verbose,
        options: cli.ssh_options,
    };
    let remote = match &cli.command {
        Command::Mount { remote, name, dir } => {
            return mount(remote, name.as_deref(), dir.clone(), &opts);
        }
        Command::Unmount { name } => return unmount(name),
        Command::List => return list(),
        Command::Ls { remote, .. } | Command::Stat { remote } | Command::Cat { remote, .. } => {
            remote
        }
    };
    let remote = Remote::parse(remote).map_err(anyhow::Error::msg)?;
    let session = Session::connect(&remote.destination, &opts)?;
    let sftp = &session.sftp;
    // REALPATH also resolves symlinks, so only use it to anchor relative paths at the login
    // directory; `stat` of a link must see the link.
    let path = if remote.path.starts_with('/') {
        remote.path.as_bytes().to_vec()
    } else {
        let home = sftp
            .realpath(b".")
            .context("resolving the login directory")?;
        if remote.path.is_empty() {
            home
        } else {
            join(&home, remote.path.as_bytes())
        }
    };

    match cli.command {
        Command::Ls { long, .. } => ls(sftp, &path, long),
        Command::Stat { .. } => stat(sftp, &path),
        Command::Cat {
            offset,
            len,
            discard,
            inflight,
            ..
        } => cat(sftp, &path, offset, len, discard, inflight),
        Command::Mount { .. } | Command::Unmount { .. } | Command::List => unreachable!(),
    }
}

fn mount(
    spec: &str,
    name: Option<&str>,
    dir: Option<PathBuf>,
    opts: &SshOptions,
) -> anyhow::Result<()> {
    let remote = Remote::parse(spec).map_err(anyhow::Error::msg)?;
    let name = name.map_or_else(|| default_mount_name(&remote.destination), str::to_string);
    let local = match dir {
        Some(dir) => std::path::absolute(dir)?,
        None => sync_root::default_path(&name)?,
    };

    let session = Session::connect(&remote.destination, opts)?;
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
    sync_root::ensure_registered(&name, &local, &source)?;
    // M0: without blocking implicit hydration, antivirus scanning our own handles re-downloads
    // files we just freed up.
    let link = Link::new(remote.destination.clone(), opts.clone(), session);
    let connection = cloud_filter::root::Session::new()
        .block_implicit_hydration()
        .connect(&local, Provider::new(link, root))
        .context("connecting to the sync root")?;
    log!(
        "mounted {} at {} (Ctrl+C to stop)",
        sync_root::describe(&source),
        local.display()
    );

    let (tx, rx) = mpsc::channel();
    ctrlc::set_handler(move || _ = tx.send(()))?;
    // While the connection is down, callbacks fail at once (files not downloaded show
    // "network unavailable") and this loop reconnects, waiting longer after each failure.
    let mut delay = RECONNECT_FIRST;
    let mut next_attempt = Instant::now();
    let mut down = false;
    loop {
        if rx.recv_timeout(Duration::from_secs(1)).is_ok() {
            log!("stopping; downloaded files stay available offline");
            return Ok(());
        }
        let link = connection.filter().link();
        let Some(reason) = link.down() else {
            continue;
        };
        if !down {
            log!("lost the SSH connection ({reason}); reconnecting");
            down = true;
        }
        if Instant::now() < next_attempt {
            continue;
        }
        match link.reconnect() {
            Ok(()) => {
                log!("reconnected");
                down = false;
                delay = RECONNECT_FIRST;
            }
            Err(e) => {
                log!("!! reconnecting failed: {e:#}; next try in {delay:?}");
                next_attempt = Instant::now() + delay;
                delay = (delay * 2).min(RECONNECT_MAX);
            }
        }
    }
}

const RECONNECT_FIRST: Duration = Duration::from_secs(2);
const RECONNECT_MAX: Duration = Duration::from_secs(60);

fn unmount(name: &str) -> anyhow::Result<()> {
    let path = sync_root::unregister(name)?;
    println!("unmounted {name} and deleted {}", path.display());
    Ok(())
}

fn list() -> anyhow::Result<()> {
    let mounts = sync_root::mounts()?;
    if mounts.is_empty() {
        println!("no mounts");
    }
    for mount in mounts {
        let source = mount
            .source
            .as_ref()
            .map_or("?".into(), sync_root::describe);
        println!("{:<20} {:<40} {}", mount.name, source, mount.path.display());
    }
    Ok(())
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

fn ls(sftp: &Sftp, dir: &[u8], long: bool) -> anyhow::Result<()> {
    let mut entries = sftp
        .read_dir(dir)
        .with_context(|| format!("listing {}", show(dir)))?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = BufWriter::new(io::stdout().lock());
    for entry in entries {
        let name = show(&entry.name);
        if !long {
            let slash = if entry.attrs.file_type() == FileType::Dir {
                "/"
            } else {
                ""
            };
            writeln!(out, "{name}{slash}")?;
            continue;
        }
        let target = if entry.attrs.file_type() == FileType::Symlink {
            match sftp.readlink(&join(dir, &entry.name)) {
                Ok(t) => format!(" -> {}", show(&t)),
                Err(e) => format!(" -> ? ({e})"),
            }
        } else {
            String::new()
        };
        writeln!(out, "{} {name}{target}", describe(&entry.attrs))?;
    }
    Ok(())
}

fn stat(sftp: &Sftp, path: &[u8]) -> anyhow::Result<()> {
    let link = sftp.lstat(path)?;
    let mut out = io::stdout().lock();
    writeln!(out, "{}", show(path))?;
    if link.file_type() == FileType::Symlink {
        let target = show(&sftp.readlink(path)?);
        writeln!(out, "  link:   {} -> {target}", describe(&link))?;
        match sftp.stat(path) {
            Ok(target) => writeln!(out, "  target: {}", describe(&target))?,
            Err(e) => writeln!(out, "  target: broken ({e})")?,
        }
    } else {
        writeln!(out, "  {}", describe(&link))?;
    }
    writeln!(out, "  uid {:?} gid {:?}", link.uid, link.gid)?;
    Ok(())
}

fn cat(
    sftp: &Sftp,
    path: &[u8],
    offset: u64,
    len: Option<u64>,
    discard: bool,
    inflight: usize,
) -> anyhow::Result<()> {
    let attrs = sftp
        .stat(path)
        .with_context(|| format!("stat {}", show(path)))?;
    if attrs.file_type() == FileType::Dir {
        bail!("{} is a directory", show(path));
    }
    let size = attrs.size.context("server did not report a size")?;
    let end = len.map_or(size, |len| offset.saturating_add(len).min(size));
    let handle = sftp
        .open_read(path)
        .with_context(|| format!("opening {}", show(path)))?;

    let started = Instant::now();
    let mut out = BufWriter::with_capacity(1 << 20, io::stdout().lock());
    let mut total = 0u64;
    let result = sftp.read_range(&handle, offset.min(end)..end, inflight, |_, data| {
        total += data.len() as u64;
        if !discard {
            out.write_all(data)?;
        }
        Ok(())
    });
    out.flush()?;
    sftp.close(handle)?;
    result?;

    if discard {
        let secs = started.elapsed().as_secs_f64();
        eprintln!(
            "{total} bytes in {secs:.2}s = {:.1} MiB/s ({} byte reads, {inflight} in flight)",
            total as f64 / secs.max(1e-9) / (1 << 20) as f64,
            sftp.read_len()
        );
    }
    Ok(())
}

/// `drwxr-xr-x` style mode, size and modification time.
fn describe(attrs: &Attrs) -> String {
    let kind = match attrs.file_type() {
        FileType::File => '-',
        FileType::Dir => 'd',
        FileType::Symlink => 'l',
        FileType::Other => '?',
        FileType::Unknown => ' ',
    };
    let mode = attrs.permissions.map_or("?????????".into(), |p| {
        (0..9)
            .map(|i| {
                if p & (0o400 >> i) != 0 {
                    b"rwx"[i % 3] as char
                } else {
                    '-'
                }
            })
            .collect::<String>()
    });
    let size = attrs.size.map_or("?".into(), |s| s.to_string());
    let mtime = attrs
        .mtime
        .and_then(|t| chrono::DateTime::from_timestamp(t as i64, 0))
        .map_or("?".into(), |t| t.format("%Y-%m-%d %H:%M").to_string());
    format!("{kind}{mode} {size:>12} {mtime}")
}

fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = dir.to_vec();
    if !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    path
}

fn show(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
