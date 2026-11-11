#[macro_use]
mod logging;
mod askpass;
mod config;
mod identity;
mod mounts;
mod names;
mod provider;
mod runtime;
mod sftp;
mod sync_root;
#[allow(dead_code)] // shared with the helper, which uses the client half
mod thumbs_protocol;
mod transport;
mod tray;
mod writeback;

use std::{
    io::{self, BufWriter, Write},
    path::PathBuf,
    process::ExitCode,
    time::Instant,
};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};

use mounts::MountArgs;
use sftp::{Attrs, FileType, Sftp};
use transport::{Remote, Session, SshOptions};

/// Access files on any SSH server from Windows Explorer.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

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
    /// Manage saved mounts from the notification area (also the default without arguments).
    Tray,
    /// Stop a provider, retaining its cached files and queued changes.
    Stop { name: String },
    #[command(name = "__mount", hide = true)]
    BackgroundMount { name: String },
    /// Show a remote directory in Explorer until Ctrl+C. Files download when opened.
    ///
    /// The mount is saved: next time `mount <name>` is enough. Options given again (-p, -o,
    /// --ssh, --dir, --refresh-every) replace the saved ones.
    /// Explicit accounts get separate names: alice@server and bob@server.
    /// An old hostname-named mount is reused when its saved remote matches exactly.
    Mount {
        /// A saved mount's name, or [user@]host[:path] for a new one.
        target: String,
        /// Name for a new mount (default: user@host when explicit, otherwise host).
        #[arg(long)]
        name: Option<String>,
        /// Local folder (default: %USERPROFILE%\LazySSHFS\<name>).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Re-list opened folders every this many seconds (0: only on `refresh`).
        #[arg(long, value_name = "SECS")]
        refresh_every: Option<u64>,
        /// Enable automatic uploads (the default for new mounts).
        #[arg(long, conflicts_with = "read_only")]
        write: bool,
        /// Keep local edits without sending remote mutations.
        #[arg(long, conflicts_with = "write")]
        read_only: bool,
    },
    /// Remove a mount and delete its local folder, including downloaded copies.
    Unmount {
        name: String,
        #[arg(long)]
        discard_local: bool,
    },
    /// Show mounts and whether they are running.
    List,
    /// Bring a running mount's opened folders up to date with the server.
    Refresh { name: String },
    /// Show mode, connection, pending changes, and synchronization errors.
    Status { name: String },
    /// Rescan and wait for pending changes to upload.
    Sync { name: String },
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
    if let Some(status) = askpass::try_run() {
        return status;
    }
    let cli = Cli::parse();
    let background = matches!(cli.command, Some(Command::BackgroundMount { .. }));
    let tray_mode = matches!(cli.command, None | Some(Command::Tray));
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        // Output piped into something like `head` that stopped reading.
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(e) => {
            if tray_mode {
                tray::show_error(&format!("{e:#}"));
            } else if background {
                log!("!! {e:#}");
                // The manager captures startup errors; after tray exit this pipe can be closed.
                let _ = writeln!(io::stderr(), "{e:#}");
            } else {
                eprintln!("lazy-sshfs: {e:#}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let command = cli.command.unwrap_or(Command::Tray);
    let opts = SshOptions {
        program: cli.ssh,
        port: cli.port,
        verbose: cli.verbose,
        options: cli.ssh_options,
        background: false,
    };
    let remote = match &command {
        Command::Tray => return tray::run(),
        Command::Stop { name } => return mounts::stop(name),
        Command::BackgroundMount { name } => return mounts::mount_background(name),
        Command::Mount {
            target,
            name,
            dir,
            refresh_every,
            write,
            read_only,
        } => {
            return mounts::mount(MountArgs {
                target: target.clone(),
                name: name.clone(),
                dir: dir.clone(),
                refresh_every: *refresh_every,
                writable: if *write {
                    Some(true)
                } else if *read_only {
                    Some(false)
                } else {
                    None
                },
                ssh: opts,
            });
        }
        Command::Unmount {
            name,
            discard_local,
        } => return mounts::unmount(name, *discard_local),
        Command::List => return mounts::list(),
        Command::Refresh { name } => return mounts::refresh(name),
        Command::Status { name } => return mounts::status(name),
        Command::Sync { name } => return mounts::sync(name),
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

    match command {
        Command::Ls { long, .. } => ls(sftp, &path, long),
        Command::Stat { .. } => stat(sftp, &path),
        Command::Cat {
            offset,
            len,
            discard,
            inflight,
            ..
        } => cat(sftp, &path, offset, len, discard, inflight),
        Command::Mount { .. }
        | Command::Unmount { .. }
        | Command::List
        | Command::Refresh { .. } => {
            unreachable!()
        }
        Command::Status { .. }
        | Command::Sync { .. }
        | Command::Tray
        | Command::Stop { .. }
        | Command::BackgroundMount { .. } => {
            unreachable!()
        }
    }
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

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn desktop_launch_and_explicit_tray_parse_without_changing_commands() {
        assert!(
            Cli::try_parse_from(["lazy-sshfs"])
                .unwrap()
                .command
                .is_none()
        );
        assert!(matches!(
            Cli::try_parse_from(["lazy-sshfs", "tray"]).unwrap().command,
            Some(Command::Tray)
        ));
        assert!(
            matches!(Cli::try_parse_from(["lazy-sshfs", "stop", "dev"]).unwrap().command, Some(Command::Stop { name }) if name == "dev")
        );
        assert!(matches!(
            Cli::try_parse_from(["lazy-sshfs", "mount", "dev"])
                .unwrap()
                .command,
            Some(Command::Mount { .. })
        ));
        let help = Cli::try_parse_from(["lazy-sshfs", "--help"])
            .err()
            .unwrap()
            .to_string();
        assert!(help.contains("tray") && help.contains("stop"));
        assert!(!help.contains("__mount"));
    }
}
