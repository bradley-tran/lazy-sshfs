//! Saved mounts and per-mount runtime files, all under `%LOCALAPPDATA%\lazy-sshfs` (or
//! `%LAZY_SSHFS_STATE_DIR%`, which the integration tests use to stay out of the real one):
//!
//! - `mounts.toml`: how to mount each saved mount again by name.
//! - `logs\<name>.log`: what a mount did.
//! - `run\<name>.lock`: held open by a running mount, so there is only one per name and `list`
//!   can tell it is running.
//! - `run\<name>.refresh`: a request from `lazy-sshfs refresh`; the mount removes it and writes
//!   `<name>.refreshed-<token>` with the outcome (`.refreshed` for legacy clients).
//! - `run\<name>.instance`: the unique named stop event for the current provider process.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountConfig {
    /// `[user@]host[:path]`, as given to `mount`.
    pub remote: String,
    pub dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    /// Re-list opened folders this often, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_every: Option<u64>,
    /// Absent on old mounts: never upload pre-existing local edits on upgrade.
    #[serde(default)]
    pub writable: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub mounts: BTreeMap<String, MountConfig>,
}

pub fn state_dir() -> anyhow::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("LAZY_SSHFS_STATE_DIR") {
        return Ok(dir.into());
    }
    let local = std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?;
    Ok(Path::new(&local).join("lazy-sshfs"))
}

impl Config {
    fn path() -> anyhow::Result<PathBuf> {
        Ok(state_dir()?.join("mounts.toml"))
    }

    pub fn load() -> anyhow::Result<Self> {
        let path = Self::path()?;
        match fs::read_to_string(&path) {
            Ok(text) => {
                toml::from_str(&text).with_context(|| format!("reading {}", path.display()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Writes the whole file through a temporary, so a crash never leaves half of it.
    pub fn save(&self) -> anyhow::Result<()> {
        let path = Self::path()?;
        fs::create_dir_all(path.parent().unwrap())?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, toml::to_string_pretty(self)?)?;
        fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))
    }
}

pub fn run_file(name: &str, extension: &str) -> anyhow::Result<PathBuf> {
    crate::writeback::directory(name)?;
    Ok(state_dir()?.join("run").join(format!("{name}.{extension}")))
}

pub fn log_path(name: &str) -> anyhow::Result<PathBuf> {
    Ok(state_dir()?.join("logs").join(format!("{name}.log")))
}

/// Held for as long as a mount runs.
pub struct MountLock(#[allow(dead_code)] File);

impl MountLock {
    pub fn acquire(name: &str) -> anyhow::Result<Self> {
        let path = run_file(name, "lock")?;
        fs::create_dir_all(path.parent().unwrap())?;
        // No sharing: a second open fails while this one lives, and Windows drops it when the
        // process dies, however it dies.
        match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(&path)
        {
            Ok(file) => Ok(MountLock(file)),
            Err(e) if is_sharing_violation(&e) => bail!("mount {name:?} is already running"),
            Err(e) => Err(e).with_context(|| format!("opening {}", path.display())),
        }
    }

    pub fn is_held(name: &str) -> bool {
        let Ok(path) = run_file(name, "lock") else {
            return false;
        };
        matches!(OpenOptions::new().read(true).share_mode(0).open(&path), Err(e) if is_sharing_violation(&e))
    }
}

fn is_sharing_violation(e: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
}

/// Asks the running mount to refresh.
pub fn request_refresh(name: &str, token: &str) -> anyhow::Result<()> {
    let path = run_file(name, "refresh")?;
    _ = fs::remove_file(refresh_report_path(name, token)?);
    let tmp = run_file(
        name,
        &format!("refresh-{}.pending", crate::runtime::token()),
    )?;
    fs::write(&tmp, token)?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(tmp);
        return Err(e).with_context(|| format!("writing {}", path.display()));
    }
    Ok(())
}

/// For the mount: whether a refresh was asked for (and the request taken).
pub fn take_refresh_request(name: &str) -> Option<String> {
    let path = run_file(name, "refresh").ok()?;
    let token = fs::read_to_string(&path).ok()?;
    fs::remove_file(path).ok()?;
    if !token.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return None;
    }
    Some(token)
}

fn refresh_report_path(name: &str, token: &str) -> anyhow::Result<PathBuf> {
    if token.is_empty() {
        run_file(name, "refreshed")
    } else {
        run_file(name, &format!("refreshed-{token}"))
    }
}

pub fn report_refresh(name: &str, token: &str, outcome: &str) {
    if let Ok(path) = refresh_report_path(name, token) {
        let tmp = path.with_extension(format!("{}.tmp", crate::runtime::token()));
        if fs::write(&tmp, outcome).is_ok() {
            _ = fs::rename(tmp, path);
        }
    }
}

/// For `refresh`: the outcome, once the mount has written it.
pub fn take_refresh_report(name: &str, token: &str) -> Option<String> {
    let path = refresh_report_path(name, token).ok()?;
    let outcome = fs::read_to_string(&path).ok()?;
    _ = fs::remove_file(path);
    Some(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_mounts_remain_readonly_and_write_mode_roundtrips() {
        let mut mount: MountConfig = toml::from_str("remote='host:/srv'\ndir='C:\\mount'").unwrap();
        assert!(!mount.writable);
        mount.writable = true;
        let back: MountConfig = toml::from_str(&toml::to_string(&mount).unwrap()).unwrap();
        assert!(back.writable);
    }

    #[test]
    fn config_round_trips_and_omits_defaults() {
        let mut config = Config::default();
        config.mounts.insert(
            "dev".into(),
            MountConfig {
                remote: "me@dev:/srv".into(),
                dir: r"C:\Users\me\LazySSHFS\dev".into(),
                port: Some(2222),
                ssh: None,
                options: vec!["ConnectTimeout=5".into()],
                refresh_every: None,
                writable: false,
            },
        );
        let text = toml::to_string_pretty(&config).unwrap();
        assert!(
            !text.contains("ssh =") && !text.contains("refresh_every"),
            "{text}"
        );
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(back.mounts, config.mounts);
    }
}
