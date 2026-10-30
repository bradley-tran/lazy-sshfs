//! Registering mounts as Cloud Files sync roots, one per mount name.
//!
//! Learned in M0: unregistering a root that still holds placeholders leaves the folder broken
//! (stale attributes, offline stubs, vanished files), so a registration is never redone in place
//! and unmounting always wipes the folder.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, bail, ensure};
use cloud_filter::root::{
    HydrationType, PopulationType, SecurityId, SyncRootId, SyncRootIdBuilder, SyncRootInfo,
    active_roots,
};

const PROVIDER: &str = "LazySSHFS";
const ICON: &str = r"%SystemRoot%\system32\imageres.dll,-1043";

/// What a sync root is mounted from, kept in the registration so a remount can check it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSource {
    pub destination: String,
    pub remote_root: Vec<u8>,
}

impl MountSource {
    fn encode(&self) -> Vec<u8> {
        let mut blob = self.destination.as_bytes().to_vec();
        blob.push(0);
        blob.extend_from_slice(&self.remote_root);
        blob
    }

    fn decode(blob: &[u8]) -> Option<Self> {
        let nul = blob.iter().position(|&b| b == 0)?;
        Some(MountSource {
            destination: String::from_utf8(blob[..nul].to_vec()).ok()?,
            remote_root: blob[nul + 1..].to_vec(),
        })
    }
}

pub struct Mount {
    pub name: String,
    pub path: PathBuf,
    pub source: Option<MountSource>,
}

fn id(name: &str) -> anyhow::Result<SyncRootId> {
    ensure!(
        !name.is_empty() && !name.contains('!'),
        "invalid mount name {name:?}"
    );
    Ok(SyncRootIdBuilder::new(PROVIDER)
        .user_security_id(SecurityId::current_user()?)
        .account_name(name)
        .build())
}

/// The default folder for a mount: `%USERPROFILE%\LazySSHFS\<name>`.
pub fn default_path(name: &str) -> anyhow::Result<PathBuf> {
    let profile = std::env::var_os("USERPROFILE").context("USERPROFILE is not set")?;
    Ok(Path::new(&profile).join("LazySSHFS").join(name))
}

/// Registers `path` for the mount, or checks that an existing registration (say, from a run
/// that crashed) matches.
pub fn ensure_registered(name: &str, path: &Path, source: &MountSource) -> anyhow::Result<()> {
    let id = id(name)?;
    if id.is_registered()? {
        let info = id.info()?;
        let existing = MountSource::decode(&info.blob());
        if !same_path(&info.path(), path) || existing.as_ref() != Some(source) {
            bail!(
                "mount {name:?} is already registered at {} for {}; run `lazy-sshfs unmount {name}` first",
                info.path().display(),
                existing.map_or("an unknown source".into(), |s| describe(&s)),
            );
        }
        log!("reusing the existing registration of {}", path.display());
        return Ok(());
    }

    if path.exists() {
        let mut entries =
            fs::read_dir(path).with_context(|| format!("reading {}", path.display()))?;
        ensure!(
            entries.next().is_none(),
            "{} exists and is not empty",
            path.display()
        );
    } else {
        fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    }
    id.register(
        SyncRootInfo::default()
            .with_display_name(format!("{name} (SSH)"))
            .with_icon(ICON)
            .with_version(env!("CARGO_PKG_VERSION"))
            // M0: Partial is not supported by Windows, and antivirus forces full hydration on
            // open anyway; Progressive at least lets reads start before the download ends.
            .with_hydration_type(HydrationType::Progressive)
            .with_population_type(PopulationType::Full)
            .with_allow_pinning(true)
            .with_blob(&source.encode())
            .with_path(path)?,
    )
    .context("registering the sync root")?;
    log!("registered {} for {}", path.display(), describe(source));
    Ok(())
}

/// Unregisters the mount and deletes its folder, returning the folder.
pub fn unregister(name: &str) -> anyhow::Result<PathBuf> {
    let id = id(name)?;
    ensure!(id.is_registered()?, "no mount named {name:?}");
    let path = id.info()?.path();
    // The folder is about to be deleted recursively; refuse anything that is not plainly a
    // folder of its own.
    ensure!(
        path.components().count() >= 3 && path.is_dir(),
        "refusing to wipe {} for mount {name:?}",
        path.display()
    );
    id.unregister().map_err(|e| {
        // ERROR_CLOUD_FILE_INVALID_REQUEST: the root is still connected.
        if e.code().0 as u32 == 0x8007_017C {
            anyhow::anyhow!("mount {name:?} is still running; stop it (Ctrl+C) first")
        } else {
            anyhow::Error::new(e).context("unregistering the sync root")
        }
    })?;
    fs::remove_dir_all(&path).with_context(|| format!("deleting {}", path.display()))?;
    Ok(path)
}

pub fn mounts() -> anyhow::Result<Vec<Mount>> {
    let mut mounts = Vec::new();
    for info in active_roots()? {
        // Not `SyncRootId::to_components`: it panics on ids with more than three parts, and
        // other providers' account names may contain `!` (OneDrive's do).
        let id = info.id().to_os_string().to_string_lossy().into_owned();
        let mut parts = id.splitn(3, '!');
        if let (Some(PROVIDER), Some(_sid), Some(name)) = (parts.next(), parts.next(), parts.next())
        {
            mounts.push(Mount {
                name: name.to_string(),
                path: info.path(),
                source: MountSource::decode(&info.blob()),
            });
        }
    }
    Ok(mounts)
}

pub fn describe(source: &MountSource) -> String {
    format!(
        "{}:{}",
        source.destination,
        String::from_utf8_lossy(&source.remote_root)
    )
}

fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().trim_end_matches('\\').to_lowercase();
    norm(a) == norm(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_source_round_trips() {
        let source = MountSource {
            destination: "me@host".into(),
            remote_root: b"/srv/caf\xe9".to_vec(),
        };
        assert_eq!(MountSource::decode(&source.encode()), Some(source));
        assert_eq!(MountSource::decode(b"no separator"), None);
    }
}
