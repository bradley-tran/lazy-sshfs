//! Registering mounts as Cloud Files sync roots, one per mount name.
//!
//! Learned in M0: unregistering a root that still holds placeholders leaves the folder broken
//! (stale attributes, offline stubs, vanished files), so a registration is never redone in place
//! and unmounting always wipes the folder.

use std::{
    ffi::c_void,
    fs,
    mem::size_of,
    path::{Path, PathBuf},
};

use anyhow::{Context, bail, ensure};
use cloud_filter::root::{
    HydrationType, PopulationType, SecurityId, SyncRootId, SyncRootIdBuilder, SyncRootInfo,
    active_roots,
};
use windows::{
    Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_SZ, RegDeleteTreeW, RegSetKeyValueW,
    },
    core::{HSTRING, PCWSTR},
};

use crate::thumbs_protocol::{HANDLER_CLSID, HELPER_EXE, pipe_name, sid_of};

const PROVIDER: &str = "LazySSHFS";
const ICON: &str = r"%SystemRoot%\system32\imageres.dll,-1043";
const SYNC_ROOTS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager";

/// Windows can briefly return NO_MORE_ITEMS while another root is being registered or
/// a crashed provider is being reattached. Retry read-only lookups, never registration.
fn lookup<T>(mut read: impl FnMut() -> windows::core::Result<T>) -> anyhow::Result<T> {
    for attempt in 0..5 {
        match read() {
            Ok(value) => return Ok(value),
            Err(e) if e.code().0 as u32 == 0x8007_0103 && attempt < 4 => {
                std::thread::sleep(std::time::Duration::from_millis(100 * (attempt + 1)))
            }
            Err(e) => return Err(e.into()),
        }
    }
    unreachable!()
}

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
    if lookup(|| id.is_registered()).context("looking up sync root registration")? {
        let info = lookup(|| id.info()).context("reading sync root registration")?;
        let existing = MountSource::decode(&info.blob());
        if !same_path(&info.path(), path) || existing.as_ref() != Some(source) {
            bail!(
                "mount {name:?} is already registered at {} for {}; run `lazy-sshfs unmount {name}` first",
                info.path().display(),
                existing.map_or("an unknown source".into(), |s| describe(&s)),
            );
        }
        log!("reusing the existing registration of {}", path.display());
        register_thumbnails(&id);
        return Ok(());
    }

    ensure!(
        !in_app_data(path),
        "{} is inside AppData, where Windows hides sync roots (they could not be unmounted \
         cleanly); choose another --dir",
        path.display()
    );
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
    // Windows silently hides roots in some places (AppData is one); such a root could never
    // be looked up again, so don't keep it.
    if !lookup(|| id.is_registered())? {
        _ = id.unregister();
        bail!(
            "Windows registered {} but then would not list it; choose another --dir",
            path.display()
        );
    }
    log!("registered {} for {}", path.display(), describe(source));
    register_thumbnails(&id);
    Ok(())
}

fn class_key() -> String {
    format!(r"Software\Classes\CLSID\{{{HANDLER_CLSID:?}}}").to_lowercase()
}

/// Makes the helper this sync root's thumbnail handler. Runs at every start: an existing mount
/// gets thumbnails this way, and the executable may have moved. Thumbnails aren't worth failing
/// a mount over, so problems are only logged.
///
/// Windows documents this registry value only for packaged apps; `docs/findings.md` has what was
/// checked. It needs no elevation: the class is per-user and this user owns the root's key.
fn register_thumbnails(id: &SyncRootId) {
    let result = (|| {
        let exe = std::env::current_exe()?.with_file_name(HELPER_EXE);
        ensure!(exe.exists(), "{} is missing", exe.display());
        set_string(
            HKEY_CURRENT_USER,
            &format!(r"{}\LocalServer32", class_key()),
            None,
            &format!("\"{}\"", exe.display()),
        )
        .context("registering the handler class")?;
        set_string(
            HKEY_LOCAL_MACHINE,
            &format!(r"{SYNC_ROOTS}\{}", id.to_os_string().to_string_lossy()),
            Some("ThumbnailProvider"),
            &format!("{{{HANDLER_CLSID:?}}}").to_lowercase(),
        )
        .context("setting the sync root's handler")
    })();
    if let Err(e) = result {
        log!("!! thumbnails unavailable: {e:#}");
    }
}

fn set_string(hive: HKEY, key: &str, name: Option<&str>, value: &str) -> anyhow::Result<()> {
    let data: Vec<u16> = value.encode_utf16().chain([0]).collect();
    let name = name.map(HSTRING::from);
    unsafe {
        RegSetKeyValueW(
            hive,
            &HSTRING::from(key),
            name.as_ref().map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr())),
            REG_SZ.0,
            Some(data.as_ptr() as *const c_void),
            (data.len() * size_of::<u16>()) as u32,
        )
    }
    .ok()?;
    Ok(())
}

/// The pipe a running mount answers its thumbnail helper on, and the user allowed to use it.
pub fn thumbnail_endpoint(name: &str) -> anyhow::Result<(String, String)> {
    let id = id(name)?.to_os_string().to_string_lossy().into_owned();
    let sid = sid_of(&id).context("sync root id has no SID")?.to_string();
    Ok((pipe_name(&id), sid))
}

fn in_app_data(path: &Path) -> bool {
    let path = path.to_string_lossy().to_lowercase();
    ["LOCALAPPDATA", "APPDATA"]
        .iter()
        .filter_map(std::env::var_os)
        .filter_map(|dir| {
            Path::new(&dir)
                .parent()
                .map(|p| p.to_string_lossy().to_lowercase())
        })
        .any(|app_data| path.starts_with(&format!("{app_data}\\")))
}

/// Unregisters the mount and deletes its folder, returning the folder. `saved_dir` is where
/// the saved mount says it lives, for when Windows can't report the root's path.
pub fn unregister(name: &str, saved_dir: Option<&Path>) -> anyhow::Result<Option<PathBuf>> {
    let id = id(name)?;
    let path = match mount(name)? {
        Some(mount) => Some(mount.path),
        None => saved_dir.map(Path::to_path_buf),
    };
    // The folder is about to be deleted recursively; refuse anything that is not plainly a
    // folder of its own. A folder already gone just leaves the registration to remove.
    if let Some(path) = &path {
        ensure!(
            path.components().count() >= 3 && (path.is_dir() || !path.exists()),
            "refusing to wipe {} for mount {name:?}",
            path.display()
        );
    }
    // By id even when lookups say there is no such root: they can miss registered roots
    // (see [mount]), and unregistering an unknown id is harmless.
    id.unregister().map_err(|e| {
        // ERROR_CLOUD_FILE_INVALID_REQUEST: the root is still connected.
        if e.code().0 as u32 == 0x8007_017C {
            anyhow::anyhow!("mount {name:?} is still running; stop it (Ctrl+C) first")
        } else {
            anyhow::Error::new(e).context("unregistering the sync root")
        }
    })?;
    // The root's handler value went with its key; the shared class goes with the last root.
    if mounts().is_ok_and(|mounts| mounts.is_empty()) {
        _ = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &HSTRING::from(class_key())) };
    }
    match path {
        Some(path) if path.exists() => {
            fs::remove_dir_all(&path).with_context(|| format!("deleting {}", path.display()))?;
            Ok(Some(path))
        }
        _ => Ok(None),
    }
}

/// The mount registered under `name`, if any. Looked up by id: [mounts] can miss roots, as
/// `GetCurrentSyncRoots` leaves some registered roots out.
pub fn mount(name: &str) -> anyhow::Result<Option<Mount>> {
    let id = id(name)?;
    if !lookup(|| id.is_registered())? {
        return Ok(None);
    }
    let info = lookup(|| id.info())?;
    // Registry keys are case-insensitive. Return the stored spelling so callers can
    // reject a second mount whose name would share runtime files with this one.
    let registered_id = info.id().to_os_string().to_string_lossy().into_owned();
    let registered_name = registered_id.splitn(3, '!').nth(2).unwrap_or(name);
    Ok(Some(Mount {
        name: registered_name.to_string(),
        path: info.path(),
        source: MountSource::decode(&info.blob()),
    }))
}

/// Registered mounts, as far as `GetCurrentSyncRoots` reports them; see [mount].
pub fn mounts() -> anyhow::Result<Vec<Mount>> {
    let mut mounts = Vec::new();
    for info in lookup(active_roots)? {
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
