//! Metadata probes do not read file contents or populate unvisited directories.

use super::journal::Signature;
use crate::identity::Identity;
use anyhow::{Context, ensure};
use cloud_filter::placeholder::{ConvertOptions, Placeholder, UpdateOptions};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
};
use windows::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
        GetFileInformationByHandle,
    },
    System::{IO::DeviceIoControl, Ioctl::FSCTL_READ_FILE_USN_DATA},
};

pub fn metadata_file(path: &Path) -> anyhow::Result<File> {
    Ok(fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode(7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)?)
}

pub fn file_id(path: &Path) -> anyhow::Result<i64> {
    let file = metadata_file(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }?;
    Ok(((info.nFileIndexHigh as u64) << 32 | info.nFileIndexLow as u64) as i64)
}

pub fn usn(file: &File) -> anyhow::Result<i64> {
    let mut buf = [0u8; 4096];
    let mut count = 0;
    unsafe {
        DeviceIoControl(
            HANDLE(file.as_raw_handle()),
            FSCTL_READ_FILE_USN_DATA,
            None,
            0,
            Some(buf.as_mut_ptr().cast()),
            buf.len() as u32,
            Some(&mut count),
            None,
        )
    }?;
    ensure!(
        count >= 32 && u16::from_le_bytes(buf[4..6].try_into()?) == 2,
        "unsupported USN record"
    );
    Ok(i64::from_le_bytes(buf[24..32].try_into()?))
}

pub fn signature(path: &Path) -> anyhow::Result<Signature> {
    let meta = fs::metadata(path)?;
    Ok(Signature {
        size: if meta.is_dir() { 0 } else { meta.len() },
        written: meta.last_write_time(),
    })
}

pub fn dirty(path: &Path) -> bool {
    Placeholder::open(path)
        .and_then(|p| p.info())
        .ok()
        .flatten()
        .is_some_and(|i| !i.is_in_sync() || i.modified_data_size() > 0)
}

/// Delete by the checked handle, excluding writers between the dirty check and deletion.
/// Ordinary local files/directories are never removed as part of a remote refresh.
pub fn remove_clean(path: &Path) -> anyhow::Result<()> {
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let file = fs::OpenOptions::new()
        .access_mode(DELETE.0 | FILE_READ_ATTRIBUTES.0)
        // A pending reader may itself be awaiting FETCH_DATA. Fail quickly while its
        // handle exists instead of entering a delete operation on that pending fetch.
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)?;
    let placeholder = Placeholder::from(file.try_clone()?);
    let info = placeholder
        .info()?
        .context("entry was created locally; preserved")?;
    ensure!(
        Identity::decode(info.blob()).is_some()
            && info.is_in_sync()
            && info.modified_data_size() == 0,
        "entry has local changes; preserved"
    );
    let disposition = FILE_DISPOSITION_INFO {
        DeleteFile: true.into(),
    };
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of_val(&disposition) as u32,
        )
    }?;
    Ok(())
}

pub fn identity(path: &Path) -> Option<Identity> {
    let info = Placeholder::open(path).ok()?.info().ok()??;
    Identity::decode(info.blob())
}

pub fn populated(path: &Path) -> anyhow::Result<bool> {
    let placeholder = Placeholder::open(path)?;
    Ok(placeholder.state()?.is_none_or(|s| !s.partial()))
}

pub fn walk(root: &Path) -> anyhow::Result<Vec<PathBuf>> {
    fn visit(root: &Path, relative: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
        let dir = root.join(relative);
        if !relative.as_os_str().is_empty() && !populated(&dir)? {
            return Ok(());
        }
        for entry in fs::read_dir(&dir).with_context(|| format!("scanning {}", dir.display()))? {
            let entry = entry?;
            let child = relative.join(entry.file_name());
            // Do not follow ordinary Windows reparse points out of the root.
            let ty = entry.file_type()?;
            if ty.is_symlink() {
                continue;
            }
            out.push(child.clone());
            if ty.is_dir() {
                visit(root, &child, out)?;
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    if root.exists() {
        visit(root, Path::new(""), &mut out)?;
    }
    Ok(out)
}

pub fn snapshot(path: &Path, target: &Path) -> anyhow::Result<(Signature, i64, String)> {
    // Hydration may call the provider back: no journal/metadata lock may be held here.
    if identity(path).is_some() {
        Placeholder::open(path)?.hydrate(..)?;
    }
    let mut source = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(1)
        .open(path)
        .with_context(|| format!("waiting for {} to close", path.display()))?;
    let mut version = usn(&source)?;
    let mut placeholder = Placeholder::from(source.try_clone()?);
    if placeholder.info()?.is_some() {
        version = 0;
        placeholder.mark_in_sync(false, Some(&mut version))?;
    }
    let journal_version = usn(&source)?;
    let signature = signature(path)?;
    let mut out = File::create(target)?;
    let mut hash = blake3::Hasher::new();
    let mut buf = vec![0; 256 * 1024];
    loop {
        let n = source.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        hash.update(&buf[..n]);
    }
    out.sync_all()?;
    ensure!(
        journal_version == usn(&source)?,
        "file changed during snapshot"
    );
    Ok((signature, version, hash.finalize().to_hex().to_string()))
}

pub fn acknowledge(
    path: &Path,
    identity: &Identity,
    expected: Option<i64>,
    digest: Option<&str>,
) -> anyhow::Result<Signature> {
    let blob = identity
        .encode()
        .context("remote path too long for identity")?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(1)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)?;
    let mut placeholder = Placeholder::from(file.try_clone()?);
    let mut version = expected.unwrap_or(0);
    let verify_hash = || -> anyhow::Result<()> {
        let mut source = file.try_clone()?;
        let mut hash = blake3::Hasher::new();
        let mut buf = vec![0; 256 * 1024];
        loop {
            let n = source.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        ensure!(
            digest == Some(hash.finalize().to_hex().as_str()),
            "file changed during upload"
        );
        Ok(())
    };
    if placeholder.info()?.is_none() {
        if expected.is_some_and(|expected| usn(&file).ok() != Some(expected)) {
            verify_hash()?;
        }
        version = 0;
        placeholder
            .convert_to_placeholder(
                ConvertOptions::default().blob(blob).mark_in_sync(),
                Some(&mut version),
            )
            .context("converting uploaded file")?;
    } else {
        if expected.is_none() || placeholder.mark_in_sync(true, Some(&mut version)).is_err() {
            // A metadata-only rename/pin can change the USN without changing bytes.
            // Capture a fresh platform USN BEFORE hashing, then compare it atomically.
            version = 0;
            placeholder.mark_in_sync(false, Some(&mut version))?;
            if digest.is_some() {
                verify_hash()?;
            } else {
                ensure!(expected.is_none(), "file changed during upload");
            }
            placeholder
                .mark_in_sync(true, Some(&mut version))
                .context("acknowledging uploaded bytes")?;
        }
        placeholder
            .update(
                UpdateOptions::default().blob(&blob).mark_in_sync(),
                Some(&mut version),
            )
            .context("updating uploaded identity")?;
    }
    placeholder
        .mark_in_sync(true, Some(&mut version))
        .context("marking uploaded file in sync")?;
    signature(path)
}

pub fn has_unsynced(root: &Path) -> anyhow::Result<bool> {
    for relative in walk(root)? {
        let path = root.join(relative);
        if identity(&path).is_none() || dirty(&path) {
            return Ok(true);
        }
    }
    Ok(false)
}
