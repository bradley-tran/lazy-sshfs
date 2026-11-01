//! Conservative SFTP preflights; no operation follows a symlink or discovers extra deletes.
use super::journal::TreeItem;
use crate::{
    provider::join,
    sftp::{Attrs, FileType, Sftp},
};
use anyhow::{bail, ensure};

pub fn stat(sftp: &Sftp, path: &[u8]) -> anyhow::Result<Option<Attrs>> {
    match sftp.lstat(path) {
        Ok(a) => Ok(Some(a)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn safe(sftp: &Sftp, root: &[u8], relative: &[u8]) -> anyhow::Result<()> {
    ensure!(
        sftp.realpath(root)? == root,
        "mount root changed or now traverses a symlink"
    );
    ensure!(
        sftp.lstat(root)?.file_type() == FileType::Dir,
        "remote mount root is no longer a directory"
    );
    ensure!(
        !relative.starts_with(b"/") && !relative.contains(&0),
        "invalid remote path"
    );
    let mut full = root.to_vec();
    let components: Vec<_> = relative.split(|&b| b == b'/').collect();
    for (i, part) in components.iter().enumerate() {
        ensure!(
            !part.is_empty() && *part != b"." && *part != b"..",
            "invalid remote path component"
        );
        full = join(&full, part);
        let Some(attrs) = stat(sftp, &full)? else {
            break;
        };
        ensure!(
            attrs.file_type() != FileType::Symlink,
            "writes through remote symlinks are disabled"
        );
        if i + 1 < components.len() {
            ensure!(
                attrs.file_type() == FileType::Dir,
                "remote parent is not a directory"
            );
        }
    }
    Ok(())
}

pub fn same(a: &Attrs, b: &Attrs) -> bool {
    a.file_type() == b.file_type()
        && a.size == b.size
        && a.mtime == b.mtime
        && a.permissions == b.permissions
}

pub fn hash(sftp: &Sftp, path: &[u8], size: u64) -> anyhow::Result<String> {
    let handle = sftp.open_read(path)?;
    let mut hash = blake3::Hasher::new();
    let result = sftp.read_range(&handle, 0..size, 16, |_, data| {
        hash.update(data);
        Ok(())
    });
    let closed = sftp.close(handle);
    result?;
    closed?;
    Ok(hash.finalize().to_hex().to_string())
}

pub fn matches(
    sftp: &Sftp,
    path: &[u8],
    baseline: Option<&Attrs>,
    digest: Option<&str>,
) -> anyhow::Result<bool> {
    match (stat(sftp, path)?, baseline) {
        (None, None) => Ok(true),
        (Some(a), Some(b)) if same(&a, b) => {
            if let Some(digest) = digest {
                Ok(hash(sftp, path, a.size.unwrap_or(0))? == digest)
            } else {
                Ok(true)
            }
        }
        _ => Ok(false),
    }
}

pub fn inventory(sftp: &Sftp, root: &[u8], relative: &[u8]) -> anyhow::Result<Vec<TreeItem>> {
    fn visit(
        sftp: &Sftp,
        root: &[u8],
        path: &[u8],
        items: &mut Vec<TreeItem>,
        start: std::time::Instant,
    ) -> anyhow::Result<()> {
        ensure!(
            items.len() < 100_000 && start.elapsed().as_secs() < 45,
            "folder inventory too large; delete smaller subtrees"
        );
        safe(sftp, root, path)?;
        let full = join(root, path);
        let attrs = sftp.lstat(&full)?;
        let is_dir = attrs.file_type() == FileType::Dir;
        ensure!(
            is_dir || attrs.file_type() == FileType::File,
            "folder contains symlinks or unsupported files"
        );
        items.push(TreeItem {
            path: path.to_vec(),
            attrs,
        });
        if is_dir {
            for child in sftp.read_dir(&full)? {
                visit(sftp, root, &join(path, &child.name), items, start)?;
            }
        }
        Ok(())
    }
    let mut items = Vec::new();
    visit(sftp, root, relative, &mut items, std::time::Instant::now())?;
    items.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(items)
}

pub fn same_tree(a: &[TreeItem], b: &[TreeItem]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, b)| a.path == b.path && same(&a.attrs, &b.attrs))
}

pub fn conflict(path: &[u8], id: i64) -> Vec<u8> {
    let slash = path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    let name = &path[slash..];
    let dot = name
        .iter()
        .rposition(|&b| b == b'.')
        .filter(|&i| i > 0)
        .unwrap_or(name.len());
    let mut out = path[..slash].to_vec();
    out.extend_from_slice(&name[..dot]);
    out.extend_from_slice(
        format!(
            " (conflict {}-{id})",
            chrono::Utc::now().format("%Y%m%dT%H%M%SZ")
        )
        .as_bytes(),
    );
    out.extend_from_slice(&name[dot..]);
    out
}

pub fn require_atomic(sftp: &Sftp) -> anyhow::Result<()> {
    if !sftp.supports("posix-rename@openssh.com") {
        bail!(
            "writable mounts require posix-rename@openssh.com v1; use --read-only for this server"
        );
    }
    Ok(())
}
