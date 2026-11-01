//! Bringing what Explorer already shows up to date with the server.
//!
//! Only folders that have been listed are revisited: an unlisted one has nothing local to
//! correct, and listing it would fetch names nobody asked for. Files changed locally (no
//! longer in sync) are left alone rather than overwritten or deleted.

use std::{
    collections::HashMap,
    fmt, io,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, bail};
use cloud_filter::{placeholder::PlaceholderInfo, placeholder_create_info::BatchCreate};

use super::*;

#[derive(Debug, Default)]
pub struct RefreshStats {
    pub folders: usize,
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    /// Kept because they were changed locally.
    pub kept: usize,
    pub failed: usize,
}

impl fmt::Display for RefreshStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} folders checked: {} added, {} updated, {} removed",
            self.folders, self.added, self.updated, self.removed
        )?;
        if self.kept > 0 {
            write!(f, ", {} kept for local changes", self.kept)?;
        }
        if self.failed > 0 {
            write!(f, ", {} failed (see log)", self.failed)?;
        }
        Ok(())
    }
}

/// A file or folder in a local placeholder folder.
struct LocalEntry {
    path: PathBuf,
    is_dir: bool,
    /// `None` if it isn't one of our placeholders (created locally).
    identity: Option<Identity>,
    changed_locally: bool,
}

impl Provider {
    /// Re-lists every folder already listed, adding, updating and removing placeholders to
    /// match the server. Stops early once `cancel` is set.
    pub fn refresh(&self, cancel: &AtomicBool) -> anyhow::Result<RefreshStats> {
        let _gate = self.writeback.as_ref().map(|w| w.gate.lock().unwrap());
        let session = self.link.session().context("not connected")?;
        let mut stats = RefreshStats::default();
        self.refresh_dir(
            &session.sftp,
            &self.local_root,
            &Identity::root(),
            &mut stats,
            cancel,
        )?;
        Ok(stats)
    }

    fn refresh_dir(
        &self,
        sftp: &Sftp,
        local: &Path,
        dir: &Identity,
        stats: &mut RefreshStats,
        cancel: &AtomicBool,
    ) -> anyhow::Result<()> {
        if cancel.load(Ordering::Relaxed) {
            bail!("cancelled");
        }
        stats.folders += 1;
        let remote = self.remote_path(dir);
        let (children, _) = self
            .remote_children(sftp, dir, false)
            .with_context(|| format!("listing {}", show(&remote)))?;

        let mut locals = HashMap::new();
        for entry in fs::read_dir(local)? {
            let entry = entry?;
            let path = entry.path();
            let info = Placeholder::open(&path)
                .ok()
                .and_then(|p| p.info().ok().flatten());
            let local = LocalEntry {
                is_dir: entry.file_type()?.is_dir(),
                identity: info.as_ref().and_then(|i| Identity::decode(i.blob())),
                changed_locally: info.as_ref().is_some_and(changed_locally),
                path,
            };
            locals.insert(entry.file_name().to_string_lossy().to_uppercase(), local);
        }

        let mut new = Vec::new();
        for child in &children {
            if self
                .writeback
                .as_ref()
                .is_some_and(|w| w.pending_path(&local.join(&child.name)))
            {
                stats.kept += 1;
                locals.remove(&child.name.to_uppercase());
                continue;
            }
            let Some(local) = locals.remove(&child.name.to_uppercase()) else {
                new.push(child);
                continue;
            };
            let Some(ours) = &local.identity else {
                continue; // made locally; not ours to touch
            };
            if ours.path != child.identity.path || local.is_dir != child.is_dir() {
                // The name now belongs to a different remote entry.
                if self.remove_local(&local, stats) {
                    new.push(child);
                }
            } else if child.is_dir() {
                if is_populated(&local.path)
                    && let Err(e) = self.refresh_dir(sftp, &local.path, ours, stats, cancel)
                {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(e);
                    }
                    log!("!! refreshing {}: {e:#}", local.path.display());
                    stats.failed += 1;
                }
            } else if (ours.size, ours.mtime) != (child.identity.size, child.identity.mtime) {
                if local.changed_locally {
                    log!("kept {}: changed locally", local.path.display());
                    stats.kept += 1;
                    continue;
                }
                match update_placeholder(&local.path, &child.identity, &child.attrs) {
                    Ok(()) => {
                        if let Some(w) = &self.writeback {
                            w.refreshed(&local.path, &child.identity, &child.attrs)?;
                        }
                        log!("updated {}", local.path.display());
                        stats.updated += 1;
                        // A pinned file must be downloaded again.
                        self.worker.push(Task::Pin(local.path.clone()));
                    }
                    Err(e) => {
                        log!("!! updating {}: {e:#}", local.path.display());
                        stats.failed += 1;
                    }
                }
            }
        }
        for local in locals.into_values() {
            if local.identity.is_some() {
                self.remove_local(&local, stats);
            }
        }

        let mut placeholders: Vec<_> = new.iter().filter_map(|c| c.placeholder()).collect();
        if !placeholders.is_empty() {
            // The batch reports the first failure; each entry has its own result.
            _ = placeholders.create(local);
            for (placeholder, child) in placeholders.iter().zip(&new) {
                match placeholder.result() {
                    Ok(_) => {
                        log!("added {}", local.join(&child.name).display());
                        stats.added += 1;
                    }
                    Err(e) => {
                        log!("!! adding {}: {e}", local.join(&child.name).display());
                        stats.failed += 1;
                    }
                }
            }
        }
        if let Some(w) = &self.writeback {
            w.listed(local, &children)?;
        }
        Ok(())
    }

    /// Removes a placeholder whose remote entry is gone; true if it is gone locally too.
    fn remove_local(&self, local: &LocalEntry, stats: &mut RefreshStats) -> bool {
        if self
            .writeback
            .as_ref()
            .is_some_and(|w| w.pending_path(&local.path))
            || (!local.is_dir && local.changed_locally)
        {
            log!("kept {}: changed locally", local.path.display());
            stats.kept += 1;
            return false;
        }
        match remove_tree(&local.path) {
            Ok(()) => {
                if let Some(w) = &self.writeback
                    && let Err(e) = w.forget(&local.path)
                {
                    log!("!! forgetting removed placeholder: {e:#}");
                }
                log!("removed {} (gone from the server)", local.path.display());
                stats.removed += 1;
                true
            }
            Err(e) => {
                log!("!! removing {}: {e}", local.path.display());
                stats.failed += 1;
                false
            }
        }
    }
}

/// Deletes a placeholder file or folder, never listing a folder that was not listed yet and
/// keeping files changed locally (the folder then stays too).
fn remove_tree(path: &Path) -> io::Result<()> {
    if !path.is_dir() {
        return local::remove_clean(path).map_err(io::Error::other);
    }
    if is_populated(path) {
        for entry in fs::read_dir(path)? {
            let child = entry?.path();
            let changed = !child.is_dir()
                && Placeholder::open(&child)
                    .ok()
                    .and_then(|p| p.info().ok().flatten())
                    .is_some_and(|i| changed_locally(&i));
            if !changed {
                remove_tree(&child)?;
            }
        }
    }
    local::remove_clean(path).map_err(io::Error::other)
}

/// Whether Windows has listed this placeholder folder (an unlisted one is "partial").
fn is_populated(dir: &Path) -> bool {
    Placeholder::open(dir)
        .and_then(|p| p.state())
        .ok()
        .flatten()
        .is_some_and(|s| !s.partial())
}

/// Whether a file has data written locally. Windows clears the in-sync flag for some writers
/// but not others (an append from Git Bash leaves it set), so modified bytes count too.
fn changed_locally(info: &PlaceholderInfo) -> bool {
    !info.is_in_sync() || info.modified_data_size() > 0
}
