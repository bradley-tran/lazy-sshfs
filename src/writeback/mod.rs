//! A durable, per-mount write-back queue. Cloud callbacks only record local intent;
//! the mount's background cycle performs network mutations and repairs local metadata.
pub mod journal;
pub mod local;
mod remote;

use crate::{
    config,
    identity::Identity,
    names,
    provider::{Child, Provider, join, placeholder},
    sftp::{Attrs, FileType, Sftp},
};
use anyhow::{Context, bail, ensure};
use cloud_filter::{placeholder::Placeholder, placeholder_create_info::BatchCreate};
use journal::{Entry, Journal, Kind, Operation};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn directory(name: &str) -> anyhow::Result<PathBuf> {
    // Mount names predate the write journal; never use them as unchecked path components.
    ensure!(
        !name.is_empty() && !name.contains(['/', '\\', ':']) && name != "." && name != "..",
        "invalid mount name"
    );
    Ok(config::state_dir()?.join("writeback").join(name))
}

#[derive(Default)]
pub struct Status {
    pub pending: usize,
    pub errors: Vec<String>,
    pub connected: bool,
    pub retryable: bool,
}

pub fn status(name: &str) -> anyhow::Result<Status> {
    let path = directory(name)?.join("state.sqlite");
    if !path.exists() {
        return Ok(Status::default());
    }
    let db = Journal::open(&path)?;
    let operations = db.operations()?;
    let retryable = operations
        .iter()
        .filter(|o| o.error.is_some())
        .all(|o| o.retryable);
    let mut errors: Vec<_> = operations
        .iter()
        .filter_map(|o| {
            o.error
                .as_ref()
                .map(|e| format!("{}: {e}", o.local.display()))
        })
        .collect();
    if let Some(e) = db.get("error")?.filter(|e| !e.is_empty()) {
        errors.push(e);
    }
    let queued: HashSet<_> = operations.iter().map(|o| o.entry).collect();
    let pending = operations.len()
        + db.dirty_entries()?
            .iter()
            .filter(|e| e.dirty && !queued.contains(&e.id))
            .count();
    Ok(Status {
        pending,
        errors,
        connected: db.get("connected")?.as_deref() == Some("true"),
        retryable,
    })
}

pub struct Writeback {
    pub gate: Mutex<()>,
    db: Mutex<Journal>,
    pub root: PathBuf,
    staging: PathBuf,
    changed: std::sync::Arc<Mutex<Instant>>,
    _watcher: Mutex<RecommendedWatcher>,
    pub active: AtomicBool,
}

impl Writeback {
    pub fn new(name: &str, root: &Path) -> anyhow::Result<Self> {
        let dir = directory(name)?;
        let staging = dir.join("staging");
        fs::create_dir_all(&staging)?;
        let changed = std::sync::Arc::new(Mutex::new(Instant::now() - Duration::from_secs(2)));
        let tick = changed.clone();
        let mut watcher =
            notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                // Overflow/errors also request a scan; the persisted catalog is authoritative.
                if let Err(e) = &event {
                    log!("!! write watcher: {e}; reconciling the local tree");
                }
                *tick.lock().unwrap() = Instant::now();
            })?;
        watcher.watch(root, RecursiveMode::Recursive)?;
        Ok(Self {
            gate: Mutex::new(()),
            db: Mutex::new(Journal::open(&dir.join("state.sqlite"))?),
            root: root.to_path_buf(),
            staging,
            changed,
            _watcher: Mutex::new(watcher),
            active: AtomicBool::new(false),
        })
    }

    pub fn wake(&self) {
        *self.changed.lock().unwrap() = Instant::now() - Duration::from_secs(1);
    }
    pub fn due(&self) -> bool {
        self.changed.lock().unwrap().elapsed() >= Duration::from_secs(1)
    }
    pub fn connected(&self, connected: bool) {
        let value = if connected { "true" } else { "false" };
        let mut db = self.db.lock().unwrap();
        if db.get("connected").ok().flatten().as_deref() != Some(value) {
            let _ = db.set("connected", value);
        }
    }
    pub fn error(&self, error: &str) {
        let _ = self.db.lock().unwrap().set("error", error);
    }

    pub fn pending_path(&self, path: &Path) -> bool {
        let Ok(relative) = path.strip_prefix(&self.root) else {
            return true;
        };
        let db = self.db.lock().unwrap();
        let Ok(entries) = db.dirty_entries() else {
            return true;
        };
        if entries
            .iter()
            .any(|e| e.dirty && (e.local == relative || e.local.starts_with(relative)))
        {
            return true;
        }
        db.operations().map_or(true, |ops| {
            ops.iter().any(|o| {
                o.local == relative
                    || o.local.starts_with(relative)
                    || relative.starts_with(&o.local)
            })
        })
    }

    pub fn resolve(&self, fid: i64, mut identity: Identity) -> Identity {
        if let Ok(Some(e)) = self.db.lock().unwrap().by_fid(fid) {
            identity.path = e.remote.clone();
            if let Some(a) = &e.baseline {
                identity.size = a.size.unwrap_or(0);
                identity.mtime = a.mtime.unwrap_or(0) as u64;
            }
        }
        identity
    }

    pub fn listed(&self, dir: &Path, children: &[Child]) -> anyhow::Result<()> {
        for child in children {
            let path = dir.join(&child.name);
            if !path.exists() {
                continue;
            }
            if local::identity(&path).is_none_or(|i| i.path != child.identity.path) {
                continue;
            }
            let fid = local::file_id(&path)?;
            let relative = path.strip_prefix(&self.root)?.to_path_buf();
            let signature = local::signature(&path)?;
            let disk_dirty = local::dirty(&path);
            let mut db = self.db.lock().unwrap();
            let parent = dir.strip_prefix(&self.root)?;
            let desired = if let Some(parent) = db.by_local(parent)? {
                join(
                    &parent.desired,
                    child.identity.path.rsplit(|&b| b == b'/').next().unwrap(),
                )
            } else {
                child.identity.path.clone()
            };
            if let Some(existing) = db.by_fid(fid)?.or(db.by_local(&relative)?) {
                if existing.dirty
                    || disk_dirty
                    || (!existing.is_dir && existing.signature.as_ref() != Some(&signature))
                    || db.operations()?.iter().any(|o| o.entry == existing.id)
                {
                    continue;
                }
                let mut e = existing.clone();
                if e.baseline.as_ref() != Some(&child.attrs) {
                    e.hash = None;
                }
                e.fid = fid;
                e.remote = child.identity.path.clone();
                e.desired = desired;
                e.baseline = Some(child.attrs.clone());
                e.linked = child.linked;
                e.signature = Some(signature);
                db.transaction(|db| db.save_entry(&mut e))?;
            } else {
                let mut e = Entry {
                    id: 0,
                    fid,
                    local: relative,
                    remote: child.identity.path.clone(),
                    desired,
                    is_dir: child.is_dir(),
                    linked: child.linked,
                    baseline: Some(child.attrs.clone()),
                    hash: None,
                    signature: Some(signature),
                    dirty: disk_dirty,
                };
                db.transaction(|db| db.save_entry(&mut e))?;
            }
        }
        Ok(())
    }

    pub fn hydrated(&self, fid: i64, identity: &Identity, hash: String) {
        let mut db = self.db.lock().unwrap();
        if let Ok(Some(mut e)) = db.by_fid(fid)
            && e.remote == identity.path
            && e.baseline.as_ref().is_some_and(|a| {
                a.size.unwrap_or(0) == identity.size
                    && a.mtime.unwrap_or(0) as u64 == identity.mtime
            })
        {
            e.hash = Some(hash);
            let _ = db.transaction(|db| db.save_entry(&mut e));
        }
    }

    pub fn refreshed(&self, path: &Path, identity: &Identity, attrs: &Attrs) -> anyhow::Result<()> {
        let relative = path.strip_prefix(&self.root)?;
        let signature = local::signature(path)?;
        let mut db = self.db.lock().unwrap();
        for mut e in db.entries()?.into_iter().filter(|e| e.local == relative) {
            if db.operations()?.iter().any(|o| o.entry == e.id) {
                continue;
            }
            e.remote = identity.path.clone();
            e.desired = e.remote.clone();
            e.baseline = Some(attrs.clone());
            e.hash = None;
            e.signature = Some(signature.clone());
            e.dirty = false;
            db.save_entry(&mut e)?;
        }
        Ok(())
    }

    pub fn forget(&self, path: &Path) -> anyhow::Result<()> {
        let relative = path.strip_prefix(&self.root)?;
        self.db.lock().unwrap().transaction(|db| {
            let ops = db.operations()?;
            for e in db
                .entries()?
                .into_iter()
                .filter(|e| e.local == relative || e.local.starts_with(relative))
            {
                ensure!(
                    !e.dirty && !ops.iter().any(|o| o.entry == e.id),
                    "local changes appeared while removing a remote entry"
                );
                db.remove_entry(e.id)?;
            }
            Ok(())
        })
    }

    pub fn prepare(
        &self,
        provider: &Provider,
        path: &Path,
        target: Option<&Path>,
        is_dir: bool,
    ) -> anyhow::Result<i64> {
        let relative = path.strip_prefix(&self.root)?.to_path_buf();
        let fid = local::file_id(path)?;
        self.import(path, Some(provider))?;
        let mut e = self
            .db
            .lock()
            .unwrap()
            .by_fid(fid)?
            .context("file not yet catalogued; retry the operation")?;
        ensure!(!e.linked, "remote symlinks are read-only");
        let mut op = Operation::new(
            &e,
            if target.is_some() {
                Kind::Rename
            } else {
                Kind::Delete
            },
        );
        op.phase = "intent".into();
        op.previous = relative;
        if let Some(target) = target {
            let target = target
                .strip_prefix(&self.root)
                .context("moves outside this mount are not supported")?;
            op.local = target.to_path_buf();
            op.to = self.desired(target)?;
            if target.file_name() == path.file_name() {
                let parent = op
                    .to
                    .iter()
                    .rposition(|&b| b == b'/')
                    .map_or(&b""[..], |i| &op.to[..i]);
                op.to = join(parent, e.desired.rsplit(|&b| b == b'/').next().unwrap());
            }
            ensure!(
                Identity {
                    path: op.to.clone(),
                    ..Identity::root()
                }
                .encode()
                .is_some(),
                "destination path too long"
            );
        } else if is_dir && e.baseline.is_some() {
            op.inventory = if let Some(session) = provider.link().session() {
                let items = remote::inventory(&session.sftp, &provider.remote_root, &e.remote)?;
                self.db.lock().unwrap().save_inventory(&e.desired, &items)?;
                items
            } else {
                self.db
                    .lock()
                    .unwrap()
                    .inventory(&e.desired)?
                    .context("offline folder deletion requires a complete online inventory")?
            };
        }
        if let Some(session) = provider.link().session() {
            remote::safe(&session.sftp, &provider.remote_root, &op.from)?;
            if target.is_some() {
                remote::safe(&session.sftp, &provider.remote_root, &op.to)?;
            }
        }
        let mut db = self.db.lock().unwrap();
        db.transaction(|db| {
            db.save_op(&mut op)?;
            e.dirty = true;
            db.save_entry(&mut e)
        })?;
        Ok(op.id)
    }

    pub fn cancel_intent(&self, id: i64) {
        let _ = self.db.lock().unwrap().remove_op(id);
    }
    pub fn completed(&self, path: &Path, previous: Option<&Path>, deleted: bool) {
        let mut db = self.db.lock().unwrap();
        if let Ok(ops) = db.operations() {
            for mut op in ops.into_iter().filter(|o| {
                o.phase == "intent"
                    && if deleted {
                        self.root.join(&o.previous) == path && o.kind == Kind::Delete
                    } else {
                        self.root.join(&o.local) == path
                            && previous.is_none_or(|p| self.root.join(&o.previous) == p)
                    }
            }) {
                op.phase = "ready".into();
                let _ = db.save_op(&mut op);
            }
        }
        drop(db);
        self.wake();
    }

    fn desired(&self, relative: &Path) -> anyhow::Result<Vec<u8>> {
        let parent = relative.parent().unwrap_or(Path::new(""));
        let base = if parent.as_os_str().is_empty() {
            Vec::new()
        } else {
            self.db
                .lock()
                .unwrap()
                .by_local(parent)?
                .map(|e| e.desired)
                .context("destination parent not yet catalogued; retry the operation")?
        };
        let name = relative
            .file_name()
            .and_then(|n| n.to_str())
            .context("filename is not valid Unicode")?;
        Ok(join(&base, name.as_bytes()))
    }

    fn import(&self, path: &Path, provider: Option<&Provider>) -> anyhow::Result<()> {
        let relative = path.strip_prefix(&self.root)?.to_path_buf();
        let fid = local::file_id(path)?;
        if self.db.lock().unwrap().by_fid(fid)?.is_some() {
            return Ok(());
        }
        let identity = local::identity(path);
        let is_dir = path.is_dir();
        let remote = if let Some(id) = &identity {
            id.path.clone()
        } else {
            self.desired(&relative)?
        };
        let signature = local::signature(path)?;
        let mut baseline = identity.as_ref().map(|i| Attrs {
            size: if is_dir { None } else { Some(i.size) },
            mtime: Some(i.mtime as u32),
            permissions: Some(if is_dir { 0o040755 } else { 0o100644 }),
            ..Attrs::default()
        });
        let mut linked = identity.as_ref().is_some_and(|i| i.links > 0);
        if let Some(session) = provider.and_then(|p| p.link().session()) {
            let p = provider.unwrap();
            if let Some(attrs) = remote::stat(&session.sftp, &join(&p.remote_root, &remote))? {
                linked |= attrs.file_type() == FileType::Symlink;
                if identity.as_ref().is_some_and(|i| {
                    i.size == attrs.size.unwrap_or(0) && i.mtime == attrs.mtime.unwrap_or(0) as u64
                }) {
                    baseline = Some(attrs);
                }
            }
        }
        let mut e = Entry {
            id: 0,
            fid,
            local: relative,
            remote: remote.clone(),
            desired: remote,
            is_dir,
            linked,
            baseline,
            hash: None,
            signature: Some(signature),
            dirty: identity.is_none() || local::dirty(path),
        };
        self.db
            .lock()
            .unwrap()
            .transaction(|db| db.save_entry(&mut e))
    }

    pub fn cycle(&self, provider: &Provider) -> anyhow::Result<()> {
        let _gate = self.gate.lock().unwrap();
        self.scan(provider)?;
        let Some(session) = provider.link().session() else {
            self.connected(false);
            bail!("SSH is disconnected; changes remain queued");
        };
        self.connected(true);
        remote::require_atomic(&session.sftp)?;
        let mut failed = Vec::<Vec<u8>>::new();
        let ops = self.db.lock().unwrap().operations()?;
        for queued in &ops {
            let Some(mut op) = self
                .db
                .lock()
                .unwrap()
                .operations()?
                .into_iter()
                .find(|o| o.id == queued.id)
            else {
                continue;
            };
            if op.phase == "intent" {
                continue;
            }
            if op.kind == Kind::Delete
                && ops.iter().any(|parent| {
                    parent.kind == Kind::Delete
                        && parent.is_dir
                        && parent.id != op.id
                        && parent.phase != "intent"
                        && below(&op.from, &parent.from)
                        && op.from != parent.from
                        && !parent.inventory.is_empty()
                })
            {
                continue;
            }
            if failed
                .iter()
                .any(|p| below(&op.from, p) || below(&op.to, p))
            {
                continue;
            }
            let result = self.process(provider, &session.sftp, &mut op);
            if let Err(error) = result {
                op.retryable = transient(&error) || op.phase == "ready" && op.retryable;
                let message = format!("{error:#}");
                if op.error.as_deref() != Some(&message) {
                    log!("!! syncing {}: {message}", op.local.display());
                }
                op.error = Some(message);
                self.db.lock().unwrap().save_op(&mut op)?;
                failed.push(op.to.clone());
                if session.sftp.disconnected().is_some() {
                    break;
                }
            } else {
                self.refresh_parents(provider, &session.sftp, &op)?;
            }
        }
        self.error("");
        self.cache_inventories(provider, &session.sftp, !ops.is_empty())?;
        Ok(())
    }

    fn cache_inventories(
        &self,
        provider: &Provider,
        sftp: &Sftp,
        changed: bool,
    ) -> anyhow::Result<()> {
        let entries = self.db.lock().unwrap().entries()?;
        let ops = self.db.lock().unwrap().operations()?;
        for dir in entries
            .iter()
            .filter(|e| e.is_dir && !e.linked && e.baseline.is_some())
        {
            if ops
                .iter()
                .any(|o| below(&o.from, &dir.remote) || below(&o.to, &dir.remote))
            {
                continue;
            }
            if !changed && self.db.lock().unwrap().inventory(&dir.remote)?.is_some() {
                continue;
            }
            if entries.iter().any(|e| {
                e.local.starts_with(&dir.local)
                    && (e.linked
                        || e.baseline.is_none()
                        || e.is_dir
                            && !local::populated(&self.root.join(&e.local)).unwrap_or(false))
            }) {
                continue;
            }
            if let Ok(items) = remote::inventory(sftp, &provider.remote_root, &dir.remote) {
                self.db
                    .lock()
                    .unwrap()
                    .save_inventory(&dir.remote, &items)?;
            }
        }
        Ok(())
    }

    fn refresh_parents(
        &self,
        provider: &Provider,
        sftp: &Sftp,
        op: &Operation,
    ) -> anyhow::Result<()> {
        let paths = [&op.from, &op.to];
        for path in paths {
            let Some(slash) = path.iter().rposition(|&b| b == b'/') else {
                continue;
            };
            let parent = &path[..slash];
            if let Some(attrs) = remote::stat(sftp, &join(&provider.remote_root, parent))? {
                let mut db = self.db.lock().unwrap();
                for mut e in db
                    .entries()?
                    .into_iter()
                    .filter(|e| e.is_dir && e.remote == parent && e.baseline.is_some())
                {
                    e.baseline = Some(attrs.clone());
                    db.save_entry(&mut e)?;
                    for mut queued in db
                        .operations()?
                        .into_iter()
                        .filter(|o| o.entry == e.id && o.kind == Kind::Rename && o.phase == "ready")
                    {
                        queued.baseline = Some(attrs.clone());
                        db.save_op(&mut queued)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn scan(&self, provider: &Provider) -> anyhow::Result<()> {
        let paths = local::walk(&self.root)?;
        let mut seen = HashSet::new();
        for relative in paths {
            let path = self.root.join(&relative);
            let fid = match local::file_id(&path) {
                Ok(id) => id,
                Err(_) if !path.exists() => continue,
                Err(e) => return Err(e),
            };
            seen.insert(fid);
            let (by_fid, by_path) = {
                let db = self.db.lock().unwrap();
                (db.by_fid(fid)?, db.by_local(&relative)?)
            };
            let replacement = match (&by_fid, &by_path) {
                (Some(source), Some(destination))
                    if source.id != destination.id && source.local != relative =>
                {
                    Some((source.clone(), destination.clone()))
                }
                _ => None,
            };
            let mut e = if let Some((mut source, mut destination)) = replacement {
                // An editor may save a temporary file long enough for it to upload,
                // then atomically replace the original. Keep the original's baseline
                // for the final upload, and clean up the now-obsolete remote temporary.
                let mut db = self.db.lock().unwrap();
                db.transaction(|db| {
                    for old in db
                        .operations()?
                        .into_iter()
                        .filter(|o| o.entry == source.id || o.entry == destination.id)
                    {
                        db.remove_op(old.id)?;
                    }
                    destination.fid = fid;
                    destination.dirty = true;
                    db.save_entry(&mut destination)?;
                    source.fid = 0;
                    db.save_entry(&mut source)?;
                    let mut cleanup = Operation::new(&source, Kind::Delete);
                    db.save_op(&mut cleanup)?;
                    Ok(())
                })?;
                destination
            } else if let Some(e) = by_fid {
                e
            } else if let Some(e) = by_path {
                // Editors commonly save by replacing the inode at the same path.
                let mut e = e.clone();
                e.fid = fid;
                e.dirty = true;
                let mut db = self.db.lock().unwrap();
                for op in db
                    .operations()?
                    .into_iter()
                    .filter(|o| o.entry == e.id && o.kind == Kind::Delete)
                {
                    db.remove_op(op.id)?;
                }
                e
            } else {
                self.import(&path, Some(provider))?;
                self.db
                    .lock()
                    .unwrap()
                    .by_fid(fid)?
                    .context("catalog import failed")?
            };
            if e.local != relative {
                let old = e.local.clone();
                let mut db = self.db.lock().unwrap();
                let ops = db.operations()?;
                let repair = ops.iter().find(|o| {
                    let remote = if let Some(fork) = &o.fork {
                        fork
                    } else if o.entry == e.id
                        && o.kind == Kind::Upload
                        && o.conflict
                        && o.phase == "committed"
                    {
                        &o.to
                    } else {
                        return false;
                    };
                    let parent = o.local.parent().unwrap_or(Path::new(""));
                    let target = parent.join(names::windows_name(
                        remote.rsplit(|&b| b == b'/').next().unwrap(),
                    ));
                    e.local.strip_prefix(&o.local).is_ok_and(|suffix| {
                        relative
                            == if suffix.as_os_str().is_empty() {
                                target.clone()
                            } else {
                                target.join(suffix)
                            }
                    })
                });
                let ancestor = ops.iter().find(|o| {
                    o.kind == Kind::Rename
                        && e.local.starts_with(&o.previous)
                        && relative == o.local.join(e.local.strip_prefix(&o.previous).unwrap())
                });
                if let Some(repair) = repair {
                    if repair.fork.is_none() {
                        e.desired = repair.to.clone();
                    }
                } else if let Some(parent) = ancestor {
                    e.desired = replace_prefix(&e.desired, &parent.from, &parent.to);
                } else if !ops
                    .iter()
                    .any(|o| o.entry == e.id && o.kind == Kind::Rename && o.local == relative)
                {
                    drop(db);
                    let mut op = Operation::new(&e, Kind::Rename);
                    op.previous = old;
                    op.local = relative.clone();
                    op.to = self.desired(&relative)?;
                    e.desired = op.to.clone();
                    db = self.db.lock().unwrap();
                    db.transaction(|db| db.save_op(&mut op))?;
                }
                e.local = relative.clone();
                e.desired = ops
                    .iter()
                    .rev()
                    .find(|o| o.entry == e.id && o.kind == Kind::Rename && o.local == relative)
                    .map(|o| o.to.clone())
                    .unwrap_or_else(|| e.desired.clone());
                for mut op in db.operations()?.into_iter().filter(|o| {
                    o.entry == e.id
                        && o.phase == "intent"
                        && o.kind == Kind::Rename
                        && o.local == relative
                }) {
                    op.phase = "ready".into();
                    e.desired = op.to.clone();
                    db.save_op(&mut op)?;
                }
            }
            let sig = local::signature(&path)?;
            if !e.is_dir && (e.signature.as_ref() != Some(&sig) || local::dirty(&path)) {
                e.dirty = true;
            }
            let mut db = self.db.lock().unwrap();
            let ops = db.operations()?;
            if e.dirty
                && !ops
                    .iter()
                    .any(|o| o.entry == e.id && o.kind == Kind::Delete)
            {
                let kind = if e.is_dir { Kind::Mkdir } else { Kind::Upload };
                if !ops.iter().any(|o| o.entry == e.id && o.kind == kind)
                    && (!e.is_dir || e.baseline.is_none())
                {
                    let mut op = Operation::new(&e, kind);
                    db.transaction(|db| db.save_op(&mut op))?;
                }
            }
            if db.by_id(e.id)?.as_ref() != Some(&e) {
                db.transaction(|db| db.save_entry(&mut e))?;
            }
        }
        let entries = self.db.lock().unwrap().entries()?;
        let missing: HashSet<_> = entries
            .iter()
            .filter(|e| !seen.contains(&e.fid) && !self.root.join(&e.local).exists())
            .map(|e| e.id)
            .collect();
        let mut db = self.db.lock().unwrap();
        let ops = db.operations()?;
        for e in entries.iter().filter(|e| missing.contains(&e.id)) {
            if ops
                .iter()
                .any(|o| o.entry == e.id && o.kind == Kind::Rename)
            {
                continue;
            }
            if !ops
                .iter()
                .any(|o| o.entry == e.id && o.kind == Kind::Delete)
            {
                let mut op = Operation::new(e, Kind::Delete);
                if e.is_dir && e.baseline.is_some() {
                    op.inventory = db.inventory(&e.desired)?.unwrap_or_default();
                    if op.inventory.is_empty() {
                        op.error=Some("folder disappeared without a complete inventory; remote deletion is blocked".into());
                    }
                }
                db.transaction(|db| db.save_op(&mut op))?;
            }
        }
        // A crash can occur after the local mutation but before its completion callback.
        let intents = db.operations()?;
        drop(db);
        for mut op in intents.into_iter().filter(|o| o.phase == "intent") {
            let done = if op.kind == Kind::Delete {
                !self.root.join(&op.previous).exists()
            } else {
                entries
                    .iter()
                    .find(|e| e.id == op.entry)
                    .is_some_and(|e| local::file_id(&self.root.join(&op.local)).ok() == Some(e.fid))
            };
            if done {
                op.phase = "ready".into();
                self.db.lock().unwrap().save_op(&mut op)?;
            } else if now().saturating_sub(op.created) > 60 && self.root.join(&op.previous).exists()
            {
                self.db.lock().unwrap().remove_op(op.id)?;
            }
        }
        let obsolete = self.db.lock().unwrap().operations()?;
        for deleted in obsolete.iter().filter(|o| o.kind == Kind::Delete) {
            for old in obsolete.iter().filter(|o| {
                o.entry == deleted.entry
                    && o.id < deleted.id
                    && o.kind == Kind::Upload
                    && o.phase != "committed"
                    && o.phase != "publishing"
            }) {
                self.finish(old)?;
            }
        }
        // Staging works while offline; all user bytes remain in their local files as well.
        let staging_ops = self.db.lock().unwrap().operations()?;
        for mut op in staging_ops
            .into_iter()
            .filter(|o| o.kind == Kind::Upload && o.phase == "ready")
        {
            let e = self.entry(op.entry)?;
            if e.linked {
                op.error =
                    Some("remote symlinks are read-only; local changes were retained".into());
                self.db.lock().unwrap().save_op(&mut op)?;
                continue;
            }
            op.local = e.local.clone();
            let snapshot = format!("{}.bin", op.id);
            match local::snapshot(&self.root.join(&e.local), &self.staging.join(&snapshot)) {
                Ok((sig, usn, digest)) => {
                    op.signature = Some(sig);
                    op.usn = Some(usn);
                    op.digest = Some(digest);
                    op.snapshot = Some(snapshot);
                    op.phase = "staged".into();
                    op.error = None;
                    op.retryable = false;
                }
                Err(error) => {
                    op.retryable = transient(&error);
                    op.error = Some(format!("{error:#}"));
                }
            }
            self.db.lock().unwrap().save_op(&mut op)?;
        }
        Ok(())
    }

    fn entry(&self, id: i64) -> anyhow::Result<Entry> {
        self.db
            .lock()
            .unwrap()
            .by_id(id)?
            .context("queued entry missing from catalog")
    }
    fn save(&self, op: &mut Operation) -> anyhow::Result<()> {
        self.db.lock().unwrap().save_op(op)
    }

    fn process(&self, provider: &Provider, sftp: &Sftp, op: &mut Operation) -> anyhow::Result<()> {
        let e = self.entry(op.entry)?;
        ensure!(!e.linked, "remote symlinks are read-only");
        remote::safe(sftp, &provider.remote_root, &op.from)?;
        remote::safe(sftp, &provider.remote_root, &op.to)?;
        if op.phase == "forking" {
            return self.fork_tree(provider, sftp, op);
        }
        match op.kind {
            Kind::Upload => self.upload(provider, sftp, op),
            Kind::Mkdir => self.mkdir(provider, sftp, op),
            Kind::Rename => self.rename(provider, sftp, op),
            Kind::Delete => self.delete(provider, sftp, op),
        }
    }

    fn upload(&self, provider: &Provider, sftp: &Sftp, op: &mut Operation) -> anyhow::Result<()> {
        ensure!(op.phase != "ready", "file is not ready for upload");
        let digest = op.digest.clone().context("missing staged digest")?;
        let full = join(&provider.remote_root, &op.to);
        if op.phase == "publishing"
            && let Some(a) = remote::stat(sftp, &full)?
            && a.file_type() == FileType::File
            && remote::hash(sftp, &full, a.size.unwrap_or(0))? == digest
        {
            op.phase = "committed".into();
            self.save(op)?;
        }
        if op.phase != "committed" {
            if !op.conflict
                && !remote::matches(
                    sftp,
                    &full,
                    op.baseline.as_ref(),
                    op.baseline_hash.as_deref(),
                )?
            {
                op.to = remote::conflict(&op.to, op.id);
                op.conflict = true;
                op.phase = "staged".into();
                self.save(op)?;
            }
            let full = join(&provider.remote_root, &op.to);
            let temp = if let Some(temp) = &op.temp {
                temp.clone()
            } else {
                let parent = op
                    .to
                    .iter()
                    .rposition(|&b| b == b'/')
                    .map_or(&b""[..], |i| &op.to[..i]);
                let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
                let temp = join(
                    parent,
                    format!(".lazy-sshfs-{}-{}-{nonce:x}.tmp", std::process::id(), op.id)
                        .as_bytes(),
                );
                op.temp = Some(temp.clone());
                self.save(op)?;
                temp
            };
            remote::safe(sftp, &provider.remote_root, &temp)?;
            let remote_temp = join(&provider.remote_root, &temp);
            let ready = if let Some(a) = remote::stat(sftp, &remote_temp)? {
                a.file_type() == FileType::File
                    && remote::hash(sftp, &remote_temp, a.size.unwrap_or(0))? == digest
            } else {
                false
            };
            if !ready && remote::stat(sftp, &remote_temp)?.is_some() {
                sftp.remove(&remote_temp)?;
            }
            let handle = if ready {
                sftp.open_write(&remote_temp)?
            } else {
                sftp.create(&remote_temp)?
            };
            let result = (|| -> anyhow::Result<()> {
                if !ready {
                    let source = fs::File::open(
                        self.staging
                            .join(op.snapshot.as_ref().context("missing snapshot")?),
                    )?;
                    sftp.write_from(&handle, source, 16)?;
                }
                let secs = op
                    .signature
                    .as_ref()
                    .context("missing snapshot signature")?
                    .written
                    .saturating_sub(116444736000000000)
                    / 10_000_000;
                sftp.fsetstat(
                    &handle,
                    &Attrs {
                        permissions: op
                            .baseline
                            .as_ref()
                            .and_then(|a| a.permissions)
                            .map(|p| p & 0o7777),
                        mtime: Some(secs.min(u32::MAX as u64) as u32),
                        atime: Some(now().min(u32::MAX as u64) as u32),
                        ..Attrs::default()
                    },
                )?;
                sftp.fsync(&handle)?;
                Ok(())
            })();
            let closed = sftp.close(handle);
            result?;
            closed?;
            if !op.conflict
                && !remote::matches(
                    sftp,
                    &full,
                    op.baseline.as_ref(),
                    op.baseline_hash.as_deref(),
                )?
            {
                op.to = remote::conflict(&op.to, op.id);
                op.conflict = true;
                self.save(op)?;
            }
            op.phase = "publishing".into();
            self.save(op)?;
            sftp.rename(
                &remote_temp,
                &join(&provider.remote_root, &op.to),
                !op.conflict && op.baseline.is_some(),
            )?;
            op.phase = "committed".into();
            self.save(op)?;
        }
        self.finish_upload(provider, sftp, op)
    }

    fn finish_upload(
        &self,
        provider: &Provider,
        sftp: &Sftp,
        op: &mut Operation,
    ) -> anyhow::Result<()> {
        let attrs = sftp.lstat(&join(&provider.remote_root, &op.to))?;
        let mut e = self.entry(op.entry)?;
        let path = self.root.join(&e.local);
        let unchanged =
            path.exists() && local::signature(&path).ok().as_ref() == op.signature.as_ref();
        if op.conflict {
            let basename = op.to.rsplit(|&b| b == b'/').next().unwrap();
            let relative = e
                .local
                .parent()
                .unwrap_or(Path::new(""))
                .join(names::windows_name(basename));
            let conflict_path = self.root.join(&relative);
            if !conflict_path.exists() {
                if unchanged {
                    fs::rename(&path, &conflict_path)?;
                } else {
                    fs::copy(
                        self.staging
                            .join(op.snapshot.as_ref().context("missing snapshot")?),
                        &conflict_path,
                    )?;
                }
            }
            let identity = Identity {
                path: op.to.clone(),
                size: attrs.size.unwrap_or(0),
                mtime: attrs.mtime.unwrap_or(0) as u64,
                links: 0,
            };
            let signature =
                local::acknowledge(&conflict_path, &identity, None, op.digest.as_deref())?;
            if unchanged || !path.exists() {
                e.local = relative;
                e.fid = local::file_id(&conflict_path)?;
                e.remote = op.to.clone();
                e.desired = op.to.clone();
                e.baseline = Some(attrs);
                e.hash = op.digest.clone();
                e.signature = Some(signature);
                e.dirty = false;
                self.db
                    .lock()
                    .unwrap()
                    .transaction(|db| db.save_entry(&mut e))?;
            } else {
                let mut fork = Entry {
                    id: 0,
                    fid: local::file_id(&conflict_path)?,
                    local: relative,
                    remote: op.to.clone(),
                    desired: op.to.clone(),
                    is_dir: false,
                    linked: false,
                    baseline: Some(attrs),
                    hash: op.digest.clone(),
                    signature: Some(signature),
                    dirty: false,
                };
                self.db
                    .lock()
                    .unwrap()
                    .transaction(|db| db.save_entry(&mut fork))?;
                e.dirty = true;
                self.db
                    .lock()
                    .unwrap()
                    .transaction(|db| db.save_entry(&mut e))?;
            }
            self.restore(provider, sftp, &op.from, &op.previous)?;
            log!(
                "conflict: kept the server version and uploaded {}",
                String::from_utf8_lossy(&op.to)
            );
        } else {
            e.remote = op.to.clone();
            e.baseline = Some(attrs.clone());
            e.hash = op.digest.clone();
            e.dirty = true;
            if unchanged {
                let identity = Identity {
                    path: e.remote.clone(),
                    size: attrs.size.unwrap_or(0),
                    mtime: attrs.mtime.unwrap_or(0) as u64,
                    links: 0,
                };
                match local::acknowledge(&path, &identity, op.usn, op.digest.as_deref()) {
                    Ok(signature) => {
                        e.signature = Some(signature);
                        e.dirty = false;
                    }
                    Err(error) => {
                        return Err(
                            error.context("upload committed; local metadata repair is pending")
                        );
                    }
                }
            }
            self.db.lock().unwrap().transaction(|db| {
                db.save_entry(&mut e)?;
                for mut next in db.operations()?.into_iter().filter(|o| {
                    o.entry == e.id && o.id > op.id && matches!(o.kind, Kind::Rename | Kind::Delete)
                }) {
                    next.baseline = e.baseline.clone();
                    next.baseline_hash = e.hash.clone();
                    db.save_op(&mut next)?;
                }
                Ok(())
            })?;
        }
        self.finish(op)?;
        provider.follow_pin(&self.root.join(&e.local));
        Ok(())
    }

    fn mkdir(&self, provider: &Provider, sftp: &Sftp, op: &mut Operation) -> anyhow::Result<()> {
        let path = join(&provider.remote_root, &op.to);
        if op.phase != "committed" {
            // A private ownership marker survives a lost RENAME reply. Unlike directory
            // timestamps, it lets us prove that the destination belongs to this operation.
            if op.temp.is_none() {
                let parent = op
                    .to
                    .iter()
                    .rposition(|&b| b == b'/')
                    .map_or(&b""[..], |i| &op.to[..i]);
                let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
                op.temp = Some(join(
                    parent,
                    format!(".lazy-sshfs-{}-{nonce:x}.dir", op.id).as_bytes(),
                ));
                self.save(op)?;
            }
            let temp = op.temp.as_ref().unwrap().clone();
            let marker = b".lazy-sshfs-owner";
            let contents = temp.clone();
            let digest = blake3::hash(&contents).to_hex().to_string();
            if remote::stat(sftp, &path)?.is_some() {
                if op.phase != "publishing" {
                    return self.fork_tree(provider, sftp, op);
                }
                let owner = join(&path, marker);
                let attrs = remote::stat(sftp, &owner)?.context(
                    "directory creation outcome is ambiguous; remote contents were preserved",
                )?;
                ensure!(
                    attrs.file_type() == FileType::File
                        && remote::hash(sftp, &owner, attrs.size.unwrap_or(0))? == digest,
                    "directory creation ownership changed; remote contents were preserved"
                );
            } else {
                remote::safe(sftp, &provider.remote_root, &temp)?;
                let temporary = join(&provider.remote_root, &temp);
                if remote::stat(sftp, &temporary)?.is_none() {
                    sftp.mkdir(&temporary)?;
                }
                ensure!(
                    sftp.read_dir(&temporary)?.iter().all(|e| e.name == marker),
                    "temporary directory has unexpected contents; preserved"
                );
                let owner = join(&temporary, marker);
                let valid = if let Some(attrs) = remote::stat(sftp, &owner)? {
                    attrs.file_type() == FileType::File
                        && remote::hash(sftp, &owner, attrs.size.unwrap_or(0))? == digest
                } else {
                    false
                };
                if !valid {
                    if remote::stat(sftp, &owner)?.is_some() {
                        sftp.remove(&owner)?;
                    }
                    let handle = sftp.create(&owner)?;
                    let result = sftp
                        .write_from(&handle, contents.as_slice(), 1)
                        .and_then(|_| sftp.fsync(&handle));
                    let closed = sftp.close(handle);
                    result?;
                    closed?;
                }
                op.phase = "publishing".into();
                self.save(op)?;
                sftp.rename(&temporary, &path, false)?;
            }
            op.phase = "committed".into();
            self.save(op)?;
        }
        let marker = join(&path, b".lazy-sshfs-owner");
        if let Some(attrs) = remote::stat(sftp, &marker)? {
            let contents = op
                .temp
                .as_ref()
                .context("directory ownership marker has no journal token")?;
            ensure!(
                attrs.file_type() == FileType::File
                    && remote::hash(sftp, &marker, attrs.size.unwrap_or(0))?
                        == blake3::hash(contents).to_hex().as_str(),
                "directory ownership marker changed; preserved"
            );
            sftp.remove(&marker)?;
        }
        let attrs = sftp.lstat(&path)?;
        let mut e = self.entry(op.entry)?;
        e.remote = op.to.clone();
        e.baseline = Some(attrs.clone());
        e.dirty = false;
        e.signature = Some(local::acknowledge(
            &self.root.join(&e.local),
            &Identity {
                path: e.remote.clone(),
                size: 0,
                mtime: attrs.mtime.unwrap_or(0) as u64,
                links: 0,
            },
            None,
            None,
        )?);
        self.db
            .lock()
            .unwrap()
            .transaction(|db| db.save_entry(&mut e))?;
        self.finish(op)
    }

    fn rename(&self, provider: &Provider, sftp: &Sftp, op: &mut Operation) -> anyhow::Result<()> {
        let from = join(&provider.remote_root, &op.from);
        let to = join(&provider.remote_root, &op.to);
        if op.phase != "committed" {
            if op.phase == "publishing" && remote::stat(sftp, &from)?.is_none() {
                ensure!(
                    remote::matches(sftp, &to, op.baseline.as_ref(), op.baseline_hash.as_deref())?,
                    "rename outcome is ambiguous; remote entries were preserved"
                );
            } else {
                if !remote::matches(
                    sftp,
                    &from,
                    op.baseline.as_ref(),
                    op.baseline_hash.as_deref(),
                )? || remote::stat(sftp, &to)?.is_some()
                {
                    return self.fork_tree(provider, sftp, op);
                }
                op.phase = "publishing".into();
                self.save(op)?;
                sftp.rename(&from, &to, false)?;
            }
            op.phase = "committed".into();
            self.save(op)?;
        }
        let mut updates = self.db.lock().unwrap().entries()?;
        updates.retain(|e| below(&e.remote, &op.from));
        for e in &mut updates {
            e.remote = replace_prefix(&e.remote, &op.from, &op.to);
            if e.desired == op.from {
                e.desired = op.to.clone();
            }
            e.dirty = !e.is_dir && local::dirty(&self.root.join(&e.local));
            e.signature = local::signature(&self.root.join(&e.local)).ok();
        }
        let mut db = self.db.lock().unwrap();
        db.transaction(|db| {
            for e in &mut updates {
                db.save_entry(e)?;
            }
            Ok(())
        })?;
        let entries = db.entries()?;
        drop(db);
        for e in entries.into_iter().filter(|e| below(&e.remote, &op.to)) {
            let path = self.root.join(&e.local);
            if let Some(mut identity) = local::identity(&path) {
                identity.path = e.remote.clone();
                let blob = identity.encode().context("moved path too long")?;
                cloud_filter::placeholder::OpenOptions::new()
                    .write_access()
                    .exclusive()
                    .open(&path)?
                    .update(
                        cloud_filter::placeholder::UpdateOptions::default().blob(&blob),
                        None,
                    )?;
            }
        }
        self.finish(op)
    }

    fn delete(&self, provider: &Provider, sftp: &Sftp, op: &mut Operation) -> anyhow::Result<()> {
        let mut entry = self.entry(op.entry)?;
        if let Ok(fid) = local::file_id(&self.root.join(&entry.local)) {
            if fid != entry.fid {
                entry.fid = fid;
                entry.dirty = true;
                self.db.lock().unwrap().transaction(|db| {
                    db.save_entry(&mut entry)?;
                    db.remove_op(op.id)
                })?;
                return Ok(());
            }
            bail!("local deletion has not completed; remote entry was retained");
        }
        if self
            .db
            .lock()
            .unwrap()
            .operations()?
            .iter()
            .any(|o| o.entry == op.entry && o.id < op.id && o.kind == Kind::Upload)
        {
            // Deleting a file intentionally supersedes its uncommitted content upload.
            let obsolete: Vec<_> = self
                .db
                .lock()
                .unwrap()
                .operations()?
                .into_iter()
                .filter(|o| o.entry == op.entry && o.id < op.id && o.kind == Kind::Upload)
                .collect();
            for old in obsolete {
                self.finish(&old)?;
            }
        }
        let full = join(&provider.remote_root, &op.from);
        if op.phase != "committed" {
            if remote::stat(sftp, &full)?.is_some() {
                if op.is_dir {
                    ensure!(
                        !op.inventory.is_empty(),
                        "folder deletion needs a complete online inventory"
                    );
                    if op.phase != "deleting" {
                        let current = remote::inventory(sftp, &provider.remote_root, &op.from)?;
                        if !remote::same_tree(&current, &op.inventory) {
                            return self.cancel_delete(provider, sftp, op);
                        }
                    }
                    op.phase = "deleting".into();
                    self.save(op)?;
                    let mut remaining = op.inventory.clone();
                    remaining.sort_by_key(|i| std::cmp::Reverse(i.path.len()));
                    for item in remaining {
                        remote::safe(sftp, &provider.remote_root, &item.path)?;
                        let path = join(&provider.remote_root, &item.path);
                        let Some(attrs) = remote::stat(sftp, &path)? else {
                            continue;
                        };
                        if item.attrs.file_type() == FileType::Dir {
                            ensure!(
                                attrs.file_type() == FileType::Dir,
                                "folder changed during deletion"
                            );
                            sftp.rmdir(&path)?;
                        } else {
                            ensure!(
                                remote::same(&attrs, &item.attrs),
                                "file changed during deletion; preserved"
                            );
                            sftp.remove(&path)?;
                        }
                        op.inventory.retain(|i| i.path != item.path);
                        self.save(op)?;
                    }
                } else {
                    if !remote::matches(
                        sftp,
                        &full,
                        op.baseline.as_ref(),
                        op.baseline_hash.as_deref(),
                    )? {
                        return self.cancel_delete(provider, sftp, op);
                    }
                    op.phase = "publishing".into();
                    self.save(op)?;
                    sftp.remove(&full)?;
                }
            }
            op.phase = "committed".into();
            self.save(op)?;
        }
        let mut db = self.db.lock().unwrap();
        db.transaction(|db| {
            let ids: HashSet<_> = db
                .entries()?
                .into_iter()
                .filter(|e| below(&e.remote, &op.from))
                .map(|e| e.id)
                .collect();
            for id in &ids {
                db.remove_entry(*id)?;
            }
            for pending in db
                .operations()?
                .into_iter()
                .filter(|o| ids.contains(&o.entry))
            {
                db.remove_op(pending.id)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    fn cancel_delete(
        &self,
        provider: &Provider,
        sftp: &Sftp,
        op: &Operation,
    ) -> anyhow::Result<()> {
        self.db.lock().unwrap().transaction(|db| {
            for e in db
                .entries()?
                .into_iter()
                .filter(|e| below(&e.remote, &op.from))
            {
                db.remove_entry(e.id)?;
            }
            db.remove_op(op.id)
        })?;
        self.restore(provider, sftp, &op.from, &op.previous)?;
        log!(
            "cancelled deletion of {}: changed on the server",
            String::from_utf8_lossy(&op.from)
        );
        Ok(())
    }

    fn restore(
        &self,
        _provider: &Provider,
        sftp: &Sftp,
        remote: &[u8],
        relative: &Path,
    ) -> anyhow::Result<()> {
        let path = self.root.join(relative);
        if path.exists() {
            return Ok(());
        }
        let provider_root = &_provider.remote_root;
        let Some(attrs) = remote::stat(sftp, &join(provider_root, remote))? else {
            return Ok(());
        };
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            return Ok(());
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid local name")?;
        let identity = Identity {
            path: remote.to_vec(),
            size: attrs.size.unwrap_or(0),
            mtime: attrs.mtime.unwrap_or(0) as u64,
            links: 0,
        };
        let mut info = [placeholder(name, &attrs, &identity).context("identity too long")?];
        info.create(path.parent().context("missing parent")?)?;
        info[0].result()?;
        Ok(())
    }

    fn fork_tree(
        &self,
        provider: &Provider,
        sftp: &Sftp,
        op: &mut Operation,
    ) -> anyhow::Result<()> {
        let e = self.entry(op.entry)?;
        let conflict = op
            .fork
            .clone()
            .unwrap_or_else(|| remote::conflict(&op.to, op.id));
        let basename = conflict.rsplit(|&b| b == b'/').next().unwrap();
        let relative = e
            .local
            .parent()
            .unwrap_or(Path::new(""))
            .join(names::windows_name(basename));
        // Preserve the complete local view before republishing a conflicting folder.
        fn materialize(path: &Path) -> anyhow::Result<()> {
            if path.is_dir() {
                for child in fs::read_dir(path)? {
                    materialize(&child?.path())?;
                }
            } else if local::identity(path).is_some() {
                Placeholder::open(path)?.hydrate(..)?;
            }
            Ok(())
        }
        materialize(&self.root.join(&e.local))?;
        op.fork = Some(conflict.clone());
        op.phase = "forking".into();
        self.save(op)?;
        if e.local != relative {
            fs::rename(self.root.join(&e.local), self.root.join(&relative))?;
        }
        let mut db = self.db.lock().unwrap();
        let ids: HashSet<_> = db
            .entries()?
            .into_iter()
            .filter(|c| c.local == e.local || c.local.starts_with(&e.local))
            .map(|c| c.id)
            .collect();
        let obsolete: Vec<_> = db
            .operations()?
            .into_iter()
            .filter(|o| ids.contains(&o.entry))
            .collect();
        db.transaction(|db| {
            for old in &obsolete {
                db.remove_op(old.id)?;
            }
            for mut child in db
                .entries()?
                .into_iter()
                .filter(|c| c.local == e.local || c.local.starts_with(&e.local))
            {
                let suffix = child.local.strip_prefix(&e.local)?.to_path_buf();
                child.local = if suffix.as_os_str().is_empty() {
                    relative.clone()
                } else {
                    relative.join(&suffix)
                };
                child.desired = if suffix.as_os_str().is_empty() {
                    conflict.clone()
                } else {
                    let raw = child
                        .desired
                        .strip_prefix(e.desired.as_slice())
                        .unwrap_or_default();
                    [conflict.as_slice(), raw].concat()
                };
                child.baseline = None;
                child.hash = None;
                child.dirty = true;
                db.save_entry(&mut child)?;
                let mut next = Operation::new(
                    &child,
                    if child.is_dir {
                        Kind::Mkdir
                    } else {
                        Kind::Upload
                    },
                );
                db.save_op(&mut next)?;
            }
            Ok(())
        })?;
        drop(db);
        for old in obsolete {
            if let Some(snapshot) = old.snapshot {
                let _ = fs::remove_file(self.staging.join(snapshot));
            }
        }
        self.restore(provider, sftp, &op.from, &op.previous)?;
        log!(
            "rename/create conflict: retained local contents as {}",
            relative.display()
        );
        Ok(())
    }

    fn finish(&self, op: &Operation) -> anyhow::Result<()> {
        self.db.lock().unwrap().remove_op(op.id)?;
        if let Some(snapshot) = &op.snapshot {
            let _ = fs::remove_file(self.staging.join(snapshot));
        }
        Ok(())
    }
}

fn below(path: &[u8], prefix: &[u8]) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|s| s.starts_with(b"/"))
}

fn transient(error: &anyhow::Error) -> bool {
    error.chain().any(|e| {
        let code = if let Some(e) = e.downcast_ref::<std::io::Error>() {
            e.raw_os_error().map(|n| n as u32)
        } else {
            e.downcast_ref::<windows::core::Error>()
                .map(|e| e.code().0 as u32 & 0xffff)
        };
        matches!(code, Some(32 | 33 | 802))
    })
}
fn replace_prefix(path: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if below(path, from) {
        [to, &path[from.len()..]].concat()
    } else {
        path.to_vec()
    }
}

pub fn require_atomic(sftp: &Sftp) -> anyhow::Result<()> {
    remote::require_atomic(sftp)
}
