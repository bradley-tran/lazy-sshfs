//! SQLite transactions are the durability boundary before acknowledging local mutations.

use crate::sftp::Attrs;
use anyhow::{Context, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub size: u64,
    pub written: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry() -> Entry {
        Entry {
            id: 0,
            fid: 123,
            local: "a".into(),
            remote: b"a\xff".to_vec(),
            desired: b"a\xff".to_vec(),
            is_dir: false,
            linked: false,
            baseline: Some(Attrs {
                size: Some(3),
                mtime: Some(12),
                ..Attrs::default()
            }),
            hash: Some("baseline".into()),
            signature: None,
            dirty: true,
        }
    }

    #[test]
    fn intent_and_catalog_are_atomic_and_raw_names_survive() {
        let mut db = Journal::memory();
        let mut e = entry();
        db.transaction(|db| {
            db.save_entry(&mut e)?;
            let mut op = Operation::new(&e, Kind::Rename);
            op.phase = "intent".into();
            db.save_op(&mut op)
        })
        .unwrap();
        assert_eq!(db.entries().unwrap()[0].remote, b"a\xff");
        assert_eq!(db.operations().unwrap()[0].entry, e.id);
        assert_eq!(db.operations().unwrap()[0].phase, "intent");
        let result: anyhow::Result<()> = db.transaction(|db| {
            db.remove_entry(e.id)?;
            db.remove_op(1)?;
            anyhow::bail!("simulated interruption")
        });
        assert!(result.is_err());
        assert_eq!(db.entries().unwrap().len(), 1);
        assert_eq!(db.operations().unwrap().len(), 1);
    }

    #[test]
    fn reopening_preserves_staged_and_ambiguous_operations() {
        let dir = std::env::temp_dir().join(format!(
            "lazy-sshfs-journal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("state.sqlite");
        {
            let mut db = Journal::open(&path).unwrap();
            let mut e = entry();
            db.save_entry(&mut e).unwrap();
            let mut op = Operation::new(&e, Kind::Upload);
            op.phase = "publishing".into();
            op.snapshot = Some("1.bin".into());
            op.digest = Some("digest".into());
            op.temp = Some(b".tmp".to_vec());
            db.save_op(&mut op).unwrap();
        }
        {
            let db = Journal::open(&path).unwrap();
            let ops = db.operations().unwrap();
            assert_eq!(ops.len(), 1);
            assert_eq!(ops[0].phase, "publishing");
            assert_eq!(ops[0].temp.as_deref(), Some(&b".tmp"[..]));
        }
        for filename in ["state.sqlite", "state.sqlite-wal", "state.sqlite-shm"] {
            let _ = std::fs::remove_file(dir.join(filename));
        }
        std::fs::remove_dir(dir).unwrap();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: i64,
    pub fid: i64,
    pub local: PathBuf,
    pub remote: Vec<u8>,
    pub desired: Vec<u8>,
    pub is_dir: bool,
    pub linked: bool,
    pub baseline: Option<Attrs>,
    pub hash: Option<String>,
    pub signature: Option<Signature>,
    pub dirty: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Upload,
    Mkdir,
    Rename,
    Delete,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TreeItem {
    pub path: Vec<u8>,
    pub attrs: Attrs,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Operation {
    pub id: i64,
    pub entry: i64,
    pub kind: Kind,
    pub from: Vec<u8>,
    pub to: Vec<u8>,
    pub local: PathBuf,
    pub previous: PathBuf,
    pub baseline: Option<Attrs>,
    pub baseline_hash: Option<String>,
    pub is_dir: bool,
    /// intent -> ready -> staged -> publishing -> committed -> local repair.
    pub phase: String,
    pub snapshot: Option<String>,
    pub digest: Option<String>,
    pub signature: Option<Signature>,
    pub usn: Option<i64>,
    pub conflict: bool,
    pub temp: Option<Vec<u8>>,
    pub fork: Option<Vec<u8>>,
    pub inventory: Vec<TreeItem>,
    pub error: Option<String>,
    #[serde(default)]
    pub retryable: bool,
    pub created: u64,
}

impl Operation {
    pub fn new(entry: &Entry, kind: Kind) -> Self {
        Self {
            id: 0,
            entry: entry.id,
            kind,
            from: entry.desired.clone(),
            to: entry.desired.clone(),
            local: entry.local.clone(),
            previous: entry.local.clone(),
            baseline: entry.baseline.clone(),
            baseline_hash: entry.hash.clone(),
            is_dir: entry.is_dir,
            phase: "ready".into(),
            snapshot: None,
            digest: None,
            signature: None,
            usn: None,
            conflict: false,
            temp: None,
            fork: None,
            inventory: Vec::new(),
            error: None,
            retryable: false,
            created: super::now(),
        }
    }
}

pub struct Journal {
    connection: Connection,
}

impl Journal {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let connection =
            Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY AUTOINCREMENT, fid INTEGER, local TEXT, dirty INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS operations (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS inventories (path BLOB PRIMARY KEY, data TEXT NOT NULL);")?;
        let mut db = Self { connection };
        if let Some(version) = db.get("version")? {
            ensure!(
                version == "1",
                "unsupported write journal version {version}"
            );
        }
        let indexed: bool = db
            .connection
            .prepare("PRAGMA table_info(entries)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|c| c == "fid");
        if !indexed {
            db.connection.execute_batch("ALTER TABLE entries ADD COLUMN fid INTEGER; ALTER TABLE entries ADD COLUMN local TEXT; ALTER TABLE entries ADD COLUMN dirty INTEGER NOT NULL DEFAULT 0;")?;
            for mut entry in db.entries()? {
                db.save_entry(&mut entry)?;
            }
        }
        db.connection.execute_batch("CREATE INDEX IF NOT EXISTS entry_fid ON entries(fid); CREATE INDEX IF NOT EXISTS entry_local ON entries(local COLLATE NOCASE); CREATE INDEX IF NOT EXISTS entry_dirty ON entries(dirty);")?;
        if db.get("version")?.is_none() {
            db.set("version", "1")?;
        }
        Ok(db)
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        Self::open(Path::new(":memory:")).unwrap()
    }

    pub fn entries(&self) -> anyhow::Result<Vec<Entry>> {
        self.load("entries")
    }
    pub fn dirty_entries(&self) -> anyhow::Result<Vec<Entry>> {
        let mut query = self
            .connection
            .prepare("SELECT data FROM entries WHERE dirty=1")?;
        query
            .query_map([], |r| r.get::<_, String>(0))?
            .map(|r| Ok(toml::from_str(&r?)?))
            .collect()
    }
    pub fn by_fid(&self, fid: i64) -> anyhow::Result<Option<Entry>> {
        self.find("fid", &fid)
    }
    pub fn by_id(&self, id: i64) -> anyhow::Result<Option<Entry>> {
        self.find("id", &id)
    }
    pub fn by_local(&self, path: &Path) -> anyhow::Result<Option<Entry>> {
        self.find(
            "local COLLATE NOCASE",
            &path.to_str().context("local path is not Unicode")?,
        )
    }
    fn find(&self, column: &str, value: &dyn rusqlite::ToSql) -> anyhow::Result<Option<Entry>> {
        let text: Option<String> = self
            .connection
            .query_row(
                &format!("SELECT data FROM entries WHERE {column}=? LIMIT 1"),
                [value],
                |r| r.get(0),
            )
            .optional()?;
        text.map(|s| Ok(toml::from_str(&s)?)).transpose()
    }
    pub fn operations(&self) -> anyhow::Result<Vec<Operation>> {
        self.load("operations")
    }

    fn load<T: for<'a> Deserialize<'a>>(&self, table: &str) -> anyhow::Result<Vec<T>> {
        let mut stmt = self
            .connection
            .prepare(&format!("SELECT data FROM {table} ORDER BY id"))?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.map(|s| Ok(toml::from_str(&s?)?)).collect()
    }

    pub fn save_entry(&mut self, entry: &mut Entry) -> anyhow::Result<()> {
        if self.connection.is_autocommit() {
            return self.transaction(|db| db.save_entry(entry));
        }
        if entry.id == 0 {
            self.connection
                .execute("INSERT INTO entries(data) VALUES ('')", [])?;
            entry.id = self.connection.last_insert_rowid();
        }
        self.connection.execute(
            "UPDATE entries SET data=?,fid=?,local=?,dirty=? WHERE id=?",
            params![
                toml::to_string(entry)?,
                entry.fid,
                entry.local.to_str().context("local path is not Unicode")?,
                entry.dirty,
                entry.id
            ],
        )?;
        Ok(())
    }

    pub fn save_op(&mut self, op: &mut Operation) -> anyhow::Result<()> {
        if self.connection.is_autocommit() {
            return self.transaction(|db| db.save_op(op));
        }
        if op.id == 0 {
            self.connection
                .execute("INSERT INTO operations(data) VALUES ('')", [])?;
            op.id = self.connection.last_insert_rowid();
        }
        self.connection.execute(
            "UPDATE operations SET data=? WHERE id=?",
            params![toml::to_string(op)?, op.id],
        )?;
        Ok(())
    }

    /// Inserts and subsequent serialization must commit together, including assigned IDs.
    pub fn transaction<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        self.connection.execute_batch("BEGIN IMMEDIATE")?;
        match f(self) {
            Ok(value) => {
                self.connection.execute_batch("COMMIT")?;
                Ok(value)
            }
            Err(e) => {
                let _ = self.connection.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn remove_entry(&mut self, id: i64) -> anyhow::Result<()> {
        self.connection
            .execute("DELETE FROM entries WHERE id=?", [id])?;
        Ok(())
    }
    pub fn remove_op(&mut self, id: i64) -> anyhow::Result<()> {
        self.connection
            .execute("DELETE FROM operations WHERE id=?", [id])?;
        Ok(())
    }
    pub fn set(&mut self, key: &str, value: &str) -> anyhow::Result<()> {
        self.connection.execute(
            "INSERT INTO metadata VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [key, value],
        )?;
        Ok(())
    }
    pub fn get(&self, key: &str) -> anyhow::Result<Option<String>> {
        Ok(self
            .connection
            .query_row("SELECT value FROM metadata WHERE key=?", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }
    pub fn inventory(&self, path: &[u8]) -> anyhow::Result<Option<Vec<TreeItem>>> {
        #[derive(Deserialize)]
        struct Items {
            items: Vec<TreeItem>,
        }
        let text: Option<String> = self
            .connection
            .query_row("SELECT data FROM inventories WHERE path=?", [path], |r| {
                r.get(0)
            })
            .optional()?;
        text.map(|s| Ok(toml::from_str::<Items>(&s)?.items))
            .transpose()
    }
    pub fn save_inventory(&mut self, path: &[u8], items: &[TreeItem]) -> anyhow::Result<()> {
        #[derive(Serialize)]
        struct Items<'a> {
            items: &'a [TreeItem],
        }
        self.connection.execute("INSERT INTO inventories VALUES (?,?) ON CONFLICT(path) DO UPDATE SET data=excluded.data", params![path,toml::to_string(&Items {items})?])?;
        Ok(())
    }
}
