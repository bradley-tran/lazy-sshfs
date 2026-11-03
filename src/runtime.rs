//! Runtime controls. Endpoints belong to one provider instance, never to its replacement.

use std::{
    fs::{self, File, OpenOptions},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0},
        System::Threading::{
            CreateEventW, EVENT_MODIFY_STATE, OpenEventW, SetEvent, WaitForSingleObject,
        },
    },
    core::HSTRING,
};

use crate::config;

pub fn token() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

pub struct ExclusiveLock(#[allow(dead_code)] File);

impl ExclusiveLock {
    pub fn try_acquire(path: &Path) -> anyhow::Result<Option<Self>> {
        fs::create_dir_all(path.parent().context("lock has no parent")?)?;
        match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(path)
        {
            Ok(file) => Ok(Some(Self(file))),
            Err(e) if e.raw_os_error() == Some(32) => Ok(None),
            Err(e) => Err(e).with_context(|| format!("opening {}", path.display())),
        }
    }
}

pub fn operation_lock(name: &str, operation: &str) -> anyhow::Result<ExclusiveLock> {
    crate::writeback::directory(name)?;
    // Runtime filenames are case-insensitive, including `refresh DEV` versus `refresh dev`.
    let key = blake3::hash(name.to_lowercase().as_bytes()).to_hex();
    let path = config::state_dir()?
        .join("run")
        .join("clients")
        .join(format!("{key}-{operation}.lock"));
    ExclusiveLock::try_acquire(&path)?
        .with_context(|| format!("{operation} for mount {name:?} is already in progress"))
}

struct Event(HANDLE);

impl Drop for Event {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub struct Instance {
    event: Event,
    endpoint: PathBuf,
    connection: PathBuf,
    identity: String,
}

impl Instance {
    pub fn new(name: &str) -> anyhow::Result<Self> {
        Self::at(
            config::run_file(name, "instance")?,
            config::run_file(name, "connection")?,
        )
    }

    fn at(endpoint: PathBuf, connection: PathBuf) -> anyhow::Result<Self> {
        let identity = format!("Local\\lazy-sshfs-stop-{}", token());
        let event = Event(unsafe { CreateEventW(None, true, false, &HSTRING::from(&identity))? });
        fs::create_dir_all(endpoint.parent().unwrap())?;
        let instance = Self {
            event,
            endpoint,
            connection,
            identity,
        };
        instance.state("starting")?;
        let tmp = instance.endpoint.with_extension(format!("{}.tmp", token()));
        fs::write(&tmp, &instance.identity)?;
        if let Err(e) = fs::rename(&tmp, &instance.endpoint) {
            let _ = fs::remove_file(tmp);
            return Err(e.into());
        }
        Ok(instance)
    }

    pub fn stopping(&self) -> bool {
        unsafe { WaitForSingleObject(self.event.0, 0) == WAIT_OBJECT_0 }
    }

    pub fn state(&self, state: &str) -> anyhow::Result<()> {
        let tmp = self.connection.with_extension(format!("{}.tmp", token()));
        fs::write(&tmp, state).context("publishing mount connection state")?;
        if let Err(e) = fs::rename(&tmp, &self.connection) {
            let _ = fs::remove_file(tmp);
            return Err(e).context("publishing mount connection state");
        }
        Ok(())
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        if fs::read_to_string(&self.endpoint).ok().as_deref() == Some(&self.identity) {
            let _ = self.state("stopped");
            let _ = fs::remove_file(&self.endpoint);
        }
    }
}

pub struct StopTarget {
    event: Event,
    endpoint: PathBuf,
    identity: String,
}

impl StopTarget {
    pub fn open(name: &str) -> anyhow::Result<Self> {
        Self::at(config::run_file(name, "instance")?).context("provider has no stop endpoint; older providers must be stopped with Ctrl+C and restarted")
    }

    fn at(endpoint: PathBuf) -> anyhow::Result<Self> {
        let identity = fs::read_to_string(&endpoint)?;
        if !identity.starts_with("Local\\lazy-sshfs-stop-") {
            bail!("invalid stop endpoint");
        }
        let event =
            Event(unsafe { OpenEventW(EVENT_MODIFY_STATE, false, &HSTRING::from(&identity))? });
        Ok(Self {
            event,
            endpoint,
            identity,
        })
    }

    pub fn signal(&self) -> anyhow::Result<()> {
        unsafe {
            SetEvent(self.event.0)?;
        }
        Ok(())
    }

    pub fn finished(&self) -> bool {
        fs::read_to_string(&self.endpoint).ok().as_deref() != Some(&self.identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_are_exclusive_and_isolated() {
        let root = std::env::temp_dir().join(format!("lazy-sshfs-lock-{}", token()));
        let first = ExclusiveLock::try_acquire(&root.join("first.lock"))
            .unwrap()
            .unwrap();
        assert!(
            ExclusiveLock::try_acquire(&root.join("first.lock"))
                .unwrap()
                .is_none()
        );
        let other = ExclusiveLock::try_acquire(&root.join("other.lock"))
            .unwrap()
            .unwrap();
        drop(first);
        assert!(
            ExclusiveLock::try_acquire(&root.join("first.lock"))
                .unwrap()
                .is_some()
        );
        drop(other);
        for name in ["first.lock", "other.lock"] {
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn delayed_stop_cannot_stop_replacement_or_another_mount() {
        let root = std::env::temp_dir().join(format!("lazy-sshfs-stop-{}", token()));
        let endpoint = root.join("first.instance");
        let first = Instance::at(endpoint.clone(), root.join("first.connection")).unwrap();
        let other =
            Instance::at(root.join("other.instance"), root.join("other.connection")).unwrap();
        let delayed = StopTarget::at(endpoint.clone()).unwrap();
        delayed.signal().unwrap();
        assert!(first.stopping());
        assert!(!other.stopping());
        drop(first);
        let replacement = Instance::at(endpoint, root.join("first.connection")).unwrap();
        assert!(delayed.finished());
        delayed.signal().unwrap();
        assert!(!replacement.stopping());
        drop(replacement);
        drop(other);
        for name in ["first.connection", "other.connection"] {
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_dir(root).unwrap();
    }
}
