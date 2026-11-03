//! Timestamped log lines on stderr and, once [to_file] is called, in a log file too.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::Path,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

/// A log past this size is moved to `.old` when the next mount starts.
const ROTATE_AT: u64 = 10 << 20;

static FILE: OnceLock<Mutex<File>> = OnceLock::new();
static QUIET: AtomicBool = AtomicBool::new(false);

pub fn quiet() {
    QUIET.store(true, Ordering::Relaxed);
}

/// Give background ssh processes their own append handle to the current mount log.
pub fn stderr_file() -> std::io::Result<File> {
    FILE.get()
        .ok_or_else(|| std::io::Error::other("mount log is not open"))?
        .lock()
        .unwrap()
        .try_clone()
}

macro_rules! log {
    ($($arg:tt)*) => {
        $crate::logging::write(format_args!($($arg)*))
    };
}

pub fn write(args: std::fmt::Arguments) {
    let line = format!(
        "{} {args}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f")
    );
    if !QUIET.load(Ordering::Relaxed) {
        eprintln!("{}", &line[11..]); // the console gets the time only
    }
    if let Some(file) = FILE.get() {
        _ = writeln!(file.lock().unwrap(), "{line}");
    }
}

pub fn to_file(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path.parent().unwrap())?;
    if fs::metadata(path).is_ok_and(|m| m.len() > ROTATE_AT) {
        fs::rename(path, path.with_extension("log.old"))?;
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    _ = FILE.set(Mutex::new(file));
    Ok(())
}
