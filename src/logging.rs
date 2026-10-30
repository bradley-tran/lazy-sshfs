/// Timestamped line on stderr. File logging comes with M4.
macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("{} {}", chrono::Local::now().format("%H:%M:%S%.3f"), format_args!($($arg)*))
    };
}
