//! Prints what Windows records for placeholders: `cargo run --example inspect -- <path>...`

use cloud_filter::placeholder::{Placeholder, ReadType};

fn main() {
    for path in std::env::args().skip(1) {
        let placeholder = match Placeholder::open(&path) {
            Ok(p) => p,
            Err(e) => {
                println!("{path}: not openable as a placeholder ({e})");
                continue;
            }
        };
        let state = placeholder.state();
        match placeholder.info() {
            Ok(Some(info)) => {
                let on_disk: u64 = placeholder
                    .ranges(ReadType::Any, ..)
                    .map(|r| r.iter().map(|r| r.end - r.start).sum())
                    .unwrap_or(0);
                println!(
                    "{path}: in_sync={} pin={:?} on_disk={on_disk} modified={} state={state:?}",
                    info.is_in_sync(),
                    info.pin_state(),
                    info.modified_data_size(),
                );
            }
            Ok(None) => println!("{path}: not a placeholder"),
            Err(e) => println!("{path}: {e}"),
        }
    }
}
