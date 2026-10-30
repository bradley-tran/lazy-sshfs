//! M0 spike: a fake in-memory provider for checking Cloud Files behaviour before any SSH code.
//!
//! ```text
//! cargo run --example m0_spike -- run [--root DIR] [--hydration partial|progressive|full]
//!                                     [--latency-ms N] [--block-implicit] [--verbose]
//! cargo run --example m0_spike -- verify [--root DIR]      (from a second terminal while `run` is up)
//! cargo run --example m0_spike -- probe <path-in-root> <offset> <len> [--root DIR]
//! cargo run --example m0_spike -- status
//! cargo run --example m0_spike -- unregister [--root DIR] [--wipe]
//! ```
//!
//! Every callback is logged with the process that triggered it, so the questions in the M0 list
//! (thumbnails, preview pane, Defender, recursive search, provider-not-running) can be answered by
//! poking at the folder in Explorer and reading the log.

use std::{
    collections::{BTreeMap, HashMap},
    env, fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Mutex, OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};

use cloud_filter::{
    error::{CResult, CloudErrorKind},
    filter::{Request, StateWatchEvent, SyncFilter, info, ticket},
    metadata::Metadata,
    placeholder::{OpenOptions, PinState, Placeholder, ReadType, UpdateOptions},
    placeholder_create_info::PlaceholderCreateInfo,
    root::{
        HydrationType, PopulationType, SecurityId, Session, SyncRootId, SyncRootIdBuilder,
        SyncRootInfo, active_roots,
    },
    utility::{FileTime, WriteAt},
};

const PROVIDER_NAME: &str = "LazySSHFS";
const ACCOUNT_NAME: &str = "m0-spike";
const DISPLAY_NAME: &str = "LazySSHFS (M0 spike)";
const VERSION: &str = "0.0.1";
// Transfers must be 4 KiB multiples unless they end at EOF.
const CHUNK: u64 = 1 << 20;
const PAGE: u64 = 4096;
const BIG_FILE: &str = "big/large-1GiB.bin";
const MEDIUM_FILE: &str = "big/medium-50MiB.bin";

static START: OnceLock<Instant> = OnceLock::new();

macro_rules! log {
    ($($arg:tt)*) => {{
        let t = START.get_or_init(Instant::now).elapsed();
        println!("[{:>8.3}] {}", t.as_secs_f64(), format_args!($($arg)*));
    }};
}

fn main() -> ExitCode {
    START.get_or_init(Instant::now);
    let args: Vec<String> = env::args().skip(1).collect();
    let (positional, flags): (Vec<String>, Vec<String>) = {
        let rest = &args[1.min(args.len())..];
        let split = rest
            .iter()
            .position(|a| a.starts_with("--"))
            .unwrap_or(rest.len());
        (rest[..split].to_vec(), rest[split..].to_vec())
    };
    let opts = Opts::parse(&flags);
    let result = match args.first().map(String::as_str) {
        Some("run") => run(&opts),
        Some("verify") => verify(&opts),
        Some("probe") => probe(&opts, &positional),
        Some("status") => status(),
        Some("unregister") => unregister(&opts),
        _ => Err("usage: m0_spike <run|verify|status|unregister> [options]".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

type Res<T> = Result<T, Box<dyn std::error::Error>>;

struct Opts {
    root: PathBuf,
    hydration: HydrationType,
    latency: Duration,
    block_implicit: bool,
    verbose: bool,
    wipe: bool,
}

impl Opts {
    fn parse(args: &[String]) -> Self {
        let profile = env::var_os("USERPROFILE").expect("USERPROFILE is set");
        let mut opts = Opts {
            root: Path::new(&profile).join("LazySSHFS").join(ACCOUNT_NAME),
            hydration: HydrationType::Partial,
            latency: Duration::ZERO,
            block_implicit: false,
            verbose: false,
            wipe: false,
        };
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            let mut value = || {
                it.next()
                    .cloned()
                    .unwrap_or_else(|| panic!("{arg} needs a value"))
            };
            match arg.as_str() {
                "--root" => opts.root = PathBuf::from(value()),
                "--hydration" => {
                    opts.hydration = match value().as_str() {
                        "partial" => HydrationType::Partial,
                        "progressive" => HydrationType::Progressive,
                        "full" => HydrationType::Full,
                        other => panic!("unknown hydration type {other}"),
                    }
                }
                "--latency-ms" => {
                    opts.latency = Duration::from_millis(value().parse().expect("--latency-ms"))
                }
                "--block-implicit" => opts.block_implicit = true,
                "--verbose" => opts.verbose = true,
                "--wipe" => opts.wipe = true,
                other => panic!("unknown option {other}"),
            }
        }
        opts
    }
}

fn sync_root_id() -> Res<SyncRootId> {
    Ok(SyncRootIdBuilder::new(PROVIDER_NAME)
        .user_security_id(SecurityId::current_user()?)
        .account_name(ACCOUNT_NAME)
        .build())
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

fn run(opts: &Opts) -> Res<()> {
    fs::create_dir_all(&opts.root)?;
    let id = sync_root_id()?;

    if id.is_registered()? {
        let info = id.info()?;
        let same = info.hydration_type() == opts.hydration && same_path(&info.path(), &opts.root);
        if same {
            log!("sync root already registered (left over from a previous run), reusing it");
        } else {
            log!(
                "sync root registered with {:?} at {}, re-registering",
                info.hydration_type(),
                info.path().display()
            );
            id.unregister()?;
        }
    }
    if !id.is_registered()? {
        id.register(
            SyncRootInfo::default()
                .with_display_name(DISPLAY_NAME)
                .with_icon("%SystemRoot%\\system32\\imageres.dll,-1043")
                .with_version(VERSION)
                .with_hydration_type(opts.hydration)
                .with_population_type(PopulationType::Full)
                .with_allow_pinning(true)
                .with_path(&opts.root)?,
        )?;
        log!(
            "registered {} ({:?} hydration)",
            opts.root.display(),
            opts.hydration
        );
    }

    let filter = FakeProvider {
        root: opts.root.clone(),
        tree: fake_tree(),
        latency: opts.latency,
        verbose: opts.verbose,
        stats: Mutex::new(HashMap::new()),
    };
    let mut session = Session::new();
    if opts.block_implicit {
        session = session.block_implicit_hydration();
    }
    let connection = session.connect(&opts.root, filter)?;
    log!(
        "connected; browse {} in Explorer, Ctrl+C to stop",
        opts.root.display()
    );

    let (tx, rx) = mpsc::channel();
    ctrlc::set_handler(move || _ = tx.send(()))?;
    rx.recv()?;

    connection.filter().print_stats();
    drop(connection);
    log!("disconnected; the sync root stays registered (use `unregister` to remove it)");
    Ok(())
}

/// Reads through the filesystem like any other app would, to check ranged hydration end to end.
fn verify(opts: &Opts) -> Res<()> {
    let big = opts.root.join(BIG_FILE);
    let size = fs::metadata(&big)?.len();
    log!(
        "{BIG_FILE}: {size} bytes, on disk before reads: {}",
        on_disk(&big)
    );

    let mut file = fs::File::open(&big)?;
    let mut buf = vec![0u8; 64 * 1024];
    for offset in [0, 512 * 1024 * 1024 + 123, size - 100] {
        let t = Instant::now();
        file.seek(SeekFrom::Start(offset))?;
        let n = file.read(&mut buf)?;
        let ok = (0..n).all(|i| buf[i] == pattern_byte(offset + i as u64));
        log!(
            "read {n} bytes at {offset} in {:?}: {}",
            t.elapsed(),
            if ok { "content OK" } else { "CONTENT MISMATCH" }
        );
    }
    drop(file);
    log!("on disk after ranged reads: {}", on_disk(&big));

    let medium = opts.root.join(MEDIUM_FILE);
    let t = Instant::now();
    let data = fs::read(&medium)?;
    let bad = data
        .iter()
        .enumerate()
        .position(|(i, &b)| b != pattern_byte(i as u64));
    log!(
        "{MEDIUM_FILE}: read {} bytes in {:?}: {}",
        data.len(),
        t.elapsed(),
        match bad {
            None => "content OK".to_string(),
            Some(i) => format!("CONTENT MISMATCH at {i}"),
        }
    );
    Ok(())
}

fn status() -> Res<()> {
    let ours = sync_root_id()?.to_os_string();
    for root in active_roots()? {
        let id = root.id().to_os_string();
        let marker = if id == ours { "*" } else { " " };
        println!(
            "{marker} {} | {} | {} | {:?}",
            id.to_string_lossy(),
            root.display_name().to_string_lossy(),
            root.path().display(),
            root.hydration_type()
        );
    }
    Ok(())
}

fn unregister(opts: &Opts) -> Res<()> {
    let id = sync_root_id()?;
    if id.is_registered()? {
        id.unregister()?;
        log!("unregistered");
    } else {
        log!("not registered");
    }
    if opts.wipe && opts.root.exists() {
        fs::remove_dir_all(&opts.root)?;
        log!("removed {}", opts.root.display());
    }
    Ok(())
}

/// Opens one file the way an ordinary app would, timing the open separately from the read.
fn probe(opts: &Opts, args: &[String]) -> Res<()> {
    let [path, offset, len] = args else {
        return Err("usage: m0_spike probe <path-in-root> <offset> <len> [--root DIR]".into());
    };
    let (offset, len): (u64, usize) = (offset.parse()?, len.parse()?);
    let full = opts.root.join(path);
    log!("before: {}", on_disk(&full));

    let t = Instant::now();
    let mut file = fs::File::open(&full)?;
    log!(
        "open took {:?}; after open: {}",
        t.elapsed(),
        on_disk(&full)
    );

    let t = Instant::now();
    let mut buf = vec![0u8; len];
    file.seek(SeekFrom::Start(offset))?;
    let n = file.read(&mut buf)?;
    log!(
        "read {n} bytes at {offset} in {:?}; after read: {}",
        t.elapsed(),
        on_disk(&full)
    );
    Ok(())
}

/// What is actually cached locally, from the placeholder's range info (reads no data).
fn on_disk(path: &Path) -> String {
    let placeholder = match Placeholder::open(path) {
        Ok(p) => p,
        Err(e) => return format!("open as placeholder failed: {e}"),
    };
    let pin = placeholder.info().ok().flatten().map(|i| i.pin_state());
    match placeholder.ranges(ReadType::Any, ..) {
        Ok(ranges) => {
            let total: u64 = ranges.iter().map(|r| r.end - r.start).sum();
            let shown: Vec<_> = ranges.iter().take(4).collect();
            format!(
                "{total} bytes on disk in {} ranges {shown:?}, pin {pin:?}",
                ranges.len()
            )
        }
        Err(e) => format!("range info failed: {e}"),
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().trim_end_matches('\\').to_lowercase();
    norm(a) == norm(b)
}

// ---------------------------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------------------------

struct FakeProvider {
    root: PathBuf,
    tree: Node,
    latency: Duration,
    verbose: bool,
    /// Bytes served per process image, to see who triggers hydration.
    stats: Mutex<HashMap<String, (u64, u64)>>,
}

impl FakeProvider {
    /// Path relative to the sync root with `/` separators, from the identity blob when there is
    /// one (the root itself has none).
    fn remote_path(&self, request: &Request) -> String {
        if let Ok(path) = std::str::from_utf8(request.file_blob())
            && !request.file_blob().is_empty()
        {
            return path.to_string();
        }
        let full = request.path().to_string_lossy().into_owned();
        let root = self.root.to_string_lossy();
        match full.get(..root.len()) {
            Some(prefix) if prefix.eq_ignore_ascii_case(&root) => full[root.len()..]
                .trim_start_matches('\\')
                .replace('\\', "/"),
            _ => {
                log!("  !! path outside the sync root: {full}");
                full
            }
        }
    }

    fn print_stats(&self) {
        let stats = self.stats.lock().unwrap();
        log!("hydration by process:");
        for (process, (requests, bytes)) in stats.iter() {
            log!("  {process:<30} {requests:>6} requests {:>12} bytes", bytes);
        }
    }
}

fn process_label(request: &Request) -> String {
    match request.try_process() {
        Some(p) => {
            let name = p
                .path()
                .and_then(|path| path.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_else(|| p.name().to_string_lossy().into_owned());
            format!("{name}({})", p.id())
        }
        None => "<unknown process>".into(),
    }
}

impl SyncFilter for FakeProvider {
    fn fetch_data(
        &self,
        request: Request,
        ticket: ticket::FetchData,
        info: info::FetchData,
    ) -> CResult<()> {
        let path = self.remote_path(&request);
        let process = process_label(&request);
        let required = info.required_file_range();
        log!(
            "fetch_data {path} required={required:?} optional={:?} explicit={} interrupted={} by {process}",
            info.optional_file_range(),
            info.explicit_hydration(),
            info.interrupted_hydration(),
        );
        let Some(Node::File(content)) = self.tree.lookup(&path) else {
            log!("  !! no such file in the fake tree");
            return Err(CloudErrorKind::InvalidRequest);
        };

        let size = content.len();
        let start = required.start / PAGE * PAGE;
        let end = required.end.div_ceil(PAGE).saturating_mul(PAGE).min(size);
        let mut buf = vec![0u8; CHUNK as usize];
        let mut position = start;
        while position < end {
            let n = CHUNK.min(end - position) as usize;
            content.fill(position, &mut buf[..n]);
            if !self.latency.is_zero() {
                thread::sleep(self.latency);
            }
            if let Err(e) = ticket.write_at(&buf[..n], position) {
                log!("  !! transfer at {position} failed: {e}");
                return Err(CloudErrorKind::Unsuccessful);
            }
            position += n as u64;
            _ = ticket.report_progress(end - start, position - start);
        }

        let mut stats = self.stats.lock().unwrap();
        let entry = stats
            .entry(process.rsplit_once('(').unwrap().0.to_string())
            .or_default();
        entry.0 += 1;
        entry.1 += end - start;
        Ok(())
    }

    fn cancel_fetch_data(&self, request: Request, info: info::CancelFetchData) {
        log!(
            "cancel_fetch_data {} range={:?} timeout={} user_cancelled={}",
            self.remote_path(&request),
            info.file_range(),
            info.timeout(),
            info.user_cancelled()
        );
    }

    fn fetch_placeholders(
        &self,
        request: Request,
        ticket: ticket::FetchPlaceholders,
        info: info::FetchPlaceholders,
    ) -> CResult<()> {
        let path = self.remote_path(&request);
        log!(
            "fetch_placeholders '{path}' pattern={:?} by {}",
            info.pattern(),
            process_label(&request)
        );
        let Some(Node::Dir(children)) = self.tree.lookup(&path) else {
            log!("  !! no such directory in the fake tree");
            return Err(CloudErrorKind::InvalidRequest);
        };

        let local_dir = request.path();
        let t = Instant::now();
        let mut skipped = 0;
        let mut placeholders: Vec<_> = children
            .iter()
            .filter(|(name, _)| {
                let exists = local_dir.join(name).exists();
                skipped += exists as usize;
                !exists
            })
            .map(|(name, node)| {
                let child = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}/{name}")
                };
                placeholder(name, &child, node)
            })
            .collect();

        if let Err(e) = ticket.pass_with_placeholder(&mut placeholders) {
            log!("  !! transfer placeholders failed: {e}");
            return Err(CloudErrorKind::Unsuccessful);
        }
        let failed: Vec<_> = placeholders
            .iter()
            .filter_map(|p| p.result().err())
            .collect();
        log!(
            "  -> {} placeholders ({skipped} already present, {} failed) in {:?}",
            placeholders.len(),
            failed.len(),
            t.elapsed()
        );
        for e in failed.iter().take(5) {
            log!("     failure: {e}");
        }
        Ok(())
    }

    fn cancel_fetch_placeholders(&self, request: Request, _info: info::CancelFetchPlaceholders) {
        log!("cancel_fetch_placeholders {}", self.remote_path(&request));
    }

    fn opened(&self, request: Request, _info: info::Opened) {
        if self.verbose {
            log!(
                "opened {} by {}",
                self.remote_path(&request),
                process_label(&request)
            );
        }
    }

    fn closed(&self, request: Request, _info: info::Closed) {
        if self.verbose {
            log!(
                "closed {} by {}",
                self.remote_path(&request),
                process_label(&request)
            );
        }
    }

    fn dehydrate(
        &self,
        request: Request,
        ticket: ticket::Dehydrate,
        info: info::Dehydrate,
    ) -> CResult<()> {
        log!(
            "dehydrate {} reason={:?} background={} by {}",
            self.remote_path(&request),
            info.reason(),
            info.background(),
            process_label(&request)
        );
        ticket.pass().map_err(|e| {
            log!("  !! dehydrate ack failed: {e}");
            CloudErrorKind::Unsuccessful
        })
    }

    fn delete(&self, request: Request, ticket: ticket::Delete, info: info::Delete) -> CResult<()> {
        log!(
            "delete {} undelete={} by {} -> denied (read-only)",
            self.remote_path(&request),
            info.is_undelete(),
            process_label(&request)
        );
        if info.is_undelete() {
            return ticket.pass().map_err(|_| CloudErrorKind::Unsuccessful);
        }
        Err(CloudErrorKind::AccessDenied)
    }

    fn rename(&self, request: Request, _ticket: ticket::Rename, info: info::Rename) -> CResult<()> {
        log!(
            "rename {} -> {} by {} -> denied (read-only)",
            self.remote_path(&request),
            info.target_path().display(),
            process_label(&request)
        );
        Err(CloudErrorKind::AccessDenied)
    }

    fn state_changed(&self, event: StateWatchEvent) {
        let paths = match event {
            StateWatchEvent::Changed(paths) => paths,
            StateWatchEvent::Stopped(e) => {
                log!("!! state watcher stopped: {e}");
                return;
            }
        };
        for path in paths {
            let pin = Placeholder::open(&path)
                .ok()
                .and_then(|p| p.info().ok().flatten())
                .map(|i| i.pin_state());
            log!("state_changed {} pin={pin:?}", path.display());
            // "Always keep on this device": hydrate in the background, never on a callback thread.
            if pin == Some(PinState::Pinned) && path.is_file() {
                let path = path.clone();
                thread::spawn(move || {
                    let result = Placeholder::open(&path).and_then(|mut p| p.hydrate(..));
                    log!("pinned hydrate {}: {result:?}", path.display());
                });
            }
            // "Free up space" only flips the pin state; dehydrating is the provider's job.
            if pin == Some(PinState::Unpinned) && path.is_file() {
                thread::spawn(move || {
                    let result = OpenOptions::new()
                        .write_access()
                        .exclusive()
                        .open(&path)
                        .and_then(|mut p| {
                            p.update(UpdateOptions::default().dehydrate().mark_in_sync(), None)
                                .map(|_| ())
                        });
                    log!("unpinned dehydrate {}: {result:?}", path.display());
                });
            }
        }
    }
}

fn placeholder(name: &str, remote_path: &str, node: &Node) -> PlaceholderCreateInfo {
    // 2026-01-01T00:00:00Z, so the fake tree looks the same on every run.
    let mtime = FileTime::from_unix_time(1_767_225_600).unwrap();
    let mut metadata = match node {
        Node::Dir(_) => Metadata::directory(),
        Node::File(content) => Metadata::file().size(content.len()),
    }
    .created(mtime)
    .written(mtime)
    .changed(mtime)
    .accessed(mtime);
    if name.starts_with('.') {
        metadata = metadata.attributes(0x2); // FILE_ATTRIBUTE_HIDDEN
    }
    let info = PlaceholderCreateInfo::new(name)
        .metadata(metadata)
        .mark_in_sync()
        .blob(remote_path.as_bytes().to_vec());
    match node {
        Node::Dir(children) if children.is_empty() => info.has_no_children(),
        _ => info,
    }
}

// ---------------------------------------------------------------------------------------------
// Fake remote tree
// ---------------------------------------------------------------------------------------------

enum Node {
    Dir(BTreeMap<String, Node>),
    File(Content),
}

enum Content {
    Bytes(Vec<u8>),
    /// Deterministic bytes of the given length, see [pattern_byte].
    Pattern(u64),
}

impl Content {
    fn len(&self) -> u64 {
        match self {
            Content::Bytes(b) => b.len() as u64,
            Content::Pattern(len) => *len,
        }
    }

    fn fill(&self, offset: u64, buf: &mut [u8]) {
        match self {
            Content::Bytes(b) => {
                buf.copy_from_slice(&b[offset as usize..offset as usize + buf.len()])
            }
            Content::Pattern(_) => {
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = pattern_byte(offset + i as u64);
                }
            }
        }
    }
}

/// Mixes the page number in so a page served at the wrong offset is caught by `verify`.
fn pattern_byte(offset: u64) -> u8 {
    (offset as u8) ^ ((offset >> 12) as u8).wrapping_mul(167) ^ ((offset >> 20) as u8)
}

impl Node {
    fn lookup(&self, path: &str) -> Option<&Node> {
        path.split('/')
            .filter(|s| !s.is_empty())
            .try_fold(self, |node, part| match node {
                Node::Dir(children) => children.get(part),
                Node::File(_) => None,
            })
    }
}

fn fake_tree() -> Node {
    fn dir<const N: usize>(entries: [(String, Node); N]) -> Node {
        Node::Dir(entries.into_iter().collect())
    }
    fn text(s: &str) -> Node {
        Node::File(Content::Bytes(s.as_bytes().to_vec()))
    }

    let images = (0..24)
        .map(|i| {
            (
                format!("img-{i:02}.bmp"),
                Node::File(Content::Bytes(bmp(i))),
            )
        })
        .collect();
    let many = (0..5000)
        .map(|i| {
            (
                format!("file-{i:04}.txt"),
                text(&format!("file number {i}\n")),
            )
        })
        .collect();
    let mut deep = dir([("leaf.txt".into(), text("you found the bottom\n"))]);
    for name in ["f", "e", "d", "c", "b"] {
        deep = dir([(name.into(), deep)]);
    }
    let mut exe = vec![0u8; 64 * 1024];
    exe[..2].copy_from_slice(b"MZ");

    dir([
        (
            "README.txt".into(),
            text("Fake tree served by the lazy-sshfs M0 spike.\n"),
        ),
        (
            ".hidden-config".into(),
            text("dotfiles should show up hidden\n"),
        ),
        (
            "docs".into(),
            dir([
                (
                    "notes.md".into(),
                    text("# Notes\n\nOpen me in the preview pane.\n"),
                ),
                (
                    "todo.txt".into(),
                    text("- check thumbnails\n- check Defender\n"),
                ),
            ]),
        ),
        ("images".into(), Node::Dir(images)),
        ("many".into(), Node::Dir(many)),
        (
            "big".into(),
            dir([
                (
                    "large-1GiB.bin".into(),
                    Node::File(Content::Pattern(1 << 30)),
                ),
                (
                    "medium-50MiB.bin".into(),
                    Node::File(Content::Pattern(50 << 20)),
                ),
            ]),
        ),
        ("deep".into(), dir([("a".into(), deep)])),
        (
            "bin".into(),
            dir([("tool.exe".into(), Node::File(Content::Bytes(exe)))]),
        ),
        ("empty".into(), Node::Dir(BTreeMap::new())),
    ])
}

/// A 64x64 24-bit BMP in a colour picked from `i`, so a thumbnail proves the file was read.
fn bmp(i: u32) -> Vec<u8> {
    const W: u32 = 64;
    let pixels = W * W * 3;
    let mut out = Vec::with_capacity(54 + pixels as usize);
    out.extend_from_slice(b"BM");
    for v in [54 + pixels, 0, 54, 40, W, W] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    for v in [0, pixels, 2835, 2835, 0, 0] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let (r, g, b) = (
        (i * 97 % 256) as u8,
        (i * 53 % 256) as u8,
        (i * 211 % 256) as u8,
    );
    for _ in 0..W * W {
        out.extend_from_slice(&[b, g, r]);
    }
    out
}
