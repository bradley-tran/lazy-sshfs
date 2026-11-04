//! Thumbnails of a mount, asked for through the same shell API as Explorer. Each request skips
//! the thumbnail cache, so it reaches the handler even if an earlier run cached that path.

mod common;

use std::{
    ffi::c_void,
    fs,
    mem::size_of,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use common::{Mount, RemoteDir, free_up, is_local, stdout};
use windows::{
    Win32::{
        Graphics::Gdi::{
            BI_RGB, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, GetDC, GetDIBits, HBITMAP,
            ReleaseDC,
        },
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        },
        UI::Shell::{
            ISharedBitmap, IShellItem, IThumbnailCache, LocalThumbnailCache,
            SHCreateItemFromParsingName, WTS_FORCEEXTRACTION,
        },
    },
    core::{HSTRING, Result},
};

const RED: u32 = 0xC81414;
const GREEN: u32 = 0x14B428;
const BLUE: u32 = 0x1428C8;
/// How long a mount may take to start answering after it reports being mounted.
const SETTLE: Duration = Duration::from_secs(10);

/// A 32x32 24-bit BMP in one colour.
fn bmp(rgb: u32) -> Vec<u8> {
    const W: u32 = 32;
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
    let [b, g, r, _] = rgb.to_le_bytes();
    for _ in 0..W * W {
        out.extend_from_slice(&[b, g, r]);
    }
    out
}

/// Creates a file on the server with these exact bytes. `name` may hold anything but `'`.
fn upload(remote: &RemoteDir, name: &str, data: &[u8]) {
    let escaped: String = data.iter().map(|b| format!("\\{b:03o}")).collect();
    remote.run(&format!("printf '{escaped}' > '{name}'"));
}

fn centre_pixel(bitmap: HBITMAP) -> u32 {
    unsafe {
        let dc = GetDC(None);
        let mut info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                ..Default::default()
            },
            ..Default::default()
        };
        GetDIBits(dc, bitmap, 0, 0, None, &mut info, DIB_RGB_COLORS);
        let (w, h) = (info.bmiHeader.biWidth, info.bmiHeader.biHeight.abs());
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB.0;
        info.bmiHeader.biHeight = -h;
        let mut pixels = vec![0u32; (w * h) as usize];
        GetDIBits(
            dc,
            bitmap,
            0,
            h as u32,
            Some(pixels.as_mut_ptr() as *mut c_void),
            &mut info,
            DIB_RGB_COLORS,
        );
        ReleaseDC(None, dc);
        pixels[(h / 2 * w + w / 2) as usize] & 0xFF_FFFF
    }
}

/// The colour at the centre of the file's thumbnail.
fn thumbnail(path: &Path) -> Result<u32> {
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let item: IShellItem = SHCreateItemFromParsingName(&HSTRING::from(path), None)?;
        let cache: IThumbnailCache =
            CoCreateInstance(&LocalThumbnailCache, None, CLSCTX_INPROC_SERVER)?;
        let mut shared: Option<ISharedBitmap> = None;
        cache.GetThumbnail(
            &item,
            256,
            WTS_FORCEEXTRACTION,
            Some(&mut shared),
            None,
            None,
        )?;
        Ok(centre_pixel(shared.unwrap().GetSharedBitmap()?))
    }
}

/// Fails the test unless the thumbnail comes out in this colour, allowing for the mount settling.
fn assert_thumbnail(path: &Path, rgb: u32) {
    let deadline = Instant::now() + SETTLE;
    loop {
        match thumbnail(path) {
            Ok(colour) => {
                assert_eq!(colour, rgb, "wrong thumbnail for {}", path.display());
                return;
            }
            Err(e) if Instant::now() >= deadline => {
                panic!("no thumbnail for {}: {e}", path.display())
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// What the mount read for a remote file's latest thumbnail, from its log.
fn thumbnail_read(mount: &Mount, name: &str) -> Option<u64> {
    mount
        .console()
        .lines()
        .rev()
        .find(|line| line.contains("thumbnail of") && line.contains(name))?
        .split(": read ")
        .nth(1)?
        .split(' ')
        .next()?
        .parse()
        .ok()
}

/// Whether anything downloaded this file, which a thumbnail must never do.
fn was_fetched(mount: &Mount, name: &str) -> bool {
    mount
        .console()
        .lines()
        .any(|line| line.contains(" fetched ") && line.contains(name))
}

#[test]
fn registers_as_the_mounts_thumbnail_handler() {
    let server = server_or_skip!();
    let remote = server.scratch();
    let mount = Mount::start(&server, &remote, "thumb-reg", &["--read-only"]);
    let roots = String::from_utf8(
        Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager",
                "/s",
                "/v",
                "ThumbnailProvider",
            ])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let suffix = format!("!{}", mount.name).to_lowercase();
    let mut lines = roots.lines();
    assert!(
        lines.any(|line| line.to_lowercase().ends_with(&suffix)),
        "no ThumbnailProvider for {} in:\n{roots}",
        mount.name
    );
    assert!(
        lines.next().is_some_and(|l| l.contains("REG_SZ")),
        "{roots}"
    );
}

#[test]
fn an_online_only_image_gets_a_thumbnail_without_hydrating() {
    let server = server_or_skip!();
    let remote = server.scratch();
    upload(&remote, "photo.bmp", &bmp(RED));
    let mount = Mount::start(&server, &remote, "thumb-remote", &["--read-only"]);
    let photo = mount.path("photo.bmp");

    assert_thumbnail(&photo, RED);

    assert!(!is_local(&photo), "the thumbnail hydrated the file");
    assert!(!was_fetched(&mount, "photo.bmp"), "{}", mount.console());
    assert_eq!(fs::read(&photo).unwrap(), bmp(RED), "still opens normally");
}

#[test]
fn a_mapped_name_reaches_the_right_file() {
    let server = server_or_skip!();
    let remote = server.scratch();
    upload(&remote, "a:b.bmp", &bmp(GREEN));
    let mount = Mount::start(&server, &remote, "thumb-mapped", &["--read-only"]);
    assert_thumbnail(&mount.path("a\u{F03A}b.bmp"), GREEN);
}

#[test]
fn a_renamed_file_keeps_its_thumbnail() {
    let server = server_or_skip!();
    let remote = server.scratch();
    upload(&remote, "before.bmp", &bmp(BLUE));
    let mount = Mount::start(&server, &remote, "thumb-rename", &[]);
    fs::rename(mount.path("before.bmp"), mount.path("after.bmp")).unwrap();
    // Asked straight away, the server may still have the old name. Either way it has to work.
    assert_thumbnail(&mount.path("after.bmp"), BLUE);
    stdout(&mount.cli(&["sync", &mount.name]));
    assert_thumbnail(&mount.path("after.bmp"), BLUE);
    assert!(!is_local(&mount.path("after.bmp")));
}

#[test]
fn local_edits_show_instead_of_the_servers_version() {
    let server = server_or_skip!();
    let remote = server.scratch();
    upload(&remote, "edited.bmp", &bmp(RED));
    let mount = Mount::start(&server, &remote, "thumb-edit", &["--read-only"]);
    let edited = mount.path("edited.bmp");
    fs::read(&edited).unwrap();
    fs::write(&edited, bmp(GREEN)).unwrap();

    assert_thumbnail(&edited, GREEN);
    assert_eq!(
        thumbnail_read(&mount, "edited.bmp"),
        None,
        "asked the server"
    );
}

#[test]
fn a_freed_up_file_stays_freed_up() {
    let server = server_or_skip!();
    let remote = server.scratch();
    upload(&remote, "freed.bmp", &bmp(BLUE));
    let mount = Mount::start(&server, &remote, "thumb-freed", &[]);
    let freed = mount.path("freed.bmp");
    fs::read(&freed).unwrap();
    assert!(is_local(&freed));
    assert_thumbnail(&freed, BLUE);

    free_up(&freed);
    assert_thumbnail(&freed, BLUE);
    assert!(!is_local(&freed), "the thumbnail hydrated the file");
}

#[test]
fn other_files_cost_the_server_nothing() {
    let server = server_or_skip!();
    let remote = server.scratch();
    upload(&remote, "notes.txt", b"text\n");
    let mount = Mount::start(&server, &remote, "thumb-other", &["--read-only"]);
    let notes = mount.path("notes.txt");

    assert!(thumbnail(&notes).is_err());
    assert!(!is_local(&notes), "asking hydrated the file");
    assert_eq!(
        thumbnail_read(&mount, "notes.txt"),
        None,
        "asked the server"
    );
}

#[test]
fn a_bad_image_fails_without_harming_the_mount() {
    let server = server_or_skip!();
    let remote = server.scratch();
    upload(&remote, "corrupt.png", &[0x42; 200]);
    upload(&remote, "good.bmp", &bmp(RED));
    let mount = Mount::start(&server, &remote, "thumb-corrupt", &["--read-only"]);
    // A good one first, so the mount is known to be answering when the bad one fails.
    assert_thumbnail(&mount.path("good.bmp"), RED);

    assert!(thumbnail(&mount.path("corrupt.png")).is_err());
    assert_thumbnail(&mount.path("good.bmp"), RED);
    assert_eq!(fs::read(mount.path("good.bmp")).unwrap(), bmp(RED));
}

#[test]
fn a_huge_file_reads_little_before_giving_up() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("truncate -s 70M huge.jpg");
    upload(&remote, "good.bmp", &bmp(RED));
    let mount = Mount::start(&server, &remote, "thumb-huge", &["--read-only"]);
    assert_thumbnail(&mount.path("good.bmp"), RED);

    assert!(thumbnail(&mount.path("huge.jpg")).is_err());
    let read = thumbnail_read(&mount, "huge.jpg").expect("the mount logged the read");
    assert!(read <= 1 << 20, "read {read} bytes of a file with no image");
    assert!(!is_local(&mount.path("huge.jpg")));
}

#[test]
fn a_stopped_mount_fails_fast_but_keeps_downloaded_files() {
    let server = server_or_skip!();
    let remote = server.scratch();
    upload(&remote, "online.bmp", &bmp(RED));
    upload(&remote, "local.bmp", &bmp(GREEN));
    let mut mount = Mount::start(&server, &remote, "thumb-stop", &[]);
    fs::read(mount.path("local.bmp")).unwrap();
    assert!(is_local(&mount.path("local.bmp")));
    assert_thumbnail(&mount.path("online.bmp"), RED);
    mount.stop();

    let started = Instant::now();
    assert!(thumbnail(&mount.path("online.bmp")).is_err());
    assert!(started.elapsed() < Duration::from_secs(5), "slow to fail");
    assert_eq!(thumbnail(&mount.path("local.bmp")).unwrap(), GREEN);
}
