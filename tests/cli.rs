//! `ls`, `stat` and `cat` against a real server.

mod common;

use common::{FIXTURE, LocalDir, stderr, stdout};

#[test]
fn ls_stat_and_cat_read_the_server() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let state = LocalDir::new(&common::unique_name("cli"));
    let lazy = |args: &[&str]| server.lazy(&state.0, args);
    let at = |path: &str| format!("{}/{path}", remote.remote());

    let listing = stdout(&lazy(&["ls", &remote.remote()]));
    assert!(listing.lines().any(|l| l == "sub/"), "{listing}");
    assert!(listing.lines().any(|l| l == "a:b"), "{listing}");

    let long = stdout(&lazy(&["ls", "-l", &remote.remote()]));
    let link = long
        .lines()
        .find(|l| l.ends_with("link-to-file -> plain.txt"));
    assert!(link.is_some_and(|l| l.starts_with('l')), "{long}");

    // stat shows a symlink as itself, then its target.
    let stat = stdout(&lazy(&["stat", &at("link-to-file")]));
    assert!(
        stat.contains("link:   l") && stat.contains("-> plain.txt"),
        "{stat}"
    );
    assert!(stat.contains("target: -"), "{stat}");
    let broken = stdout(&lazy(&["stat", &at("broken")]));
    assert!(broken.contains("target: broken"), "{broken}");

    assert_eq!(stdout(&lazy(&["cat", &at("plain.txt")])), "plain file\n");
    let part = lazy(&["cat", "--offset", "6", "--len", "4", &at("plain.txt")]);
    assert_eq!(stdout(&part), "file");

    let missing = lazy(&["cat", &at("nope")]);
    assert!(!missing.status.success());
    assert!(
        stderr(&missing).contains("No such file"),
        "{}",
        stderr(&missing)
    );
}

#[test]
fn cat_reads_large_files_intact() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("head -c 3000001 /dev/urandom > big.bin");
    let expected = remote.run("cat big.bin");
    let state = LocalDir::new(&common::unique_name("cat"));

    let out = server.lazy(&state.0, &["cat", &format!("{}/big.bin", remote.remote())]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        out.stdout == expected,
        "content differs ({} bytes read)",
        out.stdout.len()
    );
}
