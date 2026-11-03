//! Mounts against a real server, checked through the file system like any app would.

mod common;

use std::{collections::BTreeSet, fs, io::Write, process::Command, time::Duration};

use common::{FIXTURE, Mount, attrib, free_up, is_local, stderr, stdout, wait_for};

fn names(dir: &std::path::Path) -> BTreeSet<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn read(path: &std::path::Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
}

#[test]
fn shows_every_name_or_a_lookalike() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let mount = Mount::start(&server, &remote, "names", &[]);

    // Mapped as Cygwin and WSL do; case collisions numbered; broken link and FIFO left out.
    let expected = [
        ("CO\u{F04E}", "CON"),
        ("README", "README"),
        ("Readme (2)", "Readme"),
        ("readme (3)", "readme"),
        ("a\u{F03A}b", "a:b"),
        ("back\u{F05C}slash", "back\\slash"),
        ("nu\u{F06C}.txt", "nul.txt"),
        ("tab\u{F009}in", "tab\tin"),
        ("trailing\u{F020}", "trailing "),
        ("trailing\u{F02E}", "trailing."),
        ("what\u{F03F}", "what?"),
    ];
    let mut all: BTreeSet<String> = expected
        .iter()
        .map(|(shown, _)| shown.to_string())
        .collect();
    all.extend(
        [
            "caf\u{F0E9}",
            "link-to-dir",
            "link-to-file",
            "plain.txt",
            "self",
            "sub",
        ]
        .map(String::from),
    );
    assert_eq!(names(&mount.dir), all);

    for (shown, real) in expected {
        assert_eq!(
            read(&mount.path(shown)),
            format!("name: {real}\n"),
            "{shown}"
        );
    }
    assert_eq!(read(&mount.path("caf\u{F0E9}")), "latin1\n");
}

#[test]
fn follows_symlinks_and_stops_loops() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let mount = Mount::start(&server, &remote, "links", &[]);

    assert_eq!(read(&mount.path("link-to-file")), "plain file\n");
    assert_eq!(read(&mount.path("link-to-dir/deeper/leaf.txt")), "deep\n");
    // `self -> .` is followed 4 folders deep, no further.
    assert!(mount.path("self/self/self/self").is_dir());
    assert!(!mount.path("self/self/self/self/self").exists());
}

#[test]
fn downloads_large_files_intact() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("head -c 5000003 /dev/urandom > big.bin");
    let expected = remote.run("cat big.bin");
    let mount = Mount::start(&server, &remote, "large", &[]);

    let big = mount.path("big.bin");
    assert_eq!(fs::metadata(&big).unwrap().len(), 5_000_003);
    assert!(!is_local(&big), "nothing downloaded before it is read");
    assert!(fs::read(&big).unwrap() == expected, "content differs");
    wait_for("hydration attributes", Duration::from_secs(5), || {
        is_local(&big)
    });
}

#[test]
fn is_read_only() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let mount = Mount::start(&server, &remote, "readonly", &["--read-only"]);

    assert!(fs::remove_file(mount.path("plain.txt")).is_err());
    assert!(fs::rename(mount.path("plain.txt"), mount.path("moved.txt")).is_err());
    assert!(mount.path("plain.txt").exists());
    remote.run("test -f plain.txt");
}

#[test]
fn frees_up_space_and_keeps_folders_on_device() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let mount = Mount::start(&server, &remote, "pins", &[]);

    let plain = mount.path("plain.txt");
    assert_eq!(read(&plain), "plain file\n");
    wait_for("hydration attributes", Duration::from_secs(5), || {
        is_local(&plain)
    });
    free_up(&plain);
    assert_eq!(read(&plain), "plain file\n", "downloads again when read");

    // "Always keep on this device" on a folder downloads what's inside, unlisted subfolders
    // included.
    attrib(&["+P", "-U"], &mount.path("sub"));
    let leaf = mount.path("sub/deeper/leaf.txt");
    wait_for(
        "the pinned folder to download",
        Duration::from_secs(15),
        || leaf.exists() && is_local(&leaf),
    );
}

#[test]
fn changed_file_fails_once_then_shows_the_new_version() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let mount = Mount::start(&server, &remote, "stale", &[]);

    let plain = mount.path("plain.txt");
    assert_eq!(read(&plain), "plain file\n");
    free_up(&plain);
    remote.run("printf 'plain file, changed and longer\\n' > plain.txt");

    assert!(
        fs::read(&plain).is_err(),
        "the first open notices the change"
    );
    wait_for(
        "the placeholder to be updated",
        Duration::from_secs(15),
        || fs::read_to_string(&plain).is_ok_and(|s| s == "plain file, changed and longer\n"),
    );
}

#[test]
fn file_removed_on_the_server_disappears() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let mount = Mount::start(&server, &remote, "removed", &[]);

    let plain = mount.path("plain.txt");
    assert!(plain.exists());
    remote.run("rm plain.txt");
    assert!(fs::read(&plain).is_err());
    wait_for("the placeholder to go", Duration::from_secs(15), || {
        !plain.exists()
    });
}

#[test]
fn refresh_applies_server_changes_and_keeps_local_edits() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let mount = Mount::start(&server, &remote, "refresh", &["--read-only"]);

    // Open what refresh should revisit, and edit one file locally.
    assert!(mount.path("sub/deeper/leaf.txt").exists());
    assert_eq!(read(&mount.path("plain.txt")), "plain file\n");
    fs::OpenOptions::new()
        .append(true)
        .open(mount.path("README"))
        .unwrap()
        .write_all(b"local edit\n")
        .unwrap();

    remote.run(
        "printf 'new\\n' > new.txt
         rm 'what?'
         rm -r sub/deeper
         printf 'plain file, changed on the server\\n' > plain.txt
         printf 'README changed on the server too\\n' > README",
    );
    let summary = stdout(&mount.cli(&["refresh", &mount.name]));
    // plain.txt and link-to-file (whose target changed) updated; README kept.
    assert!(
        summary.contains("1 added, 2 updated, 2 removed, 1 kept for local changes"),
        "{summary}"
    );

    assert_eq!(read(&mount.path("new.txt")), "new\n");
    assert!(!mount.path("what\u{F03F}").exists());
    assert!(!mount.path("sub/deeper").exists());
    assert_eq!(
        read(&mount.path("plain.txt")),
        "plain file, changed on the server\n"
    );
    assert_eq!(read(&mount.path("README")), "name: README\nlocal edit\n");
}

#[test]
fn reconnects_after_ssh_dies() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let mount = Mount::start(&server, &remote, "reconnect", &[]);
    assert!(mount.path("plain.txt").exists());

    let ssh = mount.ssh_pid().expect("the mount's ssh.exe");
    let killed = Command::new("taskkill")
        .args(["/F", "/PID", &ssh.to_string()])
        .output()
        .unwrap();
    assert!(killed.status.success());
    wait_for("the mount to reconnect", Duration::from_secs(30), || {
        mount.console().contains("reconnected")
    });
    assert_eq!(read(&mount.path("plain.txt")), "plain file\n");
}

#[test]
fn refuses_folders_in_app_data() {
    let server = server_or_skip!();
    let remote = server.scratch();
    let name = common::unique_name("appdata");
    let state = common::LocalDir::new(&name);
    let dir = state.0.join("mount"); // under %TEMP%, which is in AppData
    let out = server.lazy(
        &state.0,
        &[
            "mount",
            &remote.remote(),
            "--name",
            &name,
            "--dir",
            &dir.to_string_lossy(),
        ],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains("inside AppData"), "{}", stderr(&out));
    assert!(!common::is_registered(&name));
}

#[test]
fn saved_mount_runs_once_and_comes_back_by_name() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run(FIXTURE);
    let mut mount = Mount::start(&server, &remote, "saved", &[]);
    let name = mount.name.clone();

    let list = stdout(&mount.cli(&["list"]));
    assert!(
        list.lines()
            .any(|l| l.starts_with(&name) && l.contains("running")),
        "{list}"
    );
    let again = mount.cli(&["mount", &name]);
    assert!(
        stderr(&again).contains("already running"),
        "{}",
        stderr(&again)
    );
    let unmount = mount.cli(&["unmount", &name]);
    assert!(
        stderr(&unmount).contains("still running"),
        "{}",
        stderr(&unmount)
    );

    assert_eq!(read(&mount.path("plain.txt")), "plain file\n");
    mount.kill();
    let list = stdout(&mount.cli(&["list"]));
    assert!(
        list.lines()
            .any(|l| l.starts_with(&name) && l.contains("stopped")),
        "{list}"
    );
    // Downloaded files stay readable while stopped.
    assert_eq!(read(&mount.path("plain.txt")), "plain file\n");

    // The name alone brings it back, with the saved port and options.
    mount.spawn(&["mount", &name]);
    assert!(
        mount
            .console()
            .contains("reusing the existing registration")
    );
    assert_eq!(read(&mount.path("sub/deeper/leaf.txt")), "deep\n");
}

fn check_shared_mounts(first: &mut Mount<'_>, second: &mut Mount<'_>) {
    assert_eq!(first.state, second.state);
    assert_ne!(first.name, second.name);
    assert_ne!(first.dir, second.dir);
    for mount in [&*first, &*second] {
        assert!(common::is_registered(&mount.name));
        assert!(
            mount
                .state
                .join("logs")
                .join(format!("{}.log", mount.name))
                .exists()
        );
        assert!(
            mount
                .state
                .join("run")
                .join(format!("{}.lock", mount.name))
                .exists()
        );
        assert!(
            mount
                .state
                .join("writeback")
                .join(&mount.name)
                .join("state.sqlite")
                .exists()
        );
        let again = mount.cli(&["mount", &mount.name]);
        assert!(!again.status.success());
        assert!(
            stderr(&again).contains("already running"),
            "{}",
            stderr(&again)
        );
        let status = stdout(&mount.cli(&["status", &mount.name]));
        assert!(status.starts_with(&format!("{}:", mount.name)), "{status}");
    }
    let list = stdout(&first.cli(&["list"]));
    for mount in [&*first, &*second] {
        assert!(
            list.lines()
                .any(|line| line.starts_with(&mount.name) && line.contains("running")),
            "{list}"
        );
    }
    assert_eq!(read(&first.path("plain.txt")), "first account\n");
    assert_eq!(read(&second.path("plain.txt")), "second account\n");

    // Management requests and uploads must reach only the selected mount.
    fs::write(first.path("plain.txt"), "first account edited\n").unwrap();
    stdout(&first.cli(&["sync", &first.name]));
    stdout(&second.cli(&["refresh", &second.name]));
    assert_eq!(read(&second.path("plain.txt")), "second account\n");

    first.kill();
    let name = first.name.clone();
    first.spawn(&["mount", &name]);
    assert!(
        first
            .console()
            .contains("reusing the existing registration")
    );
    assert_eq!(read(&first.path("plain.txt")), "first account edited\n");
    first.unmount_clean();
    assert!(!common::is_registered(&first.name));
    assert!(common::is_registered(&second.name));
    assert_eq!(read(&second.path("plain.txt")), "second account\n");
    stdout(&second.cli(&["sync", &second.name]));
    second.unmount_clean();
}

#[test]
fn account_labels_run_independently_in_shared_state() {
    let server = server_or_skip!();
    let first_remote = server.scratch();
    let second_remote = server.scratch();
    first_remote.run("printf 'first account\\n' > plain.txt");
    second_remote.run("printf 'second account\\n' > plain.txt");
    let state = common::LocalDir::new(&common::unique_name("shared-state"));
    let first_name = format!("alice@{}", common::unique_name("host"));
    let second_name = format!("bob@{}", first_name.split_once('@').unwrap().1);
    let mut first = Mount::start_in(
        &server,
        &first_remote,
        "first",
        Some(&first_name),
        Some(&state.0),
        &[],
    );
    let mut second = Mount::start_in(
        &server,
        &second_remote,
        "second",
        Some(&second_name),
        Some(&state.0),
        &[],
    );
    check_shared_mounts(&mut first, &mut second);
    assert_eq!(first_remote.run("cat plain.txt"), b"first account edited\n");
    assert_eq!(second_remote.run("cat plain.txt"), b"second account\n");
}

#[test]
fn two_accounts_on_one_host_get_independent_default_mounts() {
    let server = server_or_skip!();
    let Some(second_server) = server.second_account() else {
        eprintln!("skipped: set LAZY_SSHFS_TEST_REMOTE_2 to another user@host on the same host");
        return;
    };
    let first_remote = server.scratch();
    let second_remote = second_server.scratch();
    first_remote.run("printf 'first account\\n' > plain.txt");
    second_remote.run("printf 'second account\\n' > plain.txt");
    let state = common::LocalDir::new(&common::unique_name("two-accounts"));
    let mut first = Mount::start_in(
        &server,
        &first_remote,
        "first-account",
        None,
        Some(&state.0),
        &[],
    );
    let mut second = Mount::start_in(
        &second_server,
        &second_remote,
        "second-account",
        None,
        Some(&state.0),
        &[],
    );
    check_shared_mounts(&mut first, &mut second);
    assert_eq!(first_remote.run("cat plain.txt"), b"first account edited\n");
    assert_eq!(second_remote.run("cat plain.txt"), b"second account\n");
}
