//! Writable mounts through ordinary Windows file operations and a real SSH server.
mod common;
use common::{Mount, stderr, stdout, wait_for};
use std::{fs, time::Duration};

/// A test-owned TCP relay makes SSH outages deterministic without stopping the server.
struct Relay {
    server: common::Server,
    online: std::sync::Arc<std::sync::atomic::AtomicBool>,
    slow: std::sync::Arc<std::sync::atomic::AtomicBool>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Relay {
    fn start(server: &common::Server) -> Option<Self> {
        use std::{
            net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            thread,
        };
        let host = server
            .destination
            .rsplit('@')
            .next()?
            .trim_matches(['[', ']']);
        let ip: IpAddr = host.parse().ok()?;
        if !ip.is_loopback() {
            return None;
        }
        let target = SocketAddr::new(ip, server.port.unwrap_or(22));
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let online = Arc::new(AtomicBool::new(true));
        let slow = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let (enabled, done) = (online.clone(), stop.clone());
        let throttled = slow.clone();
        let worker = thread::spawn(move || {
            let mut sockets = Vec::<TcpStream>::new();
            while !done.load(Ordering::Relaxed) {
                if !enabled.load(Ordering::Relaxed) {
                    for s in sockets.drain(..) {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                }
                if let Ok((mut client, _)) = listener.accept() {
                    client.set_nonblocking(false).unwrap();
                    if enabled.load(Ordering::Relaxed)
                        && let Ok(mut upstream) =
                            TcpStream::connect_timeout(&target, Duration::from_secs(2))
                    {
                        sockets.push(client.try_clone().unwrap());
                        sockets.push(upstream.try_clone().unwrap());
                        let (mut a, mut b) =
                            (client.try_clone().unwrap(), upstream.try_clone().unwrap());
                        let throttled = throttled.clone();
                        thread::spawn(move || {
                            use std::io::{Read, Write};
                            let mut buf = [0u8; 8192];
                            while let Ok(n) = client.read(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                                if upstream.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                                if throttled.load(Ordering::Relaxed) {
                                    thread::sleep(Duration::from_millis(10));
                                }
                            }
                            let _ = upstream.shutdown(Shutdown::Both);
                        });
                        thread::spawn(move || {
                            let _ = std::io::copy(&mut b, &mut a);
                            let _ = a.shutdown(Shutdown::Both);
                        });
                    }
                }
                thread::sleep(Duration::from_millis(20));
            }
            for s in sockets {
                let _ = s.shutdown(Shutdown::Both);
            }
        });
        Some(Self {
            server: common::Server {
                destination: server.destination.clone(),
                port: Some(port),
                options: server.options.clone(),
            },
            online,
            slow,
            stop,
            worker: Some(worker),
        })
    }
    fn set_online(&self, value: bool) {
        self.online
            .store(value, std::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn preserves_a_newer_edit_made_during_upload() {
    let server = server_or_skip!();
    let Some(relay) = Relay::start(&server) else {
        return;
    };
    let remote = server.scratch();
    remote.run("printf original > f");
    let mount = Mount::start(&relay.server, &remote, "during-upload", &[]);
    fs::read(mount.path("f")).unwrap();
    sync(&mount);
    relay.slow.store(true, std::sync::atomic::Ordering::Relaxed);
    fs::write(mount.path("f"), vec![b'x'; 8_000_003]).unwrap();
    wait_for("staged upload", Duration::from_secs(20), || {
        !remote
            .run("find . -maxdepth 1 -name '.lazy-sshfs-*.tmp' -print")
            .is_empty()
    });
    fs::write(mount.path("f"), b"newer edit").unwrap();
    relay
        .slow
        .store(false, std::sync::atomic::Ordering::Relaxed);
    sync(&mount);
    assert_eq!(
        remote.run("cat f; test $(find . -maxdepth 1 -type f | wc -l) = 1"),
        b"newer edit"
    );
    assert_eq!(fs::read(mount.path("f")).unwrap(), b"newer edit");
}

#[test]
fn waits_for_writers_to_close_then_uploads_automatically() {
    use std::io::Write;
    let server = server_or_skip!();
    let remote = server.scratch();
    let mount = Mount::start(&server, &remote, "auto", &[]);
    let mut file = fs::File::create(mount.path("new")).unwrap();
    file.write_all(b"first ").unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(remote.run("if test -f new; then cat new; fi"), b"");
    file.write_all(b"second").unwrap();
    drop(file);
    wait_for(
        "automatic upload after close",
        Duration::from_secs(15),
        || remote.run("if test -f new; then cat new; fi") == b"first second",
    );
}

#[test]
fn resumes_an_interrupted_upload_from_its_snapshot() {
    let server = server_or_skip!();
    let Some(relay) = Relay::start(&server) else {
        return;
    };
    let remote = server.scratch();
    let mut mount = Mount::start(&relay.server, &remote, "upload-recovery", &[]);
    let bytes = vec![b'z'; 8_000_003];
    relay.slow.store(true, std::sync::atomic::Ordering::Relaxed);
    fs::write(mount.path("f"), &bytes).unwrap();
    wait_for("partial remote upload", Duration::from_secs(20), || {
        !remote
            .run("find . -maxdepth 1 -name '.lazy-sshfs-*.tmp' -print")
            .is_empty()
    });
    mount.kill();
    relay
        .slow
        .store(false, std::sync::atomic::Ordering::Relaxed);
    let name = mount.name.clone();
    mount.spawn(&["mount", &name]);
    sync(&mount);
    assert_eq!(
        remote.run("cat f; test $(find . -maxdepth 1 -type f | wc -l) = 1"),
        bytes
    );
}

#[test]
fn retains_failed_writes_and_syncs_independent_files() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("mkdir protected; printf original > protected/f; chmod 640 protected/f; chmod 555 protected");
    let mount = Mount::start(&server, &remote, "permissions", &[]);
    fs::read(mount.path("protected/f")).unwrap();
    fs::write(mount.path("protected/f"), b"local edit").unwrap();
    fs::write(mount.path("independent"), b"independent").unwrap();
    assert!(!mount.cli(&["sync", &mount.name]).status.success());
    assert_eq!(
        remote.run("cat protected/f; cat independent"),
        b"originalindependent"
    );
    common::attrib(&["-P", "+U"], &mount.path("protected/f"));
    stdout(&mount.cli(&["refresh", &mount.name]));
    assert_eq!(fs::read(mount.path("protected/f")).unwrap(), b"local edit");
    remote.run("chmod 755 protected");
    sync(&mount);
    assert_eq!(
        remote.run("cat protected/f; stat -c %a protected/f"),
        b"local edit640\n"
    );
}

#[test]
fn refresh_does_not_generate_uploads_for_server_changes() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("printf original > f");
    let mount = Mount::start(&server, &remote, "refresh-write", &[]);
    fs::read(mount.path("f")).unwrap();
    sync(&mount);
    remote.run("printf 'changed server contents' > f");
    stdout(&mount.cli(&["refresh", &mount.name]));
    sync(&mount);
    assert_eq!(
        fs::read(mount.path("f")).unwrap(),
        b"changed server contents"
    );
    assert_eq!(
        remote.run("find . -maxdepth 1 -type f -printf '%f\\n'"),
        b"f\n"
    );
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}

#[test]
fn keeps_server_folder_when_a_new_local_folder_collides() {
    let server = server_or_skip!();
    let remote = server.scratch();
    let mount = Mount::start(&server, &remote, "dir-collision", &[]);
    fs::read_dir(&mount.dir).unwrap().count();
    remote.run("mkdir dir; printf server > dir/server");
    fs::create_dir_all(mount.path("dir/sub")).unwrap();
    fs::write(mount.path("dir/sub/local"), b"local").unwrap();
    sync(&mount);
    assert_eq!(
        remote.run("cat dir/server; cat 'dir (conflict '*')/sub/local'"),
        b"serverlocal"
    );
}

fn sync(mount: &Mount<'_>) {
    stdout(&mount.cli(&["sync", &mount.name]));
}

#[test]
fn creates_edits_moves_and_deletes() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("printf original > existing.txt");
    let mut mount = Mount::start(&server, &remote, "writes", &[]);
    assert_eq!(fs::read(mount.path("existing.txt")).unwrap(), b"original");
    fs::write(mount.path("existing.txt"), b"edited").unwrap();
    sync(&mount);
    assert_eq!(remote.run("cat existing.txt"), b"edited");
    fs::create_dir_all(mount.path("new/sub")).unwrap();
    fs::write(mount.path("new/sub/file.txt"), b"new contents").unwrap();
    fs::write(mount.path("empty"), b"").unwrap();
    sync(&mount);
    assert_eq!(
        remote.run("cat new/sub/file.txt; test ! -s empty"),
        b"new contents"
    );
    fs::rename(mount.path("new"), mount.path("moved")).unwrap();
    sync(&mount);
    assert_eq!(
        remote.run("test ! -e new; cat moved/sub/file.txt"),
        b"new contents"
    );
    fs::rename(mount.path("existing.txt"), mount.path("moved/renamed.txt")).unwrap();
    sync(&mount);
    fs::remove_file(mount.path("moved/renamed.txt")).unwrap();
    sync(&mount);
    fs::remove_dir_all(mount.path("moved")).unwrap();
    sync(&mount);
    remote.run("test ! -e moved; test ! -e existing.txt");
    assert!(stdout(&mount.cli(&["status", &mount.name])).contains("0 pending"));
    mount.unmount_clean();
}

#[test]
fn keeps_conflicting_versions_and_mapped_names() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("printf original > 'a:b'; printf original > conflict.txt");
    let mut mount = Mount::start(&server, &remote, "conflicts", &[]);
    fs::read(mount.path("conflict.txt")).unwrap();
    assert_eq!(fs::read(mount.path("a\u{f03a}b")).unwrap(), b"original");
    fs::write(mount.path("a\u{f03a}b"), b"mapped edit").unwrap();
    sync(&mount);
    assert_eq!(remote.run("cat 'a:b'"), b"mapped edit");
    fs::create_dir(mount.path("dest")).unwrap();
    sync(&mount);
    fs::rename(mount.path("a\u{f03a}b"), mount.path("dest/a\u{f03a}b")).unwrap();
    sync(&mount);
    assert_eq!(
        remote.run("cat 'dest/a:b'; test ! -e 'a:b'"),
        b"mapped edit"
    );
    mount.kill();
    fs::write(mount.path("conflict.txt"), b"local edit").unwrap();
    remote.run("printf 'changed on the server' > conflict.txt");
    let name = mount.name.clone();
    mount.spawn(&["mount", &name]);
    sync(&mount);
    assert_eq!(remote.run("cat conflict.txt"), b"changed on the server");
    assert_eq!(
        remote.run("cat 'conflict (conflict '*'.txt'"),
        b"local edit"
    );
    assert_eq!(
        fs::read(mount.path("conflict.txt")).unwrap(),
        b"changed on the server"
    );
}

#[test]
fn recovers_stopped_edits_and_protects_unmount() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("printf original > f");
    let mut mount = Mount::start(&server, &remote, "recover", &[]);
    fs::read(mount.path("f")).unwrap();
    mount.kill();
    fs::write(mount.path("f"), b"offline edit").unwrap();
    let out = mount.cli(&["unmount", &mount.name]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("unsynchronized"));
    let name = mount.name.clone();
    mount.spawn(&["mount", &name]);
    sync(&mount);
    assert_eq!(remote.run("cat f"), b"offline edit");
}

#[test]
fn readonly_never_uploads_and_symlink_targets_are_untouched() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("printf original > f; mkdir sub; ln -s f link; ln -s sub linked-dir");
    let mount = Mount::start(&server, &remote, "link-writes", &[]);
    fs::read_dir(&mount.dir).unwrap().count();
    assert!(fs::remove_file(mount.path("link")).is_err());
    assert!(fs::rename(mount.path("linked-dir"), mount.path("renamed")).is_err());
    remote.run("test -L link; test -L linked-dir; test \"$(cat f)\" = original");
    fs::write(mount.path("link"), b"retained locally").unwrap();
    assert!(!mount.cli(&["sync", &mount.name]).status.success());
    remote.run("test \"$(cat f)\" = original");
    let ro = Mount::start(&server, &remote, "ro-writes", &["--read-only"]);
    fs::read(ro.path("f")).unwrap();
    fs::write(ro.path("f"), b"kept locally").unwrap();
    assert!(!ro.cli(&["sync", &ro.name]).status.success());
    remote.run("test \"$(cat f)\" = original");
}

#[test]
fn uploads_large_files_and_editor_replacements() {
    let server = server_or_skip!();
    let remote = server.scratch();
    remote.run("printf original > f");
    let mount = Mount::start(&server, &remote, "replace", &[]);
    fs::read(mount.path("f")).unwrap();
    let bytes: Vec<_> = (0..2_000_003).map(|i| (i % 251) as u8).collect();
    fs::write(mount.path("large"), &bytes).unwrap();
    sync(&mount);
    assert_eq!(remote.run("cat large"), bytes);
    fs::write(mount.path("temp"), b"replacement").unwrap();
    // ReplaceFile-style editor saves also replace the Windows file identity.
    fs::remove_file(mount.path("f")).unwrap();
    fs::rename(mount.path("temp"), mount.path("f")).unwrap();
    sync(&mount);
    assert_eq!(remote.run("cat f"), b"replacement");
    fs::write(mount.path("saved-temp"), b"replacement after autosync").unwrap();
    sync(&mount);
    fs::remove_file(mount.path("f")).unwrap();
    fs::rename(mount.path("saved-temp"), mount.path("f")).unwrap();
    sync(&mount);
    assert_eq!(
        remote.run("cat f; test ! -e saved-temp"),
        b"replacement after autosync"
    );
    wait_for("automatic upload", Duration::from_secs(15), || {
        let out = mount.cli(&["status", &mount.name]);
        String::from_utf8_lossy(&out.stdout).contains("0 pending")
    });
}

#[test]
fn queues_offline_changes_and_replays_after_restart() {
    let server = server_or_skip!();
    let Some(relay) = Relay::start(&server) else {
        eprintln!("relay test needs a loopback SSH fixture");
        return;
    };
    let remote = server.scratch();
    remote.run("mkdir -p known/sub unseen; printf kept > known/sub/f; printf old > edit; printf rename > rename; printf delete > delete");
    let mut mount = Mount::start(&relay.server, &remote, "offline", &[]);
    fs::read(mount.path("known/sub/f")).unwrap();
    fs::read(mount.path("edit")).unwrap();
    fs::read(mount.path("rename")).unwrap();
    assert!(mount.path("unseen").is_dir());
    sync(&mount);
    relay.set_online(false);
    wait_for("disconnection", Duration::from_secs(15), || {
        stdout(&mount.cli(&["status", &mount.name])).contains("disconnected")
    });
    fs::write(mount.path("edit"), b"offline edited").unwrap();
    common::attrib(&["-P", "+U"], &mount.path("edit"));
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        common::is_local(&mount.path("edit")),
        "pending edits must not be dehydrated"
    );
    fs::write(mount.path("created"), b"offline created").unwrap();
    fs::rename(mount.path("rename"), mount.path("renamed")).unwrap();
    fs::remove_file(mount.path("delete")).unwrap();
    fs::remove_dir_all(mount.path("known")).unwrap();
    assert!(fs::remove_dir(mount.path("unseen")).is_err());
    assert!(!mount.cli(&["sync", &mount.name]).status.success());
    mount.kill();
    relay.set_online(true);
    let name = mount.name.clone();
    mount.spawn(&["mount", &name]);
    sync(&mount);
    assert_eq!(remote.run("cat edit; cat created; test -f renamed; test ! -e rename; test ! -e delete; test ! -e known; test -d unseen"),b"offline editedoffline created");
}

#[test]
fn preserves_remote_changes_against_offline_delete_and_rename() {
    let server = server_or_skip!();
    let Some(relay) = Relay::start(&server) else {
        return;
    };
    let remote = server.scratch();
    remote.run("printf original > delete; printf original > rename");
    let mount = Mount::start(&relay.server, &remote, "struct-conflicts", &[]);
    fs::read(mount.path("delete")).unwrap();
    fs::read(mount.path("rename")).unwrap();
    sync(&mount);
    relay.set_online(false);
    wait_for("disconnection", Duration::from_secs(15), || {
        stdout(&mount.cli(&["status", &mount.name])).contains("disconnected")
    });
    fs::remove_file(mount.path("delete")).unwrap();
    fs::rename(mount.path("rename"), mount.path("moved")).unwrap();
    remote.run("printf changed-delete > delete; printf changed-rename > rename");
    relay.set_online(true);
    wait_for("reconnection", Duration::from_secs(30), || {
        stdout(&mount.cli(&["status", &mount.name])).contains(", connected,")
    });
    sync(&mount);
    assert_eq!(
        remote.run("cat delete; cat rename; cat 'moved (conflict '*')'"),
        b"changed-deletechanged-renameoriginal"
    );
    assert_eq!(fs::read(mount.path("delete")).unwrap(), b"changed-delete");
}
