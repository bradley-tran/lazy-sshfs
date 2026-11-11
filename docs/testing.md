# Integration tests

`tests/cli.rs`, `tests/mount.rs`, `tests/thumbnails.rs`, and `tests/writeback.rs` run the real `lazy-sshfs.exe` against an SSH server and
check the results through the file system, as any Windows app would see them. Without a
server configured they skip (and pass), so plain `cargo test` always works.

Each test makes its own folder on the server under `/tmp` and deletes it afterwards. Mounts go
to `%USERPROFILE%\lazy-sshfs-tests\` (Windows hides sync roots inside AppData), are unmounted
when the test ends, and fail the test if they leave a sync root registered. Saved mounts and
logs go to a temporary state folder (`LAZY_SSHFS_STATE_DIR`), not your real one.

## Running

```powershell
$env:LAZY_SSHFS_TEST_REMOTE  = "me@127.0.0.1"     # required
$env:LAZY_SSHFS_TEST_REMOTE_2 = "other@127.0.0.1" # optional second account, same host
$env:LAZY_SSHFS_TEST_PORT    = "2222"             # optional
$env:LAZY_SSHFS_TEST_OPTIONS = "UserKnownHostsFile=C:\path\known_hosts"  # optional, ;-separated
cargo test
```

Login must work without prompts (a key without a passphrase, or an agent), and the server
needs bash and coreutils. The tests open many connections at once; they retry when sshd turns
some away (`MaxStartups`).

The optional second account uses the same port and SSH options and must also log in without
prompts. Its test mounts both accounts without `--name` in one state directory and checks
independent registrations, logs, locks, journals, management commands, restart, and unmount.
Use ordinary usernames and a hostname, SSH alias, or bracketed IPv6 address. The test refuses
to use a default name already registered on this Windows account. Without the second fixture,
the primary server still exercises shared-state isolation with explicit account-shaped names.

Writable-mount tests cover automatic upload after close, complete snapshots while a newer
edit is made during upload, editor replacements, mapped names, conflict copies, symlink
protection, and recovery after stopping the provider. Loopback SSH fixtures also run outage
tests through a test-owned TCP relay: it cuts SSH without stopping the server, verifies
offline edit/rename/delete queues, then reconnects or restarts the mount. Non-loopback fixtures
skip those relay tests. Use an OpenSSH server for writable tests.

Unit tests exercise packet limits, pipelined write failures, close failures, unavailable
atomic replacement, lost commit replies, legacy mount modes, and SQLite transaction recovery.
`cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` are also checked.

`tests/askpass.rs` runs in its own hidden console, without an SSH server or access
to the user's SSH state. A subprocess fixture invokes the same askpass contract as
OpenSSH, then serves an SFTP `stat` response. It checks visible host-key answers,
retries, fingerprint acceptance, hidden Unicode passwords and key passphrases,
backspace, rejection, cancellation, unchanged console modes, executable paths with
spaces, a configured external askpass program, and failure without a console.

`tests/thumbnails.rs` asks for thumbnails through the shell API Explorer uses and checks their
colours, that files stay dehydrated, renamed and mapped names, local edits, bad and huge files,
and a stopped mount. Unit tests in the helper cover EXIF orientation, previews, and how little of
a file gets read. Mounts share one per-user COM class, so after running the tests it may point at
`target\debug` until a mount starts or the last one is unmounted. Rebuilding within 10 seconds of a
thumbnail can fail with LNK1104, while the helper is still running.

For a visual check, open a mount's folder of photos at large icons, including a phone's portrait
shot (orientation) and a transparent PNG. No console should flash, files should keep their cloud
badge, and opening a file while thumbnails load should stay quick. To retest, clear the cache with
Disk Cleanup → Thumbnails.

`tests/tray.rs` checks default desktop launch, per-state-directory singleton isolation,
native window cleanup, icon recovery after a simulated taskbar recreation, and failed
background starts without an SSH fixture. It briefly creates test-owned tray icons and
requires an interactive Windows desktop with Explorer running.
The native check verifies DPI awareness and popup alignment with the actual tray icon for
both right-click and keyboard activation, including on a scaled display. With the SSH fixture it
also checks two background mounts, unchanged saved configuration, refresh/sync, continued
file access after tray exit and reopening, concurrent sync clients, and graceful Stop with
an open writer followed by restart and upload recovery. All state and mounts remain isolated.

For a visual smoke check, open the tray menu with the mouse and keyboard, inspect status,
start/stop a saved mount, open its folder and log, and exit/reopen the tray while reading
files. Restart Explorer to verify automatic icon recovery. Verify that tray starts and SSH
reconnects have no console windows, and that foreground mounts still accept SSH prompts.

## A local server in WSL

Any Linux distro under WSL works. As root in the distro:

```sh
apt-get install -y openssh-server
printf 'Port 2222\nListenAddress 127.0.0.1\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n' \
    > /etc/ssh/sshd_config.d/lazy-sshfs-test.conf
# Socket activation would keep listening on 0.0.0.0:22 and ignore the settings above.
systemctl disable --now ssh.socket
systemctl enable --now ssh.service
```

Then, as your user in the distro, append your Windows public key (`%USERPROFILE%\.ssh\*.pub`)
to `~/.ssh/authorized_keys`, and connect once from Windows to accept the host key:

```powershell
ssh -p 2222 me@127.0.0.1 true
```

WSL stops an idle distro after a few seconds, even with SSH connections forwarded into it.
Keep it running while the tests run, from another terminal:

```powershell
wsl -d Ubuntu-22.04 -- sleep infinity
```
