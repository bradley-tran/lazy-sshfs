# Integration tests

`tests/cli.rs` and `tests/mount.rs` run the real `lazy-sshfs.exe` against an SSH server and
check the results through the file system, as any Windows app would see them. Without a
server configured they skip (and pass), so plain `cargo test` always works.

Each test makes its own folder on the server under `/tmp` and deletes it afterwards. Mounts go
to `%USERPROFILE%\lazy-sshfs-tests\` (Windows hides sync roots inside AppData), are unmounted
when the test ends, and fail the test if they leave a sync root registered. Saved mounts and
logs go to a temporary state folder (`LAZY_SSHFS_STATE_DIR`), not your real one.

## Running

```powershell
$env:LAZY_SSHFS_TEST_REMOTE  = "me@127.0.0.1"     # required
$env:LAZY_SSHFS_TEST_PORT    = "2222"             # optional
$env:LAZY_SSHFS_TEST_OPTIONS = "UserKnownHostsFile=C:\path\known_hosts"  # optional, ;-separated
cargo test
```

Login must work without prompts (a key without a passphrase, or an agent), and the server
needs bash and coreutils. The tests open many connections at once; they retry when sshd turns
some away (`MaxStartups`).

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
