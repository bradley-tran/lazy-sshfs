# Lazy SSHFS

Access files & directory on any ssh server directly in Windows Explorer using Windows Cloud Files API

Windows 11 only. Mounts are read-only for now.

## Usage

```
lazy-sshfs mount myserver:/srv/data    # until Ctrl+C; appears in Explorer's navigation pane
lazy-sshfs list                        # registered mounts
lazy-sshfs unmount myserver            # removes the mount and deletes its local folder
```

`myserver` can be anything `ssh` accepts, including `~/.ssh/config` aliases and `user@host`.
The mount goes to `%USERPROFILE%\LazySSHFS\<name>`; `--name` and `--dir` override that.
`ls`, `stat` and `cat` work on a remote path directly, without mounting.

- Folders are listed when first opened and files are downloaded when first read. Right-click
  offers "Free up space" and "Always keep on this device".
- After Ctrl+C, everything already opened stays available; anything else shows an error until
  you mount again.
- Opening a large file downloads all of it before the app can read it (antivirus scans it on
  open), with Explorer's progress shown meanwhile.
- Symlinks show as the file or folder they point to. Broken links, sockets and FIFOs are left
  out.
- Names Windows cannot hold are shown with look-alike characters, as in Cygwin and WSL: `a:b`
  appears as `a?b` with a private-use `?`, `CON` as `CO?`. Names that differ only in case get
  numbered: `README`, `Readme (2)`, `readme (3)`.
- If the SSH connection drops, the mount reconnects by itself; meanwhile, files not yet
  downloaded fail to open.

## Known issues

- **"Free up space" / "Always keep on this device" missing.** Restart Explorer (Task Manager →
  Windows Explorer → Restart) after the first mount; it caches sync root registrations.
- **No thumbnails until a file has been opened once**, because Explorer does not download
  files to draw them.
- **Folder sizes in Properties count only folders already opened.**
- **A file changed on the server fails to open once.** The first open notices the change and
  fails; the placeholder is then updated, and opening it again gets the new version.
- **Files already downloaded keep their old content** when they change on the server, and
  folders already opened don't show files added later. "Free up space" on a file makes its
  next open fetch the current version.

- **Host-key confirmation input is hidden.** When ssh asks "Are you sure you want to continue
  connecting (yes/no/[fingerprint])?" for a new host, what you type is not echoed. Typing `yes`
  still works. Plain `ssh` echoes it, so this comes from how lazy-sshfs starts `ssh.exe` (its
  stdin and stdout are pipes carrying SFTP), not from OpenSSH itself.
