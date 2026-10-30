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

## Known issues

- **"Free up space" / "Always keep on this device" missing.** Restart Explorer (Task Manager →
  Windows Explorer → Restart) after the first mount; it caches sync root registrations.
- **No thumbnails until a file has been opened once**, because Explorer does not download
  files to draw them.
- **Folder sizes in Properties count only folders already opened.**
- **Symlinks, and names Windows cannot hold** (`a:b`, `CON`, trailing dots, names differing only
  in case), are not shown yet.

- **Host-key confirmation input is hidden.** When ssh asks "Are you sure you want to continue
  connecting (yes/no/[fingerprint])?" for a new host, what you type is not echoed. Typing `yes`
  still works. Plain `ssh` echoes it, so this comes from how lazy-sshfs starts `ssh.exe` (its
  stdin and stdout are pipes carrying SFTP), not from OpenSSH itself.
