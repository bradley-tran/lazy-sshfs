# Lazy SSHFS

Access files & directories on any ssh server directly in Windows Explorer using Windows Cloud Files API.

Windows 11 only. New mounts upload local changes automatically. Writable mounts require an
SFTP server advertising `posix-rename@openssh.com` version 1 (including OpenSSH).

## Usage

```
lazy-sshfs mount myserver:/srv/data    # until Ctrl+C; appears in Explorer's navigation pane
lazy-sshfs mount myserver              # later: mounts the saved mount again
lazy-sshfs refresh myserver            # pick up server changes (while it runs)
lazy-sshfs status myserver             # mode, connection, pending changes and errors
lazy-sshfs sync myserver               # rescan and wait for pending uploads
lazy-sshfs stop myserver               # stop the provider; keep cached files and queued changes
lazy-sshfs mount myserver --read-only  # disable remote writes, saved for next time
lazy-sshfs mount myserver --write      # enable writes on an existing mount
lazy-sshfs list                        # mounts, and whether they are running
lazy-sshfs unmount myserver            # removes the mount and deletes its local folder
```

Run `lazy-sshfs` without arguments (or `lazy-sshfs tray`) to open the Windows tray manager.
Its menu lists saved mounts and offers Start/Stop, Status, Open folder, Refresh, Sync, and
View log. Mounts start only when selected. **Exit tray leaves running mounts active**;
reopen the manager to control them again. Only one manager runs per state directory.

Create and edit mounts through the CLI first. Tray starts run without a console and require
an accepted host key and a usable SSH key or agent. If a start fails, the error dialog points
to the mount log; connect from a terminal to complete authentication or host-key setup.
Foreground `mount` still supports interactive SSH prompts. Double-clicking this console
executable may briefly flash a console before the tray appears.

`stop` also works on terminal-started mounts and follows the same cleanup as Ctrl+C. It does
not wait for pending uploads or remove the mount. If shutdown exceeds 30 seconds it reports
a timeout and leaves the provider to finish; it never force-kills it. Providers started by
an older version need Ctrl+C once before they can use this control.

`myserver` can be anything `ssh` accepts, including `~/.ssh/config` aliases and `user@host`.
The mount goes to `%USERPROFILE%\LazySSHFS\<name>`; `--name` and `--dir` override that. The
folder can't be inside AppData (`%TEMP%` included): Windows hides sync roots there.
`ls`, `stat` and `cat` work on a remote path directly, without mounting.

With an explicit username, the default name is `user@host`, so different accounts on the
same host can run in separate terminals:

```
lazy-sshfs mount alice@server:/data  # name: alice@server; folder: LazySSHFS\alice@server
lazy-sshfs mount bob@server:/data    # name: bob@server; folder: LazySSHFS\bob@server
lazy-sshfs mount alice@server       # later: resume its saved path and options
lazy-sshfs status bob@server
```

Without an explicit username, the default name remains the hostname or SSH alias. Accounts
selected through SSH configuration or `-o User=...` need distinct aliases or `--name` values.
Ports and remote paths do not affect the default name; use `--name` for multiple mounts of
the same account. Names that differ only in case cannot coexist on Windows.

Existing mounts keep their names and folders. Repeating the exact remote of an old
hostname-named mount reuses it, unless an account-qualified mount already exists. Its saved
name still resumes it as before. No cached files or queued edits are moved during upgrade.

A mount is saved with its options (`-p`, `-o`, `--ssh`, `--dir`, `--refresh-every`, write mode) in
`%LOCALAPPDATA%\lazy-sshfs\mounts.toml`, so its name is enough next time; options given again
replace the saved ones. Each mount logs to `%LOCALAPPDATA%\lazy-sshfs\logs\<name>.log`. Only
one copy of a mount runs at a time.

`refresh` re-lists the folders already opened and adds, updates and removes files to match
the server; `--refresh-every <SECS>` does it on a timer. Folders never opened are not
touched, and files you changed locally are kept, not overwritten.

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

## Thumbnails

Images that are only on the server still get thumbnails in Explorer, without being downloaded
to the mount: they stay online-only and "Free up space" stays freed up. Any format Windows has
a decoder for works, including those added by extensions from the Microsoft Store.

- A thumbnail reads as little as it can. A camera JPEG with an embedded preview at least as big
  as the thumbnail costs little more than its header. Otherwise the whole image is read, up to
  64 MiB. Larger files use their embedded preview, however small, or show the icon.
- The mount has to be running and connected. Otherwise files not yet downloaded show their icon,
  and thumbnails appear once it's back. Downloaded files always have thumbnails.
- At most three are read at once per mount, so browsing a folder of photos doesn't hold up opening
  a file. Each gets 20 seconds.
- A thumbnail Explorer has cached stays until the file's date changes. To clear them all, use
  Disk Cleanup → Thumbnails.

`lazy-sshfs-thumbs.exe` does the decoding and has to stay next to `lazy-sshfs.exe`. COM starts it
when Explorer needs it, and it exits after 10 idle seconds. It is registered for your user when a
mount starts, so existing mounts get thumbnails the next time they start. Its log is
`%LOCALAPPDATA%\lazy-sshfs\logs\thumbnails.log`.

## Writes and recovery

- Edit, create, rename, move within the mount, and delete files and folders normally. Changes
  upload after roughly one second of inactivity, once a stable snapshot can be taken. A
  successful application save is a local save; `sync <name>` waits for server confirmation.
- Mounts saved by an older version stay read-only until you remount with `--write`. In
  read-only mode local edits are retained, and remote deletes and renames are refused.
- Uploads use a temporary file beside the destination and atomic replacement. Existing Unix
  file permissions are preserved; new entries use the server's defaults. Whole files are
  uploaded; permissions editing, hard-link preservation, and extended attributes are not
  supported. Moves outside the mount are refused; copy files across the boundary instead.
- While SSH is disconnected, downloaded files can be edited and local changes queue. Deletes
  and renames also queue while the provider is running. Offline folder deletion requires a
  complete subtree inventory previously obtained online. Untouched remote folders stay lazy.
- If the server changed too, it keeps its version and the local edit uploads as
  `name (conflict <UTC timestamp>-<operation-id>).ext`. Conflicting deletes are cancelled;
  conflicting renames retain local contents under a conflict name. There is no automatic merge.
- Symlinks and paths through symlinked folders never receive remote writes, including deletes
  and renames. Any local edits through them remain local and appear as synchronization errors.
- Pending content is protected from refresh and "Free up space". Failed uploads retain their
  snapshots and retry; `status` reports errors. Other independent files can continue syncing.
- The durable catalog, operation journal, and staged snapshots live under
  `%LOCALAPPDATA%\lazy-sshfs\writeback\<name>` (or `LAZY_SSHFS_STATE_DIR`). Keep that state and
  the mount folder together when recovering a stopped mount. Restart it by name, resolve
  reported errors, then run `sync`. Do not delete its journal to clear an error.
- `unmount` refuses unsynchronized content or operations, including edits made while stopped.
  `unmount <name> --discard-local` explicitly discards those changes and removes the local
  folder and journal. Ctrl+C merely stops the provider and retains queued work.

Conflict checks use file type, size, modification time, permissions, and a content hash when
available from a complete download. SFTP v3 has no conditional replacement transaction:
same-size changes within the server's timestamp resolution can be missed when no hash is
available, and another writer can race the final check. Remote `fsync` is used when advertised;
servers without it provide their normal acknowledged-write durability.

## Known issues

- **"Free up space" / "Always keep on this device" missing.** Restart Explorer (Task Manager →
  Windows Explorer → Restart) after the first mount; it caches sync root registrations.
- **Video, PDF and other non-image files show their icon until opened once.** Images have
  thumbnails while online-only; see [Thumbnails](#thumbnails).
- **Folder sizes in Properties count only folders already opened.**
- **A file changed on the server fails to open once.** The first open notices the change and
  fails; the placeholder is then updated, and opening it again gets the new version.
- **Server changes show up only after a refresh.** Until `refresh` (or `--refresh-every`),
  files already downloaded keep their old content and opened folders don't show new files.
- **A pending upload is waiting for a file to close.** Close the writing application and run
  `sync`; `status` shows any remaining error. Read-only mounts intentionally retain local edits.

- **Host-key confirmation input is hidden.** When ssh asks "Are you sure you want to continue
  connecting (yes/no/[fingerprint])?" for a new host, what you type is not echoed. Typing `yes`
  still works. Plain `ssh` echoes it, so this comes from how lazy-sshfs starts `ssh.exe` (its
  stdin and stdout are pipes carrying SFTP), not from OpenSSH itself.
