# Findings

## From a mock Cloud Files spike

Measured on Win11 26300 with examples/m0_spike.rs (fake in-memory provider), cloud-filter pinned to git rev 971c5bb:

- Unpackaged, non-elevated StorageProviderSyncRootManager.Register works; Explorer enumerates the root ~0.5s after connect.
- "Free up space" (attrib +U) only flips the pin state: the provider must dehydrate itself on Unpinned (CfUpdatePlaceholder DEHYDRATE). Pinned → provider must hydrate. AUTO_DEHYDRATION_ALLOWED modifier exists for Storage Sense.
- Without Session::block_implicit_hydration(), closing the provider's own write handle (after dehydrate) triggers an AV scan that re-hydrates the whole file attributed to the provider. Always connect with block_implicit_hydration.
- Plain opens of a large dehydrated file by other apps (PowerShell OpenRead) block ~12s and FETCH_DATA asks for the entire file, under both Partial and Progressive policy. Docs: PARTIAL "not currently supported"; AV scanning via memory-mapped section forces full sync hydration. Suspected Defender (real-time on); not yet confirmed with an exclusion.
- Unregistering with placeholders present corrupts the folder (hydrated files become plain files with stale U/P attrs, dehydrated ones become broken O stubs or vanish). Unregister must wipe the folder; never re-register in place to change policy.
- Provider not running: hydrated files readable; unhydrated → "The cloud file provider exited unexpectedly"; unpopulated dirs look empty. Registration survives a crash and is reusable.
- Built-in "Free up space"/"Always keep on this device" menu items only appeared after an Explorer restart (Explorer caches registrations; we had re-registered several times). Nav pane showed immediately.
- Explorer thumbnails and the preview pane do NOT hydrate placeholders (no thumbnail until opened once); folder Properties does not trigger population (sizes under-count).
- The state watcher delivers the same pin change 2-3 times; concurrent dehydrates then fail with 0x80070322 (in use). Dedupe/serialize pin handling per path.

## Thumbnail handlers

Measured on Win11 26300 with examples/thumbs_spike.rs and the M0 provider, unelevated:

- Windows documents the thumbnail handler only for packaged apps (`desktop3:ThumbnailProviderHandler`). Unpackaged, `ThumbnailProvider = {CLSID}` under `HKLM\...\Explorer\SyncRootManager\<id>` works: the user owns that key, so no elevation is needed, and it goes away with the root's registration. The class can be per-user (HKCU) and an out-of-process `LocalServer32`, with `IInitializeWithItem`. Explorer picks up a new value without a restart.
- Explorer asks the handler about every placeholder in the root, hydrated or not, whatever its type (`.txt` and `.exe` too). Not folders, and not plain non-placeholder files in the root. So a handler has to serve hydrated files too, or video and photo thumbnails regress.
- Binding the shell's thumbnail handler to a placeholder comes back to our handler, so hydrated files are passed to the type's handler directly: `AssocQueryString(ASSOCSTR_SHELLEXTENSION)` then `CoCreateInstance`. Photos take `IInitializeWithStream`, MP4 only `IInitializeWithItem`. Most types have none.
- A failed extraction falls back to the type's icon and isn't cached: every request reaches the handler until one succeeds. Plain `E_FAIL` is enough.
- `FILE_FLAG_OPEN_NO_RECALL` does not stop hydration: a read through such a handle fetched the whole file. CreateFile alone didn't fetch in that test, but AV can on open (see above), so don't open a dehydrated file for data at all; `GetFileAttributesW` doesn't open it.
- A running COM server locks its exe, so `cargo build` fails with LNK1104 until it exits. Hence the helper's short idle exit.
- Requests arrive concurrently, from several threads. WIC combines a flip with a rotation by flipping first, so EXIF 5 and 7 are not what the obvious pairing suggests.

## Findings during development

- Unregistering a root that is still connected fails with 0x8007017C (ERROR_CLOUD_FILE_INVALID_REQUEST) and leaves it intact. `attrib +P` on a folder does not mark its children, so the provider hydrates a pinned folder's tree itself. SyncRootId::to_components panics on OneDrive's id (extra `!`); parse ids manually. wmic is absent on this machine; use Get-CimInstance.
- The in-sync flag is not a reliable "edited locally" signal: an append from Git Bash leaves in_sync=true (PowerShell clears it), but modified_data_size() > 0 in both cases. Unlisted placeholder dirs report state PARTIAL. examples/inspect.rs prints a placeholder's flags.
- Sync roots whose folder is under AppData (incl. %TEMP%) register and work, but GetCurrentSyncRoots and GetSyncRootInformationForId never report them; Unregister(id) still removes them. mount now refuses AppData folders, and unmount always unregisters by id.
- Opening a path inside an unpopulated dir populates that dir first; exists() on children inside fetch_placeholders doesn't deadlock. 5000 placeholders ≈ 0.8s in one transfer. Delete/rename denial surfaces as "Permission denied".

## Host-key confirmation echo

Traced against the installed `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2` and the
Windows OpenSSH 9.5 source. Foreground `ssh_command` in `src/transport.rs` pipes
stdin and stdout for SFTP while the child remains attached to the user's console.

- Host-key confirmation calls `read_passphrase` with `RP_ECHO` in
  [sshconnect.c](https://github.com/PowerShell/openssh-portable/blob/v9.5.0.0/sshconnect.c#L568-L590),
  which becomes `RPP_ECHO_ON` in
  [readpass.c](https://github.com/PowerShell/openssh-portable/blob/v9.5.0.0/readpass.c#L162).
- The Windows implementation in
  [win32compat/misc.c](https://github.com/PowerShell/openssh-portable/blob/v9.5.0.0/contrib/win32/win32compat/misc.c#L1137-L1208)
  displays the prompt with `_cputws` and reads keys with `_getwch`, both using the
  console directly. It manually echoes characters and backspaces with `wprintf_s`,
  which writes to stdout. Redirecting stdout therefore hides the echo, even when
  stdin is the console. Password and passphrase prompts omit the echo flag.

A local probe of those CRT calls in an isolated hidden console produced the
following results after entering `yes` and flushing stdout:

| stdin | stdout | Echo requested | Console | Captured stdout |
| --- | --- | --- | --- | --- |
| Pipe | Pipe | Yes | `probe?` | `yes` |
| Pipe | Console | Yes | `probe? yes` | — |
| Console | Pipe | Yes | `probe?` | `yes` |
| Pipe | Pipe | No | `probe?` | Empty |

This verifies the output routing independently of SSH authentication. The probe
does not establish when the installed SSH client flushes those bytes into the
SFTP stream; a handshake failure from echoed input has not been reproduced.

Foreground sessions now use the executable's built-in console askpass handler.
OpenSSH launches it on a separate response pipe; it reads `CONIN$` and writes the
prompt and confirmation echo to `CONOUT$`. Only the answer goes to the askpass
pipe, so SFTP's stdin/stdout remain binary streams. Known host-key questions and
their retry prompts show input; other prompts keep it hidden. Reading input
records leaves the console mode and normal Ctrl+C processing intact. Background
sessions retain BatchMode and never install the handler. An existing `SSH_ASKPASS`
program or an explicit `SSH_ASKPASS_REQUIRE=never` is respected.

Verified with the installed Windows OpenSSH client against an ephemeral loopback
handshake: answering `no` was visible, host-key verification failed as requested,
and command stdout remained empty. No host key was saved and no authentication
was attempted. The automated console/SFTP fixture in `tests/askpass.rs` also
verifies acceptance, fingerprint input, retries, secret input, and cancellation.
