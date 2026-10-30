# Lazy SSHFS

Access files & directory on any ssh server directly in Windows Explorer using Windows Cloud Files API

## Known issues

- **Host-key confirmation input is hidden.** When ssh asks "Are you sure you want to continue
  connecting (yes/no/[fingerprint])?" for a new host, what you type is not echoed. Typing `yes`
  still works. Plain `ssh` echoes it, so this comes from how lazy-sshfs starts `ssh.exe` (its
  stdin and stdout are pipes carrying SFTP), not from OpenSSH itself.
