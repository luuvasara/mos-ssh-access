# Changelog

## 2026.1229.1

- Lists, adds and removes the SSH keys of root, with a check of every pasted key.
- A switch for SSH login with the password, only with a key that can log in; kept over restarts, also in the time before
  plugins load.
- Which key counts as a way in is asked of the running SSH server, so its own rules apply: key sizes, algorithms,
  revoked keys, file permissions. A Match block or a rule by address that could treat others differently refuses the switch.
- Shows the host key fingerprints and the last changes.
