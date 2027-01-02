# Changelog

## 2027.102.1

- SSH switched off while login with the password is off: a start of the server or an update of the plugin no longer
  allows the password for the day SSH is switched on again, as long as the key files are as the SSH server last accepted
  a key from them. Adding a key, or trying to remove one, while SSH is off keeps this.

## 2027.101.1

- The source no longer ships an unused empty settings file.
- The package takes its homepage, author and support link from the hub entry.

## 2026.1231.2

- Words in tinted boxes are written in the text colour, so that they can be read in the light theme too (orange on light orange was 2.1:1). The tint and the icon keep the colour.
- The Plugins page shows a picture for the plugin instead of a one-colour symbol.

## 2026.1229.1

- Lists, adds and removes the SSH keys of root, with a check of every pasted key.
- A switch for SSH login with the password, only with a key that can log in; kept over restarts, also in the time before
  plugins load.
- Which key counts as a way in is asked of the running SSH server, so its own rules apply: key sizes, algorithms,
  revoked keys, file permissions. A Match block, a rule by address or a program that gives keys refuses the switch.
- Shows the host key fingerprints and the last changes.
