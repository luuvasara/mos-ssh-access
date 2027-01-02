<img src="images/ssh-access.png" alt="SSH Access icon" width="96" align="right">

# SSH Access for MOS

SSH keys for a [MOS](https://github.com/mos-nas/mos-releases) NAS server: add the public keys that may log in as root
(`authorized_keys`), and switch off SSH login with the password (`PasswordAuthentication no`) without locking yourself out.

## Why this plugin

MOS 0.6.4 allows root to sign in over SSH with the password, and no page adds a key: you put a file on the stick by hand. A key cannot be guessed the way a password can. But switching the password off by hand, with one mistake in the key, locks you out of your own server. This plugin was made so that the switch works only after the SSH server itself has said that a key gets in.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screenshot-1-dark.png">
  <img src="images/screenshot-1.png" alt="SSH Access page: whether password login is on, and the keys that may log in with their comment and fingerprint">
</picture>

*See which keys can log in, and switch password login off without locking yourself out.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screenshot-2-dark.png">
  <img src="images/screenshot-2.png" alt="The server host key fingerprints to compare when connecting for the first time">
</picture>

*The host fingerprints are shown, so the first connection can be checked.*

MOS itself switches the SSH server on and off. This plugin does not copy that switch and does not add accounts: only
`root` logs in by SSH.

## What it does

- Lists the keys that can log in: type, comment, short fingerprint, when and by whom they were added. The name is the
  one the page sends; the server does not check it.
- Adds a pasted public key after checking it with `ssh-keygen`. Refused: private keys pasted by mistake (the page drops them
  before anything is sent), DSA, RSA under 2048 bits, duplicates, and keys with restrictions such as `command=` unless you keep them
  on purpose.
- Removes a key. Lines you put into the file by hand stay as they are.
- Shows the server's host key fingerprints, to compare at the first connection.
- One switch: **Allow login with the password**.

## The switch, and why you cannot lock yourself out easily

- It can be turned off only when a key without restrictions is there, on the boot stick, and the **running SSH server
  itself says it would take it**. The plugin offers the public half to the server over the server's own loopback
  address; the server answers before any private key is needed, and nobody is logged in. So its own rules apply:
  `RequiredRSASize`, `PubkeyAcceptedAlgorithms`, `RevokedKeys`, which files it reads and whether their permissions are
  safe. No answer, or SSH switched off, counts as no.
- A key written on several lines counts by the first line the server reads for it, in the order of
  `AuthorizedKeysFile`: restrictions there, and it does not count.
- While the password is off, a key is not removed if it may be the last way in: no other key is sure to log in, and this
  one is taken by the server or has restrictions.
- It is refused when a question from the server itself cannot speak for everybody: a `Match` block that sets how
  clients log in (the page names file and line), `AllowUsers` or `DenyUsers` with an `@address`, or an
  `AuthenticationMethods` that asks for more than a key. So do `AuthorizedKeysCommand` (a program may give the same
  key with restrictions) and an `Include` or key file named in a way the plugin cannot follow, ex. with `~` or `[ ]`.
- The plugin writes its own file, `/etc/ssh/sshd_config.d/00-mos-ssh-access.conf`, has `sshd` test the whole
  configuration, reloads and asks the new server. If anything fails, the old file comes back. The server is not told to
  reload a configuration it rejects, which would stop it from listening. Open sessions stay.
- At every start it asks again. If no key gets in any more, the password is left on and you are told.
- With SSH switched off the server cannot be asked. The password then stays off for when SSH is switched on again, if
  the key files are exactly as they were when the server last accepted a key from them and one without restrictions is
  still there; the next start with SSH on asks again. Otherwise the password is left on and you are told. Changes made
  to the SSH configuration while SSH was off (ex. `RequiredRSASize`) are only seen at that next start: until then the
  plugin's page says so, and it can allow the password again.
- The web terminal of MOS works without SSH.
- Or delete `config/ssh/password-login-off` on the boot stick and restart.

What the question cannot know: whether you hold the private key, and whether your computer offers it. Log in with the
key once before you switch the password off. A firewall between you and the server is not seen either.

## The first seconds after a restart

MOS starts the SSH server before it installs plugins. While the password is switched off, the plugin therefore keeps a
small script in `/boot/optional/scripts/boot.sh`, which runs before both. No server can be asked at that time, so it
closes the password only while the key files (`authorized_keys`, `authorized_keys2`) are exactly as they were when the
server last accepted a key from them. If you change them by hand, the password is accepted after the next restart until
plugins have loaded. If you have your own `boot.sh`, the plugin does not touch it: the page shows the lines to add, and
until then the password is accepted until plugins have loaded.

## Uninstall

Login with the password is allowed again. The keys stay. If another file of the SSH configuration is broken at that
moment, the running server cannot be changed: it keeps running as it was, and you are told to restart the server.

## Install

From the MOS hub repository `https://github.com/luuvasara/mos-templates`. Nothing changes until you add a key or turn the
switch.

## Develop

`./test.sh` runs every test in containers, with a real `sshd` and `ssh`; the part with a FAT file system needs a
privileged container. `./build.sh` makes the packages.

## Licence

GPL-2.0, see [LICENSE](LICENSE).
