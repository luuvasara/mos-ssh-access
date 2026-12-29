# SSH Access for MOS

SSH keys for a [MOS](https://github.com/mos-nas/mos-releases) NAS server: add the public keys that may log in as root
(`authorized_keys`), and switch off SSH login with the password (`PasswordAuthentication no`) without locking yourself out.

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

- It can be turned off only when a key without restrictions is there, on the boot stick, and the SSH server's own
  settings would accept it.
- The plugin writes its own file, `/etc/ssh/sshd_config.d/00-mos-ssh-access.conf`, has `sshd` test the whole
  configuration and reloads. If anything fails, the old file comes back. Open sessions stay.
- At every start it checks again. If no key can log in any more, the password is left on and you are told.
- The web terminal of MOS works without SSH.
- Or delete `config/ssh/password-login-off` on the boot stick and restart.

## The first seconds after a restart

MOS starts the SSH server before it installs plugins. While the password is switched off, the plugin therefore keeps a
small script in `/boot/optional/scripts/boot.sh`, which runs before both. It closes the password only if
`authorized_keys` holds a key without restrictions (Ed25519, ECDSA, a security key, or RSA of at least 2048 bits). If you have your own `boot.sh`, the plugin does
not touch it: the page shows the lines to add, and until then the password is accepted until plugins have loaded.

## Uninstall

Login with the password is allowed again. The keys stay.

## Install

From the MOS hub repository `https://github.com/luuvasara/mos-templates`. Nothing changes until you add a key or turn the
switch.

## Develop

`./test.sh` runs every test in containers, with a real `sshd` and `ssh`; the part with a FAT file system needs a
privileged container. `./build.sh` makes the packages.

## Licence

GPL-2.0, see [LICENSE](LICENSE).
