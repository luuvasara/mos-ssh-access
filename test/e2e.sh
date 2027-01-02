#!/bin/sh
# Real sshd, real ssh, the program at its real place. ONLY in a throwaway
# container (test.sh): it changes root's password and SSH configuration.
#   FAT=1      /boot is a FAT file system mounted as MOS mounts its stick (privileged)
#   MOSFILES=d take sshd_config and init.d/ssh from d (MOS's own, not copied here)
set -eu
[ -f /.dockerenv ] || { echo "only in a throwaway container" >&2; exit 2; }
P=/usr/bin/plugins/mos-ssh-access
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "PASS $*"; }
ko() { fail=$((fail + 1)); echo "FAIL $*"; [ ! -s /root/ssh.err ] || sed 's/^/  last ssh error: /' /root/ssh.err; }
check() { what=$1; shift; if "$@"; then ok "$what"; else ko "$what"; fi; }
not() { ! "$@"; }

fatopts=rw,flush,noatime,nodiratime,dmask=77,fmask=177,shortname=mixed
mkdir -p /boot
if [ "${FAT:-}" = 1 ]; then
	truncate -s 16M /root/stick.img
	mkfs.vfat /root/stick.img >/dev/null
	mount -t vfat -o "loop,$fatopts" /root/stick.img /boot
fi
mkdir -p /boot/config/ssh/root /boot/optional/scripts
echo '{"services":{"ssh":{"enabled":true}}}' >/boot/config/network.json
rm -rf /root/.ssh
ln -s /boot/config/ssh/root /root/.ssh
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
if [ -n "${MOSFILES:-}" ]; then
	cp "$MOSFILES/sshd_config" /etc/ssh/sshd_config
	cp "$MOSFILES/ssh" /etc/init.d/ssh
else # the lines of MOS's sshd_config that matter here
	sed -i 's/^#*PermitRootLogin .*/PermitRootLogin yes/' /etc/ssh/sshd_config
fi
echo 'root:lab-only-password' | chpasswd
/etc/init.d/ssh start >/dev/null

opts="-F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10"
# sshd answers "refused" for a moment while it reloads: wait for it, so that only its own "no" counts
settled() { for _ in $(seq 25); do "$@" 2>/root/ssh.err && return 0; grep -q 'Connection refused' /root/ssh.err || return 1; sleep 0.2; done; return 1; }
# shellcheck disable=SC2086
password() { settled sshpass -p lab-only-password ssh $opts -o PreferredAuthentications=password -o PubkeyAuthentication=no root@127.0.0.1 true; }
# shellcheck disable=SC2086
bykey() { settled ssh $opts -i /root/client -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o BatchMode=yes root@127.0.0.1 "${1:-true}"; }
# the server said no; a server that is not there is not a no
denied() { ! password && grep -q 'Permission denied' /root/ssh.err; }
offered() { ssh -F /dev/null -v -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none -o BatchMode=yes root@127.0.0.1 true 2>&1 | sed -n 's/.*Authentications that can continue: \([a-z,-]*\).*/\1/p' | head -1; }
says() { want=$1; shift; out=$("$@" 2>&1) && { echo "  no error: $out"; return 1; }; case $out in *"$want"*) return 0 ;; esac; echo "  got: $out"; return 1; }
field() { $P status | jq -r "$1"; }
add() { $P add "$(printf %s "$1" | base64 -w0)" tester ${2:+"$2"} >/dev/null; }

ssh-keygen -q -t ed25519 -N '' -C 'test client' -f /root/client
pub=$(cat /root/client.pub)
fp=$(ssh-keygen -l -f /root/client.pub | awk '{print $2}')

check "control: the password logs in before anything" password
check "control: the key does not log in before it is added" not bykey
check "status: password allowed, no keys" test "$(field '"\(.password_login) \(.keys|length) \(.password_off)"')" = "yes 0 false"
check "password cannot be switched off without a key" says "no key that can log in" $P password off tester
check "and it still logs in" password

ssh-keygen -q -t ed25519 -N '' -C mistake -f /root/oops
# the fourth line: the first ones are the same in every unencrypted key, the host keys too
body=$(sed -n 4p /root/oops)
check "a private key is refused and named" says "PRIVATE key" add "$(cat /root/oops)"
check "it is nowhere on the stick or in /etc/ssh" not grep -raqF "$body" /boot /etc/ssh
check "control: the search finds what is there" grep -raqF 'PermitRootLogin' /etc/ssh

# a key put there by hand, with a comment line, is kept byte for byte
ssh-keygen -q -t ed25519 -N '' -C 'by hand' -f /root/hand
{ echo '# mine'; cat /root/hand.pub; } >/boot/config/ssh/root/authorized_keys
cp /boot/config/ssh/root/authorized_keys /root/hand.before
add "$pub"
check "the key logs in after it is added" bykey
check "the lines put there by hand are unchanged" sh -c 'head -n 2 /boot/config/ssh/root/authorized_keys | cmp - /root/hand.before'
check "the same key is not added twice" says "already there" add "$pub"
check "a key with command= is refused unless kept on purpose" says "restrictions" add "command=\"true\" $(cat /root/oops.pub)"
check "fingerprint is ssh-keygen's" test "$(field ".keys[]|select(.comment==\"test client\")|.fingerprint")" = "$fp"
check "host key fingerprints are the server's" test "$(field '.host_keys[]|select(.type=="ssh-ed25519")|.fingerprint')" = "$(ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')"

(bykey 'sleep 6; echo alive' >/root/session) &
sleep 2
$P password off tester >/dev/null
check "switched off: the password does not log in" denied
check "switched off: the key logs in" bykey
check "switched off: the server offers keys only" test "$(offered)" = publickey
wait
check "a session opened before stays" test "$(cat /root/session)" = alive
check "status: off" test "$(field '"\(.password_login) \(.password_off) \(.hook)"')" = "no true ours"
check "the change and who made it are on the stick" grep -q 'tester turned login with the password off' /boot/optional/plugins/ssh-access/changes.log
check "no key material in that record" not grep -qF "$(echo "$pub" | awk '{print $2}')" /boot/optional/plugins/ssh-access/changes.log
$P remove "$(ssh-keygen -l -f /root/hand.pub | awk '{print $2}')" tester >/dev/null
check "the last key is not removed while the password is off" says "last key" $P remove "$fp" tester
check "and it still logs in" bykey

restart() { # what a reboot leaves: the stick, nothing in /etc
	# a reload just before may still be under way, and the stop would be lost in it; a reboot has neither
	sleep 1
	pid=$(cat /run/sshd.pid)
	/etc/init.d/ssh stop >/dev/null
	while kill -0 "$pid" 2>/dev/null; do sleep 0.2; done
	rm -f /etc/ssh/sshd_config.d/00-mos-ssh-access.conf
	if [ -f /boot/optional/scripts/boot.sh ]; then cp /boot/optional/scripts/boot.sh /tmp/boot.sh && sh /tmp/boot.sh; fi
	/etc/init.d/ssh start >/dev/null
}
restart
check "after a restart, before plugins load: the early hook keeps the password off" denied
$P start >/dev/null
check "after the plugin's start: still off" denied
check "after a restart the key logs in" bykey
mv /boot/optional/scripts/boot.sh /root/hook
restart
check "control: without the hook the password is open until plugins load" password
$P start >/dev/null
check "the plugin's start closes it" denied
check "and writes the hook again" cmp -s /root/hook /boot/optional/scripts/boot.sh

rm /boot/config/ssh/password-login-off
restart
$P start >/dev/null
check "way back: the named file deleted on the stick, password logs in" password
check "and the hook is gone" test ! -e /boot/optional/scripts/boot.sh

$P password off tester >/dev/null
mv /boot/config/ssh/root/authorized_keys /root/keys.saved
restart
check "keys deleted elsewhere: the hook leaves the password on" password
check "and the plugin says why it did" says "left ON" $P start
check "password logs in" password
cp /root/keys.saved /boot/config/ssh/root/authorized_keys

$P password off tester >/dev/null
check "off again" denied
$P password on tester >/dev/null
check "switched on again: the password logs in" password

# a configuration sshd refuses: nothing changes
echo 'NoSuchWord yes' >>/etc/ssh/sshd_config
check "a broken sshd configuration: refused" says "sshd" $P password off tester
sed -i '/NoSuchWord/d' /etc/ssh/sshd_config
check "and no file of ours is left" test ! -e /etc/ssh/sshd_config.d/00-mos-ssh-access.conf

$P password off tester >/dev/null
$P uninstall >/dev/null
check "uninstall: the password logs in" password
check "uninstall: the key stays and logs in" bykey
check "uninstall: nothing of the switch is left" sh -c '! ls /boot/config/ssh/password-login-off /boot/optional/scripts/boot.sh /etc/ssh/sshd_config.d/00-mos-ssh-access.conf 2>/dev/null'

# The server decides which key can log in: each thing that makes it refuse one.
keys=/boot/config/ssh/root/authorized_keys
cp $keys /root/keys.saved
conf() { printf '%b\n' "$1" >/etc/ssh/sshd_config.d/50-test.conf; /etc/init.d/ssh reload >/dev/null; sleep 1; }
noconf() { rm -f /etc/ssh/sshd_config.d/50-test.conf; /etc/init.d/ssh reload >/dev/null; sleep 1; }
reset() { noconf; $P password on tester >/dev/null; rm -f $keys ${keys}2; }
refused() { says "$1" $P password off tester && password; }
switched() { $P password off tester >/dev/null && denied; }
keeps() { says "last key" $P remove "$1" tester; }

ssh-keygen -q -t rsa -b 2048 -N '' -C small -f /root/rsa
rsa=$(cat /root/rsa.pub)

reset; add "$rsa"
conf 'RequiredRSASize 3072'
check "RSA smaller than RequiredRSASize is not counted" refused "no key that can log in"
noconf
check "control: without that line the same key counts" switched
reset; add "$pub"; add "$rsa"; $P password off tester >/dev/null
conf 'RequiredRSASize 3072'
check "nor does it let the last accepted key be removed" keeps "$fp"
check "which still logs in" bykey

reset; add "$rsa"
conf 'PubkeyAcceptedAlgorithms ssh-ed25519'
check "a key of an algorithm the server does not take is not counted" refused "no key that can log in"

reset; add "$pub"
cp /root/client.pub /root/revoked; chmod 644 /root/revoked
conf 'RevokedKeys /root/revoked'
check "a revoked key is not counted" refused "no key that can log in"
cp /root/rsa.pub /root/revoked
check "control: with another key on the list it counts" switched

reset; add "$pub"
conf 'AuthenticationMethods publickey'
check "AuthenticationMethods publickey asks for nothing more" switched

reset; add "$pub"
conf 'Match Address 192.0.2.0/24\n  PasswordAuthentication yes'
check "a Match block that sets password login: refused, with file and line" refused "50-test.conf line 2"
noconf; $P password off tester >/dev/null
conf 'Match Address 192.0.2.0/24\n  PasswordAuthentication yes'
check "and when it appears later, off is no longer claimed" test "$(field .password_login)" = unknown

reset; add "$pub"
conf 'AllowUsers root@127.*'
check "users let in by address: refused" refused "address"

reset; add "$pub"
$P password off tester >/dev/null
conf 'AuthorizedKeysFile %h/.ssh/authorized_keys'
check "another spelling of AuthorizedKeysFile: the last key stays" keeps "$fp"
check "which still logs in" bykey

reset; cp /root/client.pub ${keys}2
$P password off tester >/dev/null
check "a key in authorized_keys2 only counts" denied
restart
check "and after a restart the early hook keeps the password off" denied
$P start >/dev/null

reset; { printf '#'; head -c 1048574 /dev/zero | tr '\0' x; echo; } >$keys
before=$(sha256sum <$keys)
check "a key that would push the file past 1 MiB is refused" says "1 MiB" add "$pub"
check "and the file is as it was" test "$(sha256sum <$keys)" = "$before"

reset; add "$pub"
/etc/init.d/ssh stop >/dev/null
sleep 1
check "SSH off: no key counts, and it says why" says "not running" $P password off tester
/etc/init.d/ssh start >/dev/null
check "and the password was left on" password

# SSH switched off with the password off, a restart, SSH switched on later
reset; add "$pub"; $P password off tester >/dev/null
sleep 1
/etc/init.d/ssh stop >/dev/null
sleep 1
rm -f /etc/ssh/sshd_config.d/00-mos-ssh-access.conf
cp /boot/optional/scripts/boot.sh /tmp/boot.sh && sh /tmp/boot.sh
$P start >/dev/null
/etc/init.d/ssh start >/dev/null
check "SSH off at a start, then on: the password does not log in" denied
check "and the key does" bykey
reset; add "$pub"

# many keys the server refuses, then one it takes; many looks at the page
reset; : >/root/revoked
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
	ssh-keygen -q -t ed25519 -N '' -C "old $i" -f /root/old$i
	cat /root/old$i.pub >>/root/revoked; cat /root/old$i.pub >>$keys
done
cat /root/client.pub >>$keys
conf 'RevokedKeys /root/revoked'
check "an accepted key after twelve refused ones is found" switched
reset; add "$pub"
for i in $(seq 30); do $P status >/dev/null; done
check "after thirty looks at the page the server still answers the owner" bykey
check "and the switch still works" switched

if [ "${FAT:-}" != 1 ]; then
	reset; add "$rsa"; cp /root/client.pub ${keys}2; chmod 666 $keys
	check "a file the server ignores does not hide the key in the other" switched
	reset; add "$pub"; $P password off tester >/dev/null; echo "$rsa" >${keys}2; chmod 666 ${keys}2
	check "a key in a file the server ignores is no second way in" keeps "$fp"
	check "and the first still logs in" bykey
fi
# Ways to be left without any login.
reset; add "$pub"; $P password off tester >/dev/null
echo "restrict $pub" >>$keys
check "a second, restricted line of the only key does not make it removable" keeps "$fp"
check "which still logs in" bykey

reset; add "$pub"; $P password off tester >/dev/null
echo 'NoSuchWord yes' >/etc/ssh/sshd_config.d/60-other.conf
check "another broken file: allowing the password is refused" says "rejects" $P password on tester
check "and SSH still answers" bykey
rm /etc/ssh/sshd_config.d/60-other.conf

reset; add "$pub"
mkdir -p '/etc/ssh/my conf'
printf 'Match Address 192.0.2.0/24\n  PubkeyAuthentication no\n' >'/etc/ssh/my conf/x.conf'
conf 'Include "/etc/ssh/my conf/*.conf"'
check "a Match block in an included folder with a space in its name: refused" refused "inside a Match block"
rm '/etc/ssh/my conf/x.conf'

reset; add "$pub"
printf 'command="/bin/false" %s\n' "$pub" >/etc/ssh/first_keys
chmod 600 /etc/ssh/first_keys
conf 'AuthorizedKeysFile /etc/ssh/first_keys .ssh/authorized_keys'
check "control: the line read first decides, so the key runs nothing else" not bykey
check "and such a key is not counted" refused "no key that can log in"

reset; add "$pub"
conf 'AuthorizedKeysCommand /bin/true\nAuthorizedKeysCommandUser root'
check "a program that gives keys: refused, as it cannot be told what a key may do" refused "AuthorizedKeysCommand"
rm /etc/ssh/first_keys

reset; add "$pub"; $P password off tester >/dev/null
echo 'NoSuchWord yes' >/etc/ssh/sshd_config.d/60-other.conf
check "uninstall with a broken file says the password is still off" says "still off" $P uninstall
check "and SSH still answers" bykey
rm /etc/ssh/sshd_config.d/60-other.conf
/etc/init.d/ssh reload >/dev/null; sleep 1
check "once the file is mended, a reload lets the password in" password
reset
cp /root/keys.saved $keys

if [ "${FAT:-}" = 1 ]; then
	echo "mode on FAT: $(stat -c '%a %U %n' /boot /boot/config/ssh/root/authorized_keys | tr '\n' ' ')"
	check "FAT with MOS's mount options: files are 600 root" test "$(stat -c '%a %U' /boot/config/ssh/root/authorized_keys)" = "600 root"
	check "sshd reads StrictModes yes" sh -c 'sshd -T | grep -qx "strictmodes yes"'
	/etc/init.d/ssh stop >/dev/null
	umount /boot
	mount -t vfat -o loop,rw,dmask=000,fmask=111 /root/stick.img /boot
	/etc/init.d/ssh start >/dev/null
	check "control: mounted writable for all, sshd ignores the keys" not bykey
	check "and the switch is refused with the reason" says "may be written by others" $P password off tester
fi
/etc/init.d/ssh stop >/dev/null
echo "=== $pass PASS, $fail FAIL"
[ "$fail" = 0 ]
