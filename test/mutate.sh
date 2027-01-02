#!/bin/sh
# Controls for the checks: each one is broken in a copy, and the tests must fail.
# Run by test.sh in its container, from the source folder.
set -eu
[ -f /.dockerenv ] || { echo "only in a throwaway container" >&2; exit 2; }
bad=0 n=0 ran=0
mutate() { # file, sed expression, what is broken
	n=$((n + 1))
	# PARTS shares the work between runs, so that each stays within its time limit
	[ $((n % ${PARTS:-1})) = "${PART:-0}" ] || return 0
	ran=$((ran + 1))
	rm -rf /root/mut && cp -R . /root/mut
	sed -i "$2" "/root/mut/$1"
	if cmp -s "$1" "/root/mut/$1"; then echo "MUTATION DID NOT APPLY: $3"; bad=1; return; fi
	# a change that does not compile would look noticed
	if ! (cd /root/mut && go test -count=1 -run '^$' ./internal/... >/root/mut.log 2>&1); then echo "DOES NOT COMPILE: $3"; bad=1; return; fi
	if (cd /root/mut && go test -failfast -count=1 ./internal/... >/root/mut.log 2>&1); then echo "NOT NOTICED: $3"; bad=1; else echo "noticed: $3"; fi
}
K=internal/sshaccess/keys.go M=internal/sshaccess/manager.go F=internal/sshaccess/files.go
mutate $K 's/if privateKey(text) {/if false {/' "private keys are not looked for first"
mutate $K 's/const MinRSA = 2048/const MinRSA = 512/' "short RSA accepted"
mutate $K 's/if !withOptions {/if false {/' "restrictions accepted silently"
mutate $K 's/"cert-authority") {/"no-such-option") {/' "cert-authority accepted"
mutate $K 's/case k.Options != "":/case false:/' "a restricted key counts as a way in"
mutate $M 's/if h.Fingerprint == k.Fingerprint {/if false {/' "duplicates accepted"
mutate $M 's/if last {/if false \&\& last {/' "the last key can be removed"
mutate $M 's/if !persistent {/if !persistent \&\& false {/' "keys in memory count"
mutate $M 's/case e\["pubkeyauthentication"\] != "yes":/case false:/' "PubkeyAuthentication not looked at"
mutate $M 's/found = true; return true }/return true }/; s/if found {/if found || len(keys) > 0 {/' "the server is not asked"
mutate $M 's/line{k.Weak == "" \&\& ignored == nil, path}/line{ignored == nil, path}/' "a restricted line read first does not matter"
mutate $M 's/line{k.Weak == "" \&\& ignored == nil, path}/line{k.Weak == "", path}/' "a line in an ignored file counts"
mutate $M 's/if _, ok := first\[k.Fingerprint\]; !ok {/if true {/' "the last line decides, not the first"
mutate $M 's/if where != "" {$/if false {/' "a Match block not looked at"
mutate $M 's/case strings.Contains(e\["allowusers"\]+" "+e\["denyusers"\], "@"):/case false:/' "users let in by address not looked at"
mutate $M 's/if len(data) > maxFile {/if false {/' "a key file grown past what is read"
mutate $M 's/if last.Why == "" \&\& age < 600 {/if false {/' "every look at the page asks the server"
mutate $M 's/sha256sum -c --status/true/' "the early hook does not look at the key files"
mutate $M '/^func (m \*Manager) apply/,/^}/s/if _, err := m.sshd("-t"); err != nil {/if false {/' "configuration not tested by sshd"
mutate $M 's/if e\["passwordauthentication"\] != "no" ||/if false \&\&/' "another line winning is not noticed"
mutate $M 's/err = errors.Join(err, restore(m.conf(), old))$/_ = old/' "old file not restored"
mutate $M '/^func (m \*Manager) reload/,/^}/s/_, err := m.sshd("-t"); err != nil/_, err := "", error(nil); err != nil/' "a reload into a rejected configuration"
mutate $M 's/(!os.SameFile(before, now) || !now.ModTime().Equal(before.ModTime()))/before != nil \&\& now != nil/' "the old server is asked after a reload"
mutate $M 's/this = this || k.Options != ""$/this = this || false/' "a line for other addresses is no way in"
mutate $M '/^func (m \*Manager) lastWayIn/,/^}/s/err := m.allowed(dir, persistent); err != nil {/err := m.allowed(dir, persistent); err != nil \&\& false {/' "a removal does not look for Match blocks"
mutate $M 's/return errors.Join(errors.New(msg), m.apply(false), removeFile(m.seal()))/return errors.Join(m.apply(true))/' "password switched off at start without a key"
mutate $M 's/!m.running() \&\& m.sealed() \&\& m.keepOff/!m.running() \&\& m.keepOff/' "SSH off keeps the password off for unknown key files"
mutate $M 's/!m.running() \&\& m.sealed() \&\& m.keepOff() == nil/false/' "SSH off opens the password for later"
mutate $M 's/case on \&\& state == "none":/case on:/' "the owner's boot.sh overwritten"
mutate $M 's/if err != nil \&\& !errors.Is(err, fs.ErrNotExist) {$/if false {/' "an unread list of changes written over"
mutate $M 's/return r, err$/return r, nil/' "an unread record of dates written over"
mutate $M 's/return err == nil, err$/return err == nil, nil/' "an unread choice taken as no"
mutate internal/sshaccess/run.go 's/cmd.WaitDelay = pipeLimit/_ = pipeLimit/' "a child left behind is waited for"
mutate $F 's/!st.Mode().IsRegular() {\n/X/; s/err == nil \&\& !st.Mode().IsRegular() {/false \&\& st != nil {/' "a link replaced"
mutate $M 's/return errors.Join(errors.New(msg), forgot, removeFile(m.conf()))/return errors.Join(errors.New(msg), forgot)/' "a failed uninstall leaves the password off"
O=internal/sshaccess/order.go H=internal/sshaccess/match.go
mutate $O 's/c != "" \&\& c != "none"/c == "?"/' "a program that gives keys not looked at"
mutate $H 's/values, err := words(found\[3\])/values, err := strings.Fields(found[3]), error(nil)/' "quotes in an Include not read"
mutate $H 's/strings.Contains(pattern, "\[") {/false {/' "an Include that cannot be followed passed over"
echo "=== $ran of $n checks broken on purpose, all noticed: $([ $bad = 0 ] && echo yes || echo NO)"
exit $bad
