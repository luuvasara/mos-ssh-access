package sshaccess

// Ways the owner could be left without any login, each against the real sshd.

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// logsIn tries a real login with a private key and reports whether "true" ran.
func logsIn(t *testing.T, f *fake, private string) bool {
	t.Helper()
	key := filepath.Join(t.TempDir(), "id")
	write(t, key, private)
	return exec.Command("ssh", "-F", "/dev/null", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-p", strconv.Itoa(f.port), "root@127.0.0.1", "true").Run() == nil
}

func stillListens(t *testing.T, f *fake) {
	t.Helper()
	time.Sleep(700 * time.Millisecond) // time to act on a signal
	f.listens(t)
}

func TestARestrictedCopyDoesNotHideTheOnlyKey(t *testing.T) {
	for name, first := range map[string]bool{"restricted second": false, "restricted first": true} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			line, private := newKey(t, "a")
			k, err := f.Add(line, "admin", false)
			must(t, err)
			must(t, f.PasswordOff("admin"))
			both := []string{line, "restrict " + line}
			if first {
				slices.Reverse(both)
			}
			write(t, f.authorized(), strings.Join(both, "\n")+"\n")
			if !logsIn(t, f, private) {
				t.Fatal("control: the key does not log in")
			}
			wantError(t, f.Remove(k.Fingerprint, "admin"), "last key")
			if !logsIn(t, f, private) {
				t.Fatal("no way in any more")
			}
		})
	}
}

// keysFrom has the server read these files for root's keys, in this order.
func keysFrom(t *testing.T, f *fake, files ...string) {
	t.Helper()
	write(t, f.Config, "Include "+f.ConfDir+"/*.conf\n"+f.base()+"PermitRootLogin yes\nAuthorizedKeysFile "+strings.Join(files, " ")+"\n")
	f.reread(t)
}

func TestARestrictedLineReadFirstIsNotCounted(t *testing.T) {
	const forced = `command="/bin/false" `
	for name, set := range map[string]func(t *testing.T, f *fake, line string){
		"the same file": func(t *testing.T, f *fake, line string) { write(t, f.authorized(), forced+line+"\n"+line+"\n") },
		"the other file first": func(t *testing.T, f *fake, line string) {
			write(t, f.authorized(), line+"\n")
			write(t, f.authorized()+"2", forced+line+"\n")
			keysFrom(t, f, f.SSHDir+"/authorized_keys2", f.SSHDir+"/authorized_keys")
		},
		"a plain line only in an ignored file": func(t *testing.T, f *fake, line string) {
			write(t, f.authorized(), line+"\n")
			write(t, f.authorized()+"2", forced+line+"\n")
			must(t, os.Chmod(f.authorized(), 0o666))
		},
		"a file of its own first": func(t *testing.T, f *fake, line string) {
			write(t, f.authorized(), line+"\n")
			write(t, f.root+"/admin_keys", forced+line+"\n")
			keysFrom(t, f, f.root+"/admin_keys", f.SSHDir+"/authorized_keys")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			line, private := newKey(t, "a")
			set(t, f, line)
			if logsIn(t, f, private) {
				t.Fatal("control: the first line does not decide")
			}
			wantError(t, f.PasswordOff("admin"), "no key that can log in")
			untouched(t, f)
		})
	}
}

func TestAProgramThatGivesKeysIsNotGuessed(t *testing.T) {
	f := newFake(t)
	add(t, f)
	f.config(t, login+"AuthorizedKeysCommand /bin/true\nAuthorizedKeysCommandUser root\n")
	wantError(t, f.PasswordOff("admin"), "AuthorizedKeysCommand")
	untouched(t, f)
}

func TestARejectedConfigurationNeverReachesTheServer(t *testing.T) {
	for name, act := range map[string]func(f *fake, fp string) error{
		"allow the password": func(f *fake, _ string) error { return f.PasswordOn("admin") },
		"call it off again":  func(f *fake, _ string) error { return f.PasswordOff("admin") },
		"start":              func(f *fake, _ string) error { return f.Start() },
		"start without the choice": func(f *fake, _ string) error {
			os.Remove(f.marker())
			return f.Start()
		},
		"uninstall":    func(f *fake, _ string) error { return f.Uninstall("MOS") },
		"remove a key": func(f *fake, fp string) error { return f.Remove(fp, "admin") },
		"add a key": func(f *fake, _ string) error {
			line, _ := newKey(t, "c")
			_, err := f.Add(line, "admin", false)
			return err
		},
		"look": func(f *fake, _ string) error { _, err := f.Status(); return err },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			add(t, f)
			_, k := add(t, f)
			must(t, f.PasswordOff("admin"))
			// another program's file, not yet read by the running server
			write(t, f.ConfDir+"/zz-other.conf", "NoSuchWord yes\n")
			if err := act(f, k.Fingerprint); err != nil {
				t.Log(err)
			}
			stillListens(t, f)
		})
	}
}

// A server that takes a moment to act on the signal: the question has to wait for
// the new one.
func TestTheAnswerIsTheNewServers(t *testing.T) {
	f := newFake(t)
	rsa(t, f)
	write(t, f.Config, strings.Replace(read(f.Config), "PermitRootLogin yes\n", "PermitRootLogin yes\nRequiredRSASize 3072\n", 1))
	f.Reload = []string{"sh", "-c", "(sleep 1; kill -HUP $(cat " + f.PidFile + ")) >/dev/null 2>&1 &"}
	wantError(t, f.PasswordOff("admin"), "no key that can log in")
	untouched(t, f)
}

func TestMatchBlockInAQuotedInclude(t *testing.T) {
	const elsewhere = "Match Address 192.0.2.0/24\n  PubkeyAuthentication no\n"
	for _, form := range []string{
		`Include "DIR/my conf/x.conf"`, `Include 'DIR/my conf/x.conf'`, `Include DIR/my\ conf/x.conf`,
		`Include="DIR/my conf/x.conf"`, `"Include" "DIR/my conf/x.conf"`, `Include DIR/"my conf"/*.conf # x`,
	} {
		f := newFake(t)
		add(t, f)
		must(t, os.Mkdir(f.root+"/my conf", 0o700))
		write(t, f.root+"/my conf/x.conf", elsewhere)
		f.config(t, login+strings.ReplaceAll(form, "DIR", f.root)+"\n")
		out, err := exec.Command("/usr/sbin/sshd", "-T", "-f", f.Config, "-C", "user=root,host=x,addr=192.0.2.5").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "pubkeyauthentication no") {
			t.Fatalf("control, %s: the server does not read it: %v %s", form, err, out)
		}
		if err := f.PasswordOff("admin"); err == nil || !strings.Contains(err.Error(), "inside a Match block") {
			t.Errorf("%s: %v", form, err)
		}
	}
}

func TestAnIncludeThatCannotBeFollowed(t *testing.T) {
	f := newFake(t)
	add(t, f)
	write(t, f.root+"/b.conf", "Match Address 192.0.2.0/24\n  PubkeyAuthentication no\n")
	f.config(t, login+"Include "+f.root+"/[!a].conf\n")
	// control: to the server [!a] is every name but a
	out, err := exec.Command("/usr/sbin/sshd", "-T", "-f", f.Config, "-C", "user=root,host=x,addr=192.0.2.5").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "pubkeyauthentication no") {
		t.Fatalf("control: the server does not read it: %v %s", err, out)
	}
	wantError(t, f.PasswordOff("admin"), "cannot be followed")
	untouched(t, f)
}

func TestNoRemovalWhileAMatchBlockHidesWhoGetsIn(t *testing.T) {
	f := newFake(t)
	stays, _ := add(t, f)
	_, k := add(t, f)
	must(t, f.PasswordOff("admin"))
	// from there only the key to be removed gets in
	write(t, f.root+"/revoked", stays+"\n")
	f.config(t, login+"Match Address 192.0.2.0/24\n  RevokedKeys "+f.root+"/revoked\n")
	wantError(t, f.Remove(k.Fingerprint, "admin"), "inside a Match block")
}

// A line that lets in only from elsewhere cannot be tried from here.
func TestAKeyForOtherAddressesMayBeTheWayIn(t *testing.T) {
	f := newFake(t)
	line, k := add(t, f)
	must(t, f.PasswordOff("admin"))
	write(t, f.authorized(), `from="192.0.2.0/24" `+line+"\n")
	wantError(t, f.Remove(k.Fingerprint, "admin"), "last key")
}

// Another program breaks the configuration while a change is made: the way back
// must not send the server there.
func TestNoSecondReloadOnceTheConfigurationBroke(t *testing.T) {
	f := newFake(t)
	add(t, f)
	f.Reload = []string{"sh", "-c", "echo x >>" + f.root + "/ran; echo NoSuchWord yes >" + f.ConfDir + "/zz-other.conf; exit 1"}
	wantError(t, f.PasswordOff("admin"), "did not reload")
	if n := strings.Count(read(f.root+"/ran"), "x"); n != 1 {
		t.Fatalf("reloaded %d times", n)
	}
}

// offers gives the ways of logging in the server names.
func offers(f *fake) string {
	out, _ := exec.Command("ssh", "-v", "-F", "/dev/null", "-o", "PreferredAuthentications=none", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-p", strconv.Itoa(f.port), "root@127.0.0.1", "true").CombinedOutput()
	_, after, _ := strings.Cut(string(out), "Authentications that can continue: ")
	first, _, _ := strings.Cut(after, "\n")
	return strings.TrimSpace(first)
}

// With another file broken the server cannot be told anything: the uninstall has
// to leave it running, say so, and leave nothing that keeps the password off.
func TestUninstallWithABrokenConfiguration(t *testing.T) {
	f := newFake(t)
	add(t, f)
	must(t, f.PasswordOff("admin"))
	write(t, f.authorized(), "") // no key logs in any more
	write(t, f.ConfDir+"/zz-other.conf", "NoSuchWord yes\n")
	var told string
	f.Notify = func(_, message string) { told = message }
	err := f.Uninstall("MOS")
	stillListens(t, f)
	wantError(t, err, "still off")
	if !strings.Contains(told, "Restart the server") {
		t.Fatalf("not told: %q", told)
	}
	if got := offers(f); got != "publickey" {
		t.Fatalf("control: the running server offers %q", got)
	}
	must(t, os.Remove(f.ConfDir+"/zz-other.conf"))
	f.reread(t)
	if got := offers(f); !strings.Contains(got, "password") {
		t.Fatalf("still off once mended: %q", got)
	}
}

// With SSH off no reload looks at the configuration, so the change itself has to.
func TestNothingChangesWhileSSHIsOffAndTheConfigurationBroken(t *testing.T) {
	f := newFake(t)
	add(t, f)
	must(t, f.PasswordOff("admin"))
	f.stop()
	write(t, f.ConfDir+"/zz-other.conf", "NoSuchWord yes\n")
	wantError(t, f.PasswordOn("admin"), "so nothing was changed")
	if _, err := os.Stat(f.conf()); err != nil || !f.wantedOff() {
		t.Fatal("the choice did not stay as it was")
	}
}
