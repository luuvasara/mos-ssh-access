package sshaccess

// Which key can log in is the running SSH server's decision: each thing that
// makes it refuse one.

import (
	"os"
	"strings"
	"testing"
)

const login = "PermitRootLogin yes\n"

func add(t *testing.T, f *fake, args ...string) (string, Key) {
	t.Helper()
	line, _ := newKey(t, "k", args...)
	k, err := f.Add(line, "admin", false)
	must(t, err)
	return line, k
}

func rsa(t *testing.T, f *fake) (string, Key) { return add(t, f, "-t", "rsa", "-b", "2048") }

func untouched(t *testing.T, f *fake) {
	t.Helper()
	if _, err := os.Stat(f.conf()); err == nil || f.wantedOff() {
		t.Fatal("left behind")
	}
}

func TestServerRefusesTheKey(t *testing.T) {
	for name, c := range map[string]struct {
		extra string
		key   []string
	}{
		"RequiredRSASize":          {"RequiredRSASize 3072\n", []string{"-t", "rsa", "-b", "2048"}},
		"PubkeyAcceptedAlgorithms": {"PubkeyAcceptedAlgorithms ssh-ed25519\n", []string{"-t", "ecdsa"}},
		"RevokedKeys":              {"RevokedKeys REVOKED\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			line, _ := add(t, f, c.key...)
			write(t, f.root+"/revoked", line+"\n")
			f.config(t, login+strings.ReplaceAll(c.extra, "REVOKED", f.root+"/revoked"))
			wantError(t, f.PasswordOff("admin"), "no key that can log in")
			untouched(t, f)
			s, err := f.Status()
			must(t, err)
			if !strings.Contains(s.CannotTurnOff, "no key that can log in") {
				t.Fatalf("status: %q", s.CannotTurnOff)
			}
			// control
			f.config(t, login)
			must(t, f.PasswordOff("admin"))
		})
	}
}

func TestLastAcceptedKeyStays(t *testing.T) {
	f := newFake(t)
	_, ed := add(t, f)
	_, small := rsa(t, f)
	must(t, f.PasswordOff("admin"))
	f.config(t, login+"RequiredRSASize 3072\n")
	wantError(t, f.Remove(ed.Fingerprint, "admin"), "last key")
	// the refused one may go
	must(t, f.Remove(small.Fingerprint, "admin"))
}

func TestAnIgnoredFileDoesNotHideAKey(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	other, _ := newKey(t, "b")
	write(t, f.authorized(), line+"\n")
	write(t, f.authorized()+"2", other+"\n")
	must(t, os.Chmod(f.authorized(), 0o666))
	must(t, f.PasswordOff("admin"))
}

func TestAnIgnoredFileIsNoSecondWay(t *testing.T) {
	f := newFake(t)
	_, k := add(t, f)
	must(t, f.PasswordOff("admin"))
	other, _ := newKey(t, "b")
	write(t, f.authorized()+"2", other+"\n")
	must(t, os.Chmod(f.authorized()+"2", 0o666))
	wantError(t, f.Remove(k.Fingerprint, "admin"), "last key")
}

// The line read first decides: without restrictions there, the key logs in,
// whatever a later line says.
func TestTheFirstLineDecides(t *testing.T) {
	f := newFake(t)
	line, private := newKey(t, "a")
	write(t, f.authorized(), line+"\n")
	write(t, f.authorized()+"2", `command="/bin/false" `+line+"\n")
	must(t, f.PasswordOff("admin"))
	if !logsIn(t, f, private) {
		t.Fatal("no login")
	}
}

func TestMatchBlocks(t *testing.T) {
	f := newFake(t)
	add(t, f)
	const elsewhere = "Match Address 192.0.2.0/24\n  PasswordAuthentication yes\n"
	write(t, f.root+"/more.conf", "# x\n"+elsewhere)
	for _, extra := range []string{login + elsewhere, login + "Include " + f.root + "/more.conf\n", login + "match=user root\n\tAuthenticationMethods=password\n"} {
		f.config(t, extra)
		wantError(t, f.PasswordOff("admin"), "inside a Match block")
		untouched(t, f)
	}
	f.config(t, login+"Include "+f.root+"/more.conf\n")
	wantError(t, f.PasswordOff("admin"), f.root+"/more.conf line 3 sets PasswordAuthentication")
	// a Match block about something else, and a setting after "Match all", are no matter
	f.config(t, "Match User git\n  X11Forwarding no\nMatch all\n"+login)
	must(t, f.PasswordOff("admin"))
	s, err := f.Status()
	must(t, err)
	if s.Password != "no" || len(s.Problems) != 0 {
		t.Fatalf("control: %q %v", s.Password, s.Problems)
	}
	f.config(t, login+elsewhere)
	s, err = f.Status()
	must(t, err)
	if s.Password != "unknown" || !strings.Contains(strings.Join(s.Problems, " "), "cannot be called off") {
		t.Fatalf("off is claimed: %q %v", s.Password, s.Problems)
	}
}

func TestPublickeyAlone(t *testing.T) {
	for _, methods := range []string{"publickey", "publickey,password publickey"} {
		f := newFake(t)
		add(t, f)
		f.config(t, login+"AuthenticationMethods "+methods+"\n")
		must(t, f.PasswordOff("admin"))
	}
}

func TestUsersLetInByAddress(t *testing.T) {
	for _, extra := range []string{"AllowUsers root@127.*\n", "DenyUsers git\nDenyUsers root@192.0.2.*\n"} {
		f := newFake(t)
		add(t, f)
		f.config(t, login+extra)
		wantError(t, f.PasswordOff("admin"), "by the address")
		untouched(t, f)
	}
}

func TestNoKeyFilePastTheLimit(t *testing.T) {
	f := newFake(t)
	before := "#" + strings.Repeat("x", maxFile-2) + "\n"
	write(t, f.authorized(), before)
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	wantError(t, err, "1 MiB")
	if read(f.authorized()) != before {
		t.Fatal("written")
	}
}

func TestServerThatDoesNotRun(t *testing.T) {
	f := newFake(t)
	add(t, f)
	f.stop()
	wantError(t, f.PasswordOff("admin"), "not running")
	untouched(t, f)
}

func TestManyRefusedBeforeTheGoodOne(t *testing.T) {
	f := newFake(t)
	var revoked, all string
	for range 12 {
		line, _ := newKey(t, "old")
		revoked += line + "\n"
		all += line + "\n"
	}
	good, _ := newKey(t, "good")
	write(t, f.authorized(), all+good+"\n")
	write(t, f.root+"/revoked", revoked)
	f.config(t, login+"RevokedKeys "+f.root+"/revoked\n")
	must(t, f.PasswordOff("admin"))
}

func TestLookingDoesNotKeepAsking(t *testing.T) {
	f := newFake(t)
	add(t, f)
	f.config(t, login+"LogLevel VERBOSE\n")
	asked := func() int { return strings.Count(read(f.root+"/sshd.log"), "Connection from 127.0.0.2 ") }
	for range 10 {
		s, err := f.Status()
		must(t, err)
		if s.CannotTurnOff != "" {
			t.Fatal(s.CannotTurnOff)
		}
	}
	if n := asked(); n != 1 {
		t.Fatalf("asked %d times", n)
	}
	// a change of the files asks again
	write(t, f.authorized(), "")
	s, err := f.Status()
	must(t, err)
	if !strings.Contains(s.CannotTurnOff, "no key that can log in") {
		t.Fatalf("%q", s.CannotTurnOff)
	}
}
