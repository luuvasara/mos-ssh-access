package sshaccess

// SSH switched off while login with the password is off: what a start and a
// change do, and what the server does once SSH is switched on again.

import (
	"os"
	"strings"
	"testing"
)

type offServer struct {
	*fake
	line, fingerprint, private string
	told                       []string
}

// switchedOff is a server with the password off whose SSH was then switched off.
func switchedOff(t *testing.T) *offServer {
	t.Helper()
	s := &offServer{fake: newFake(t)}
	s.line, s.private = newKey(t, "a")
	k, err := s.Add(s.line, "admin", false)
	must(t, err)
	s.fingerprint = k.Fingerprint
	must(t, s.PasswordOff("admin"))
	s.Notify = func(_, message string) { s.told = append(s.told, message) }
	s.stop()
	s.stop = nil // the helpers that reload leave a server alone that is not there
	return s
}

// restarted leaves what a restart leaves: of ours in /etc only what the early hook writes.
func (s *offServer) restarted(t *testing.T) {
	t.Helper()
	closes := hookCloses(t, s.fake)
	must(t, removeFile(s.conf()))
	if closes {
		write(t, s.conf(), confText)
	}
}

// staysOff starts the plugin with SSH off, switches SSH on and starts the plugin again.
func (s *offServer) staysOff(t *testing.T) {
	t.Helper()
	must(t, s.Start())
	if len(s.told) != 0 || !s.wantedOff() || !hookCloses(t, s.fake) || s.hookState() != "ours" {
		t.Fatalf("not kept: told %q, choice %v, hook %s", s.told, s.wantedOff(), s.hookState())
	}
	s.start(t)
	if got := offers(s.fake); got != "publickey" {
		t.Fatalf("SSH switched on: the server offers %q", got)
	}
	if !logsIn(t, s.fake, s.private) {
		t.Fatal("no way in: the key does not log in")
	}
	must(t, s.Start())
	if got := offers(s.fake); got != "publickey" || len(s.told) != 0 {
		t.Fatalf("after the next start: %q, told %q", got, s.told)
	}
}

// leftOn starts the plugin with SSH off and expects the password to be accepted.
func (s *offServer) leftOn(t *testing.T) {
	t.Helper()
	wantError(t, s.Start(), "left ON")
	if len(s.told) != 1 {
		t.Fatalf("told: %q", s.told)
	}
	if _, err := os.Stat(s.seal()); err == nil {
		t.Fatal("the note for the early hook stayed")
	}
	s.start(t)
	if got := offers(s.fake); !strings.Contains(got, "password") {
		t.Fatalf("SSH switched on: the server offers %q", got)
	}
}

func TestSSHOffKeepsThePasswordOff(t *testing.T) {
	for name, before := range map[string]func(t *testing.T, s *offServer){
		"after a restart":                 func(t *testing.T, s *offServer) { s.restarted(t) },
		"at an update, without a restart": func(*testing.T, *offServer) {},
		"after a restart without the early hook": func(t *testing.T, s *offServer) {
			must(t, os.Remove(s.conf()))
		},
		"a key added while SSH was off": func(t *testing.T, s *offServer) {
			line, _ := newKey(t, "b")
			_, err := s.Add(line, "admin", false)
			must(t, err)
			s.restarted(t)
		},
		"a removal refused while SSH was off": func(t *testing.T, s *offServer) {
			wantError(t, s.Remove(s.fingerprint, "admin"), "not running")
			s.restarted(t)
		},
		"switching off again refused while SSH was off": func(t *testing.T, s *offServer) {
			wantError(t, s.PasswordOff("admin"), "not running")
			s.restarted(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := switchedOff(t)
			before(t, s)
			s.staysOff(t)
		})
	}
}

func TestSSHOffWithoutAKnownKeyAllowsThePassword(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, s *offServer){
		"the key file deleted": func(t *testing.T, s *offServer) { must(t, os.Remove(s.authorized())) },
		"another key put there by hand": func(t *testing.T, s *offServer) {
			line, _ := newKey(t, "b")
			write(t, s.authorized(), line+"\n")
		},
		"a file changed by hand and then a key added": func(t *testing.T, s *offServer) {
			write(t, s.authorized(), "restrict "+s.line+"\n")
			line, _ := newKey(t, "b")
			_, err := s.Add(line, "admin", false)
			must(t, err)
		},
		"nothing the server ever accepted": func(t *testing.T, s *offServer) { must(t, os.Remove(s.seal())) },
		"a Match block added": func(t *testing.T, s *offServer) {
			s.config(t, "PermitRootLogin yes\nMatch Address 192.0.2.0/24\n  PubkeyAuthentication no\n")
		},
		"root may no longer log in": func(t *testing.T, s *offServer) { s.config(t, "PermitRootLogin no\n") },
	} {
		t.Run(name, func(t *testing.T) {
			s := switchedOff(t)
			change(t, s)
			s.restarted(t)
			s.leftOn(t)
		})
	}
}

func TestSSHOffThePasswordCanStillBeAllowed(t *testing.T) {
	for name, allow := range map[string]func(t *testing.T, s *offServer){
		"on the page": func(t *testing.T, s *offServer) { must(t, s.PasswordOn("admin")) },
		"the named file deleted": func(t *testing.T, s *offServer) {
			must(t, os.Remove(s.marker()))
			s.restarted(t)
			must(t, s.Start())
		},
		"uninstalled": func(t *testing.T, s *offServer) { must(t, s.Uninstall("MOS")) },
	} {
		t.Run(name, func(t *testing.T) {
			s := switchedOff(t)
			must(t, s.Start())
			allow(t, s)
			if s.wantedOff() || s.hookState() != "none" {
				t.Fatal("something of the switch is left")
			}
			s.start(t)
			if got := offers(s.fake); !strings.Contains(got, "password") {
				t.Fatalf("SSH switched on: the server offers %q", got)
			}
		})
	}
}
