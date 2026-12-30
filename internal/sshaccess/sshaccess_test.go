package sshaccess

// These tests run the real ssh-keygen and sshd. Run them with ./test.sh: as root
// in a throwaway container, with TMPDIR in a folder only root may write.

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fake struct {
	*Manager
	root string
	port int
	stop func()
	log  []string
}

func newFake(t *testing.T) *fake {
	t.Helper()
	// not below /tmp: the SSH server refuses keys below a folder others may write
	d, err := os.MkdirTemp("/root", "fake-*")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(d) })
	f := &fake{root: d}
	f.Manager = &Manager{
		SSHDir: d + "/home/.ssh", Stick: d + "/boot/config/ssh", Boot: d + "/boot", ConfDir: d + "/etc/conf.d",
		Data: d + "/boot/optional/plugins/ssh-access", Hook: d + "/boot/optional/scripts/boot.sh",
		Network: d + "/boot/config/network.json", HostKeys: d + "/etc", PidFile: d + "/sshd.pid", RunDir: d,
		SSHD: "/usr/sbin/sshd", Keygen: "/usr/bin/ssh-keygen", Config: d + "/etc/sshd_config",
		Reload: []string{"sh", "-c", "kill -HUP $(cat " + d + "/sshd.pid) 2>/dev/null || true"},
		Log:    func(s string) { f.log = append(f.log, s) }, Now: func() time.Time { return time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC) },
	}
	for _, dir := range []string{"/boot/config/ssh/root", "/home", "/etc/conf.d"} {
		must(t, os.MkdirAll(d+dir, 0o700))
	}
	must(t, os.Symlink(d+"/boot/config/ssh/root", f.SSHDir))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	f.port = l.Addr().(*net.TCPAddr).Port
	must(t, l.Close())
	out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", d+"/etc/ssh_host_ed25519_key").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	must(t, os.MkdirAll("/run/sshd", 0o755))
	f.config(t, "PermitRootLogin yes\n")
	f.start(t)
	write(t, f.Network, `{"services":{"ssh":{"enabled":true}}}`)
	return f
}

// start runs a real SSH server on this configuration.
func (f *fake) start(t *testing.T) {
	t.Helper()
	cmd := exec.Command("/usr/sbin/sshd", "-D", "-f", f.Config, "-E", f.root+"/sshd.log")
	must(t, cmd.Start())
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	f.stop = func() {
		cmd.Process.Kill()
		<-done
		os.Remove(f.PidFile)
	}
	t.Cleanup(f.stop)
	f.listens(t)
}

func (f *fake) listens(t *testing.T) {
	t.Helper()
	for range 200 {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(f.port))
		if err == nil && f.running() {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no SSH server: %s", read(f.root+"/sshd.log"))
}

func (f *fake) config(t *testing.T, extra string) {
	t.Helper()
	write(t, f.Config, "Include "+f.ConfDir+"/*.conf\n"+f.base()+"AuthorizedKeysFile "+f.SSHDir+"/authorized_keys "+f.SSHDir+"/authorized_keys2\n"+extra)
	f.reread(t)
}

// base is what every configuration of the test server needs.
func (f *fake) base() string {
	return fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s/etc/ssh_host_ed25519_key\nPidFile %s\nKbdInteractiveAuthentication no\n", f.port, f.root, f.PidFile)
}

// reread has a running server take the configuration up, if it is one it accepts.
func (f *fake) reread(t *testing.T) {
	t.Helper()
	if f.stop == nil || exec.Command("/usr/sbin/sshd", "-t", "-f", f.Config).Run() != nil {
		return
	}
	must(t, f.reload())
	f.listens(t)
}

func (f *fake) authorized() string { return f.Stick + "/root/authorized_keys" }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	must(t, os.WriteFile(path, []byte(text), 0o600))
}

func read(path string) string { b, _ := os.ReadFile(path); return string(b) }

// newKey makes a real key pair and gives the public line and the private file.
func newKey(t *testing.T, comment string, args ...string) (string, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "k")
	if args == nil {
		args = []string{"-t", "ed25519"}
	}
	out, err := exec.Command("ssh-keygen", append(args, "-q", "-N", "", "-C", comment, "-f", p)...).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.TrimSpace(read(p + ".pub")), read(p)
}

func wantError(t *testing.T, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Fatalf("got error %v, want one with %q", err, part)
	}
}

func TestAddListRemove(t *testing.T) {
	f := newFake(t)
	hand, _ := newKey(t, "by hand")
	before := "# my own note\n" + hand // no newline at the end
	write(t, f.authorized(), before)
	line, _ := newKey(t, "ville@laptop (work)")
	k, err := f.Add("  "+line+"\r\n", "admin", false)
	must(t, err)
	if got := read(f.authorized()); got != before+"\n"+line+"\n" {
		t.Fatalf("file: %q", got)
	}
	out, err := exec.Command("ssh-keygen", "-l", "-f", f.authorized()).Output()
	must(t, err)
	if !strings.Contains(string(out), k.Fingerprint) {
		t.Fatalf("fingerprint %s is not ssh-keygen's: %s", k.Fingerprint, out)
	}
	s, err := f.Status()
	must(t, err)
	if len(s.Keys) != 2 || s.Keys[0].Added != "" || s.Keys[1].By != "admin" || s.Keys[1].Added == "" || s.Keys[1].Comment != "ville@laptop (work)" {
		t.Fatalf("keys: %+v", s.Keys)
	}
	_, err = f.Add(line+" other comment", "admin", false)
	wantError(t, err, "already there")
	must(t, f.Remove(k.Fingerprint, "admin"))
	if got := read(f.authorized()); got != before+"\n" {
		t.Fatalf("after removal: %q", got)
	}
	wantError(t, f.Remove(k.Fingerprint, "admin"), "no key with this fingerprint")
}

func TestPrivateKeyIsNeitherStoredNorRepeated(t *testing.T) {
	f := newFake(t)
	_, private := newKey(t, "oops")
	body := strings.Split(private, "\n")[3] // the first lines are the same in every key
	_, err := f.Add(private, "admin", false)
	wantError(t, err, "PRIVATE key")
	if strings.Contains(err.Error(), body) || strings.Contains(strings.Join(f.log, "\n"), body) {
		t.Fatal("key material repeated")
	}
	must(t, filepath.Walk(f.root, func(p string, i os.FileInfo, err error) error {
		if err == nil && i.Mode().IsRegular() && strings.Contains(read(p), body) {
			t.Errorf("key material in %s", p)
		}
		return nil
	}))
}

func TestRefused(t *testing.T) {
	f := newFake(t)
	good, _ := newKey(t, "a")
	short, _ := newKey(t, "s", "-t", "rsa", "-b", "1024")
	dsa := "ssh-dss AAAAB3NzaC1kc3MAAAACAQ== old"
	typ, blob, _ := strings.Cut(good, " ")
	for name, c := range map[string][2]string{
		"short RSA":      {short, "too short"},
		"DSA":            {dsa, "DSA"},
		"command":        {`command="/bin/echo a b" ` + good, "restrictions"},
		"cert authority": {"cert-authority " + good, "certificate authority"},
		"two lines":      {good + "\n" + good, "one key at a time"},
		"wrong type":     {"ssh-rsa " + blob, "not a public key"},
		"cut":            {typ + " " + blob[:30], "not a public key"},
		"PuTTY format":   {"---- BEGIN SSH2 PUBLIC KEY ----\nAAAA\n---- END SSH2 PUBLIC KEY ----", "PuTTYgen"},
		"nothing":        {"  \n", "Nothing"},
		"control":        {good + "\x1b[2J", "control characters"},
		"words":          {"hello there", "not a public key"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.Add(c[0], "admin", false)
			wantError(t, err, c[1])
			if read(f.authorized()) != "" {
				t.Fatal("something was written")
			}
		})
	}
	k, err := f.Add(`command="/bin/echo a b" `+good, "admin", true)
	must(t, err)
	if k.Options != `command="/bin/echo a b"` || k.Weak == "" {
		t.Fatalf("%+v", k)
	}
	wantError(t, f.PasswordOff("admin"), "no key that can log in")
}

func TestPasswordSwitch(t *testing.T) {
	f := newFake(t)
	wantError(t, f.PasswordOff("admin"), "no key that can log in")
	if _, err := os.Stat(f.conf()); err == nil {
		t.Fatal("configuration written without a key")
	}
	write(t, f.authorized(), "not a key\nssh-ed25519 AAAAbroken x\n")
	wantError(t, f.PasswordOff("admin"), "no key that can log in")
	write(t, f.authorized(), "")
	line, _ := newKey(t, "a")
	k, err := f.Add(line, "admin", false)
	must(t, err)
	must(t, f.PasswordOff("admin"))
	s, err := f.Status()
	must(t, err)
	if !s.PasswordOff || s.Password != "no" || s.Hook != "ours" || len(s.Changes) != 2 || !strings.Contains(s.Changes[0], "admin turned") {
		t.Fatalf("%+v", s)
	}
	wantError(t, f.Remove(k.Fingerprint, "admin"), "last key")
	// after a restart the configuration in memory is gone
	must(t, os.Remove(f.conf()))
	must(t, f.Start())
	if !strings.Contains(read(f.conf()), "PasswordAuthentication no") {
		t.Fatal("not applied at start")
	}
	// the marker deleted by hand: the way back in
	must(t, os.Remove(f.marker()))
	must(t, f.Start())
	if s, _ = f.Status(); s.Password != "yes" || s.Hook != "none" {
		t.Fatalf("%+v", s)
	}
	must(t, f.PasswordOff("admin"))
	// all keys deleted by hand: never locked out at the next start
	must(t, os.Remove(f.authorized()))
	wantError(t, f.Start(), "left ON")
	if s, _ = f.Status(); s.Password != "yes" {
		t.Fatalf("%+v", s)
	}
	must(t, f.PasswordOn("admin"))
}

func TestUninstallKeepsKeys(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	must(t, f.PasswordOff("admin"))
	must(t, f.Uninstall("MOS"))
	s, err := f.Status()
	must(t, err)
	if s.Password != "yes" || s.PasswordOff || s.Hook != "none" || len(s.Keys) != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestRejectedConfigurationComesBack(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	// sshd -t fails on an unknown word
	f.config(t, "PermitRootLogin yes\nNoSuchWord yes\n")
	if err := f.PasswordOff("admin"); err == nil {
		t.Fatal("accepted")
	}
	if _, err := os.Stat(f.conf()); err == nil || f.wantedOff() {
		t.Fatal("left behind")
	}
	// another line that wins over ours
	write(t, f.Config, "PasswordAuthentication yes\nInclude "+f.ConfDir+"/*.conf\n"+f.base()+"PermitRootLogin yes\nAuthorizedKeysFile "+f.SSHDir+"/authorized_keys\n")
	wantError(t, f.PasswordOff("admin"), "still allows the password")
	if _, err := os.Stat(f.conf()); err == nil || f.wantedOff() {
		t.Fatal("left behind")
	}
	// and on the way back: allowing the password again must not reload a broken configuration
	f.config(t, "PermitRootLogin yes\n")
	must(t, f.PasswordOff("admin"))
	f.config(t, "PermitRootLogin yes\nNoSuchWord yes\n")
	wantError(t, f.PasswordOn("admin"), "rejects its configuration")
	stillListens(t, f)
	if _, err := os.Stat(f.conf()); err != nil || !f.wantedOff() {
		t.Fatal("the choice did not stay as it was")
	}
}

func TestReloadFailureRestores(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	write(t, f.PidFile, "1000000000")
	if f.running() {
		t.Fatal("no such process")
	}
	sleep := exec.Command("sleep", "30")
	must(t, sleep.Start())
	defer sleep.Process.Kill()
	write(t, f.PidFile, strconv.Itoa(sleep.Process.Pid))
	f.Reload = []string{"false"}
	wantError(t, f.PasswordOff("admin"), "did not reload")
	if _, err := os.Stat(f.conf()); err == nil || f.wantedOff() {
		t.Fatal("left behind")
	}
}

func TestSettingsThatForbid(t *testing.T) {
	for extra, part := range map[string]string{
		"PermitRootLogin no\n":                                            "PermitRootLogin",
		"PermitRootLogin yes\nPubkeyAuthentication no\n":                  "PubkeyAuthentication",
		"PermitRootLogin yes\nAuthenticationMethods publickey,password\n": "AuthenticationMethods",
	} {
		f := newFake(t)
		line, _ := newKey(t, "a")
		_, err := f.Add(line, "admin", false)
		must(t, err)
		f.config(t, extra)
		wantError(t, f.PasswordOff("admin"), part)
	}
}

func TestStrictModes(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	must(t, os.Chmod(f.authorized(), 0o666))
	wantError(t, f.PasswordOff("admin"), "may be written by others")
}

func TestKeysInMemory(t *testing.T) {
	f := newFake(t)
	must(t, os.Remove(f.SSHDir))
	must(t, os.Mkdir(f.SSHDir, 0o700))
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	wantError(t, f.PasswordOff("admin"), "not on the boot stick")
}

func TestLinkMadeWhereSSHNeverRan(t *testing.T) {
	f := newFake(t)
	must(t, os.RemoveAll(f.Stick))
	must(t, os.Remove(f.SSHDir))
	s, err := f.Status()
	must(t, err)
	if _, err := os.Lstat(f.SSHDir); err == nil || !s.Persistent {
		t.Fatal("status wrote something")
	}
	line, _ := newKey(t, "a")
	_, err = f.Add(line, "admin", false)
	must(t, err)
	if to, _ := os.Readlink(f.SSHDir); to != f.Stick+"/root" {
		t.Fatal(to)
	}
}

func TestLinkedFileLeftAlone(t *testing.T) {
	f := newFake(t)
	write(t, f.root+"/elsewhere", "")
	must(t, os.Symlink(f.root+"/elsewhere", f.authorized()))
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	wantError(t, err, "not a plain file")
}

func TestOwnersBootScriptUntouched(t *testing.T) {
	f := newFake(t)
	must(t, os.MkdirAll(filepath.Dir(f.Hook), 0o700))
	write(t, f.Hook, "#!/bin/sh\necho mine\n")
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	must(t, f.PasswordOff("admin"))
	s, _ := f.Status()
	if read(f.Hook) != "#!/bin/sh\necho mine\n" || s.Hook != "foreign" || s.HookText == "" {
		t.Fatalf("%+v", s)
	}
	must(t, f.Uninstall("MOS"))
	if read(f.Hook) != "#!/bin/sh\necho mine\n" {
		t.Fatal("removed")
	}
}
