package sshaccess

// What must hold when a read or a write fails, a program does not come back, or
// the key file was changed by hand.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A file over the size limit stands for one that cannot be read just now.
var unreadable = strings.Repeat("x\n", maxFile)

func TestUnreadFilesAreNotWrittenOver(t *testing.T) {
	f := newFake(t)
	must(t, os.MkdirAll(f.Data, 0o700))
	write(t, f.records(), unreadable)
	write(t, f.changes(), unreadable)
	line, _ := newKey(t, "a")
	k, err := f.Add(line, "admin", false)
	wantError(t, err, "date could not be saved")
	if read(f.records()) != unreadable {
		t.Error("the record of dates was written over")
	}
	wantError(t, f.Remove(k.Fingerprint, "admin"), "could not be saved")
	if read(f.records()) != unreadable {
		t.Error("the record of dates was written over at removal")
	}
	if read(f.changes()) != unreadable {
		t.Error("the list of changes was written over")
	}
}

func TestDamagedRecordsStartAgain(t *testing.T) {
	f := newFake(t)
	must(t, os.MkdirAll(f.Data, 0o700))
	write(t, f.records(), "{half")
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	s, err := f.Status()
	must(t, err)
	if s.Keys[0].By != "admin" {
		t.Fatalf("%+v", s.Keys)
	}
}

func TestUnreadChoiceChangesNothing(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	k, err := f.Add(line, "admin", false)
	must(t, err)
	must(t, f.PasswordOff("admin"))
	// the folder of the choice cannot be looked into: not the same as no choice
	write(t, f.root+"/afile", "")
	f.Stick = f.root + "/afile"
	wantError(t, f.Start(), "could not be read")
	if _, err := os.Stat(f.conf()); err != nil {
		t.Error("the password was allowed")
	}
	if f.hookState() != "ours" {
		t.Error("the early hook was taken away")
	}
	wantError(t, f.Remove(k.Fingerprint, "admin"), "could not be read")
	s, err := f.Status()
	must(t, err)
	if !strings.Contains(strings.Join(s.Problems, " "), "could not be read") {
		t.Errorf("nothing said: %v", s.Problems)
	}
}

// A line whose start reads like a key, which OpenSSH does not accept.
const hollow = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 cut off"

func TestLastKeyOpenSSHAccepts(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	k, err := f.Add(line, "admin", false)
	must(t, err)
	must(t, f.PasswordOff("admin"))
	write(t, f.authorized(), read(f.authorized())+hollow+"\n")
	wantError(t, f.Remove(k.Fingerprint, "admin"), "last key")
	if !strings.Contains(read(f.authorized()), line) {
		t.Fatal("removed")
	}
}

func TestLastKeyInAFileSSHDoesNotRead(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	other, _ := newKey(t, "b")
	k, err := f.Add(line, "admin", false)
	must(t, err)
	write(t, f.authorized()+"2", other+"\n")
	write(t, f.Config, "Include "+f.ConfDir+"/*.conf\n"+f.base()+"PermitRootLogin yes\nAuthorizedKeysFile "+f.SSHDir+"/authorized_keys\n")
	f.reread(t)
	must(t, f.PasswordOff("admin"))
	wantError(t, f.Remove(k.Fingerprint, "admin"), "last key")
}

func TestNoWorkingKeyIsSaid(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	must(t, f.PasswordOff("admin"))
	write(t, f.authorized(), "restrict "+line+"\n")
	s, err := f.Status()
	must(t, err)
	if !strings.Contains(strings.Join(s.Problems, " "), "no key can log in") {
		t.Fatalf("nothing said: %v", s.Problems)
	}
}

// hookCloses runs the early hook on the fake's stick and reports whether it
// turned login with the password off.
func hookCloses(t *testing.T, f *fake) bool {
	t.Helper()
	d := t.TempDir()
	script := strings.ReplaceAll(strings.ReplaceAll(hookText, "/boot/config/ssh", f.Stick), "/etc/ssh/sshd_config.d", d+"/conf.d")
	write(t, d+"/boot.sh", script)
	out, err := exec.Command("/bin/sh", d+"/boot.sh").CombinedOutput()
	if err != nil || len(out) != 0 {
		t.Fatalf("%v: %s", err, out)
	}
	written := read(d + "/conf.d/" + confName)
	if written == "" {
		return false
	}
	// comments aside, what the hook writes is what the plugin writes
	for _, line := range strings.Split(confText, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") && !strings.Contains(written, line+"\n") {
			t.Fatalf("the hook wrote %q, without %q", written, line)
		}
	}
	return true
}

// The early hook runs before the plugin, when no server can be asked: it closes
// the password only while the key files are those the server last accepted a key from.
func TestHookFollowsTheServer(t *testing.T) {
	a, _ := newKey(t, "a b c")
	b, _ := newKey(t, "b")
	f := newFake(t)
	ka, err := f.Add(a, "admin", false)
	must(t, err)
	want := func(closed bool, when string) {
		t.Helper()
		if got := hookCloses(t, f); got != closed {
			t.Fatalf("%s: password closed: %v, want %v", when, got, closed)
		}
	}
	want(false, "before anything")
	must(t, f.PasswordOff("admin"))
	want(true, "switched off")
	_, err = f.Add(b, "admin", false)
	must(t, err)
	want(true, "a key added here")
	must(t, f.Remove(ka.Fingerprint, "admin"))
	want(true, "a key removed here")
	kept := read(f.authorized())
	write(t, f.authorized(), "restrict "+kept)
	want(false, "the file changed by hand")
	wantError(t, f.Start(), "left ON")
	want(false, "no key counts any more")
	write(t, f.authorized(), kept)
	must(t, f.Start())
	want(true, "and counts again")
	must(t, os.Remove(f.authorized()))
	want(false, "the file deleted")

	// the only key in the second file
	write(t, f.authorized()+"2", a+"\n")
	must(t, f.Start())
	want(true, "authorized_keys2 alone")
	must(t, f.PasswordOn("admin"))
	want(false, "switched on")
}

func TestHalfARemovalIsSaidAndNoted(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	k, err := f.Add(line, "admin", false)
	must(t, err)
	// authorized_keys2 is a link: read, never written
	write(t, f.root+"/elsewhere", line+"\n")
	must(t, os.Symlink(f.root+"/elsewhere", f.authorized()+"2"))
	err = f.Remove(k.Fingerprint, "admin")
	wantError(t, err, "removed from authorized_keys, but not from authorized_keys2")
	if !strings.Contains(read(f.changes()), "removed the key "+k.Fingerprint+" from authorized_keys only") {
		t.Errorf("not noted: %s", read(f.changes()))
	}
}

// quickly fails the test if a call does not come back.
func quickly(t *testing.T, call func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		return err
	case <-time.After(15 * time.Second):
		t.Fatal("did not come back within 15 seconds")
		return nil
	}
}

func TestProgramsThatDoNotComeBack(t *testing.T) {
	short(t)
	f := newFake(t)
	line, _ := newKey(t, "a")
	stuck := f.root + "/stuck"
	must(t, os.WriteFile(stuck, []byte("#!/bin/sh\nsleep 40\n"), 0o700))
	f.Keygen = stuck
	if err := quickly(t, func() error { _, err := f.Add(line, "admin", false); return err }); err == nil {
		t.Fatal("added unchecked")
	}
	if read(f.authorized()) != "" {
		t.Fatal("written")
	}
}

// A reload script that leaves a child holding its output.
func TestReloadWithAChildLeft(t *testing.T) {
	short(t)
	f := newFake(t)
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	sleep := exec.Command("sleep", "60")
	must(t, sleep.Start())
	defer sleep.Process.Kill()
	write(t, f.PidFile, strconv.Itoa(sleep.Process.Pid))
	child := filepath.Join(f.root, "child")
	f.Reload = []string{"/bin/sh", "-c", "sleep 40 & echo $! >" + child + "; sleep 0.1; echo " + strconv.Itoa(sleep.Process.Pid) + " >" + f.PidFile}
	defer func() {
		if pid, err := strconv.Atoi(strings.TrimSpace(read(child))); err == nil {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
			}
		}
	}()
	must(t, quickly(t, func() error { return f.PasswordOff("admin") }))
}

// short makes the limits short for one test.
func short(t *testing.T) {
	tool, reload, pipe := toolLimit, reloadLimit, pipeLimit
	toolLimit, reloadLimit, pipeLimit = time.Second, time.Second, time.Second
	t.Cleanup(func() { toolLimit, reloadLimit, pipeLimit = tool, reload, pipe })
}

func (f *fake) wantedOff() bool {
	off, err := f.choice()
	return off || err != nil
}

func TestNoDanglingLink(t *testing.T) {
	f := newFake(t)
	must(t, os.Remove(f.SSHDir))
	write(t, f.root+"/afile", "")
	f.Stick = f.root + "/afile" // no folder can be made under it
	if err := f.PasswordOff("admin"); err == nil {
		t.Fatal("switched off")
	}
	if _, err := os.Lstat(f.SSHDir); err == nil {
		t.Fatal("a link to nothing was left")
	}
}

func TestCommentAboutPrivateKeys(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "not the private key")
	_, err := f.Add(line, "admin", false)
	must(t, err)
}

// unsynced makes every sync of a folder fail, as a stick that goes away does.
func unsynced(t *testing.T) {
	old := syncDir
	syncDir = func(string) error { return errors.New("the stick is gone") }
	t.Cleanup(func() { syncDir = old })
}

func TestUnconfirmedWriteLeavesNothingHalfDone(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	unsynced(t)
	wantError(t, f.PasswordOff("admin"), "could not be confirmed")
	if _, err := os.Stat(f.conf()); err == nil || f.wantedOff() {
		t.Fatal("left behind")
	}
	other, _ := newKey(t, "b")
	_, err = f.Add(other, "admin", false)
	wantError(t, err, "could not be confirmed")
	if strings.Contains(err.Error(), "was not saved") || !strings.Contains(read(f.changes()), "added the key") {
		t.Fatalf("said or noted wrongly: %v", err)
	}
	wantError(t, removeFile(f.authorized()), "could not be confirmed")
}

func TestUnconfirmedChoiceIsTakenBack(t *testing.T) {
	f := newFake(t)
	line, _ := newKey(t, "a")
	_, err := f.Add(line, "admin", false)
	must(t, err)
	old := syncDir
	syncDir = func(dir string) error {
		if dir == f.Stick {
			return errors.New("the stick is gone")
		}
		return old(dir)
	}
	t.Cleanup(func() { syncDir = old })
	wantError(t, f.PasswordOff("admin"), "the password stays allowed")
	if _, err := os.Stat(f.conf()); err == nil || f.wantedOff() {
		t.Fatal("left behind")
	}
}
