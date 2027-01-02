package sshaccess

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Manager holds the places the program works on; tests point them elsewhere.
type Manager struct {
	SSHDir   string // /root/.ssh, a link to Stick/root on MOS
	Stick    string // /boot/config/ssh
	Boot     string // /boot: what is under it survives a restart
	ConfDir  string // /etc/ssh/sshd_config.d
	Data     string // the plugin's folder on the stick
	Hook     string // /boot/optional/scripts/boot.sh
	Network  string // MOS's network settings, read only
	HostKeys string // /etc/ssh
	PidFile  string
	RunDir   string
	SSHD     string
	Config   string // another sshd_config, for tests
	Keygen   string
	Reload   []string
	Log      func(string)
	Notify   func(title, message string)
	Now      func() time.Time
}

// MOS returns the places of a MOS server.
func MOS() *Manager {
	return &Manager{
		SSHDir: "/root/.ssh", Stick: "/boot/config/ssh", Boot: "/boot", ConfDir: "/etc/ssh/sshd_config.d",
		Data: "/boot/optional/plugins/ssh-access", Hook: "/boot/optional/scripts/boot.sh",
		Network: "/boot/config/network.json", HostKeys: "/etc/ssh", PidFile: "/run/sshd.pid", RunDir: "/run",
		SSHD: "/usr/sbin/sshd", Keygen: "/usr/bin/ssh-keygen", Reload: []string{"/etc/init.d/ssh", "reload"},
		Now: time.Now,
	}
}

const confName = "00-mos-ssh-access.conf" // read first: sshd takes the first value it meets

const confText = `# Written by the SSH Access plugin: login with the password is off.
# To allow it again: the plugin's page, or delete /boot/config/ssh/password-login-off
# and restart the server.
PasswordAuthentication no
KbdInteractiveAuthentication no
`

const markerText = `While this file exists, the SSH Access plugin keeps login with the password off.
Locked out? Delete this file (on the server, or with the USB stick in another
computer) and restart the server. The web terminal of MOS works without SSH.
`

// The early hook. MOS starts the SSH server before it installs plugins; boot.sh
// runs before both.
const hookText = `#!/bin/sh
# mos-ssh-access hook: keeps login with the password off from the start of the SSH
# server, before plugins load. Written and removed by the SSH Access plugin.
# Only while the key files are as they were when the SSH server last accepted a key from them.
if [ -f /boot/config/ssh/password-login-off ] && [ -s /boot/config/ssh/password-login-off.sha256 ] &&
	(cd /boot/config/ssh/root 2>/dev/null && /usr/bin/sha256sum -c --status /boot/config/ssh/password-login-off.sha256 2>/dev/null); then
	/bin/mkdir -p /etc/ssh/sshd_config.d
	printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' >/etc/ssh/sshd_config.d/00-mos-ssh-access.conf
fi
`

func (m *Manager) marker() string  { return filepath.Join(m.Stick, "password-login-off") }
func (m *Manager) seal() string    { return m.marker() + ".sha256" }
func (m *Manager) conf() string    { return filepath.Join(m.ConfDir, confName) }
func (m *Manager) records() string { return filepath.Join(m.Data, "keys.json") }
func (m *Manager) changes() string { return filepath.Join(m.Data, "changes.log") }

// Lock lets one change run at a time.
func (m *Manager) Lock() (func(), error) {
	f, err := os.OpenFile(filepath.Join(m.RunDir, "mos-ssh-access.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for range 100 {
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return func() { f.Close() }, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	f.Close()
	return nil, fmt.Errorf("another change is still running: %w", err)
}

// keyDir gives the folder sshd reads root's keys from, and whether it survives a
// restart. create makes MOS's link where there is none, as MOS's ssh start does.
func (m *Manager) keyDir(create bool) (dir string, persistent bool, err error) {
	stick := filepath.Join(m.Stick, "root")
	if _, err := os.Lstat(m.SSHDir); errors.Is(err, fs.ErrNotExist) {
		if !create {
			return stick, true, nil
		}
		// in turn: no link to a folder that could not be made
		if err := os.MkdirAll(stick, 0o700); err != nil {
			return "", false, err
		}
		if err := os.Symlink(stick, m.SSHDir); err != nil {
			return "", false, err
		}
	} else if err != nil {
		return "", false, err
	}
	dir, err = filepath.EvalSymlinks(m.SSHDir)
	if err != nil {
		return "", false, err
	}
	boot, err := filepath.EvalSymlinks(m.Boot)
	if err != nil {
		return "", false, err
	}
	return dir, strings.HasPrefix(dir, boot+string(filepath.Separator)), nil
}

type listed struct {
	Key
	File  string `json:"file"`
	Added string `json:"added,omitempty"` // empty: put there without this page
	By    string `json:"by,omitempty"`
}

type record struct {
	Added string `json:"added"`
	By    string `json:"by"`
}

// readRecords gives who added which key and when. A missing or damaged file
// starts again; one that cannot be read is an error, so it is not written over.
func (m *Manager) readRecords() (map[string]record, error) {
	r := map[string]record{}
	data, err := readSmall(m.records())
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if json.Unmarshal(data, &r) != nil || r == nil {
		r = map[string]record{}
	}
	return r, nil
}

func (m *Manager) writeRecords(r map[string]record) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.Data, 0o700); err != nil {
		return err
	}
	return writeFile(m.records(), data)
}

var keyFiles = []string{"authorized_keys", "authorized_keys2"}

func (m *Manager) keys() ([]listed, error) {
	dir, _, err := m.keyDir(false)
	if err != nil {
		return nil, err
	}
	rec, _ := m.readRecords() // Status says when they cannot be read
	all := []listed{}
	for _, name := range keyFiles {
		keys, _, err := readKeys(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			all = append(all, listed{Key: k, File: name, Added: rec[k.Fingerprint].Added, By: rec[k.Fingerprint].By})
		}
	}
	return all, nil
}

// logChange records who did what, without key contents: in the system log and in
// a short file on the stick, because the system log is in memory.
func (m *Manager) logChange(by, what string) {
	line := by + " " + what
	if m.Log != nil {
		m.Log(line)
	}
	data, err := readSmall(m.changes())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// writing now would drop the earlier lines
		if m.Log != nil {
			m.Log("the change could not be noted on the stick: " + err.Error())
		}
		return
	}
	lines := strings.SplitAfter(string(data)+m.Now().Format("2006-01-02 15:04")+"  "+line+"\n", "\n")
	if len(lines) > 101 {
		lines = lines[len(lines)-101:]
	}
	err = os.MkdirAll(m.Data, 0o700)
	if err == nil {
		err = writeFile(m.changes(), []byte(strings.Join(lines, "")))
	}
	if err != nil && m.Log != nil {
		m.Log("the change could not be noted on the stick: " + err.Error())
	}
}

// Add puts one pasted key at the end of authorized_keys; what is there stays as it is.
func (m *Manager) Add(text, by string, withOptions bool) (Key, error) {
	k, line, err := CheckPasted(m.Keygen, text, withOptions)
	if err != nil {
		return k, err
	}
	have, err := m.keys()
	if err != nil {
		return k, err
	}
	for _, h := range have {
		if h.Fingerprint == k.Fingerprint {
			return k, fmt.Errorf("This key is already there (%s, comment %q). Remove it first if you want to change it.", h.File, h.Comment)
		}
	}
	dir, _, err := m.keyDir(true)
	if err != nil {
		return k, err
	}
	path := filepath.Join(dir, "authorized_keys")
	_, old, err := readKeys(path)
	if err != nil {
		return k, err
	}
	data := bytes.Clone(old)
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	data = append(data, line+"\n"...)
	if len(data) > maxFile {
		return k, fmt.Errorf("The key was not added: %s would grow past 1 MiB, more than is read.", path)
	}
	// asked before the write: a line added at the end leaves the noted key as it was
	sealed := m.sealed()
	var unsure error
	if err := writeFile(path, data); errors.Is(err, errUnconfirmed) {
		unsure = fmt.Errorf("The key is in the file, but %w", err)
	} else if err != nil {
		return k, fmt.Errorf("The key was not saved: %w", err)
	}
	m.logChange(by, "added the key "+k.Fingerprint+" ("+k.Type+")")
	if off, err := m.choice(); err == nil && off {
		if sealed && !m.running() {
			if err := m.writeSeal(); err != nil && m.Log != nil {
				m.Log("after a restart the password is accepted until plugins have loaded: " + err.Error())
			}
		} else {
			m.reseal()
		}
	}
	rec, err := m.readRecords()
	if err == nil {
		rec[k.Fingerprint] = record{Added: m.Now().Format("2006-01-02 15:04"), By: by}
		err = m.writeRecords(rec)
	}
	if unsure != nil {
		return k, unsure
	}
	if err != nil {
		return k, fmt.Errorf("The key was added, but its date could not be saved: %w", err)
	}
	return k, nil
}

// candidates gives the keys of root's files that could be a way in: no
// restrictions and not of a kind that is refused here. A key may be in several
// lines; the server goes by the first it reads that lets the login through. A
// first line without restrictions always does, so the key counts. With
// restrictions first, what a login gets cannot be told, so it does not count.
// notes say why a key or a file does not count.
func (m *Manager) candidates(dir string, e map[string]string) (keys []Key, notes []string, err error) {
	order, err := m.readOrder(e)
	if err != nil {
		return nil, nil, err
	}
	type line struct {
		open bool
		file string
	}
	first := map[string]line{}
	for _, path := range order {
		found, _, err := readKeys(path)
		if err != nil {
			return nil, nil, err
		}
		if len(found) == 0 {
			continue
		}
		ignored := safeForSSHD(path, uint32(os.Getuid()))
		if ignored != nil {
			notes = append(notes, ignored.Error())
		}
		for _, k := range found {
			if _, ok := first[k.Fingerprint]; !ok {
				first[k.Fingerprint] = line{k.Weak == "" && ignored == nil, path}
			}
		}
	}
	seen := map[string]bool{}
	for _, name := range keyFiles {
		found, _, err := readKeys(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, err
		}
		for _, k := range found {
			if k.Weak != "" || seen[k.Fingerprint] {
				continue
			}
			seen[k.Fingerprint] = true
			switch at, ok := first[k.Fingerprint]; {
			case at.open:
				keys = append(keys, k)
			case ok:
				notes = append(notes, "The key "+k.Fingerprint+" does not count: the first line the SSH server reads for it, in "+at.file+", has restrictions or is in a file it ignores")
			}
		}
	}
	return keys, notes, nil
}

// current makes the running server read what is on disk, so that its answers are
// about the configuration as it is.
func (m *Manager) current() (map[string]string, error) {
	if _, err := m.sshd("-t"); err != nil {
		return nil, fmt.Errorf("The SSH server rejects its configuration: %w", err)
	}
	if err := m.reload(); err != nil {
		return nil, err
	}
	return m.effective()
}

// lastWayIn reports that taking out the key with this fingerprint may leave no
// way in: no other key is sure to log in, and this one may.
func (m *Manager) lastWayIn(dir string, persistent bool, fingerprint string) (bool, error) {
	// what speaks against switching off also leaves "another key logs in" unsure
	if err := m.allowed(dir, persistent); err != nil {
		return false, err
	}
	e, err := m.current()
	if err != nil {
		return false, err
	}
	counted, _, err := m.candidates(dir, e)
	if err != nil {
		return false, err
	}
	keys := slices.Clone(counted)
	// a line with restrictions may still give a login: from where it cannot be
	// asked, so it is taken to do so
	this := false
	for _, name := range keyFiles {
		found, _, err := readKeys(filepath.Join(dir, name))
		if err != nil {
			return false, err
		}
		for _, k := range found {
			if k.Fingerprint != fingerprint {
				continue
			}
			this = this || k.Options != ""
			if !slices.ContainsFunc(keys, func(c Key) bool { return c.Fingerprint == fingerprint }) {
				keys = append(keys, k) // asked about too: the server may know better
			}
		}
	}
	other := false
	err = m.ask(e, keys, true, func(fp string) bool {
		if fp == fingerprint {
			this = true
		} else if slices.ContainsFunc(counted, func(c Key) bool { return c.Fingerprint == fp }) {
			other = true
		}
		return other
	})
	return this && !other, err
}

// reseal notes which key files the server accepts a key from, for the early hook;
// without an accepted key the note goes, and the hook leaves the password on.
func (m *Manager) reseal() {
	// a stopped server cannot be asked: the note stays while the files are the noted ones
	if !m.running() && m.sealed() {
		return
	}
	err := func() error {
		dir, _, err := m.keyDir(false)
		if err != nil {
			return err
		}
		e, err := m.current()
		if err != nil {
			return err
		}
		return m.gettingIn(dir, e, true)
	}()
	if err == nil {
		err = m.writeSeal()
	} else {
		err = errors.Join(err, removeFile(m.seal()))
	}
	if err != nil && m.Log != nil {
		m.Log("after a restart the password is accepted until plugins have loaded: " + err.Error())
	}
}

func (m *Manager) writeSeal() error {
	text, err := m.sealText()
	if err != nil {
		return err
	}
	return writeFile(m.seal(), text)
}

// sealed says whether the key files are those the note was made of.
func (m *Manager) sealed() bool {
	noted, err := readSmall(m.seal())
	if err != nil || len(noted) == 0 {
		return false
	}
	now, err := m.sealText()
	return err == nil && bytes.Equal(noted, now)
}

func (m *Manager) sealText() ([]byte, error) {
	dir, _, err := m.keyDir(false)
	if err != nil {
		return nil, err
	}
	var sums strings.Builder
	for _, name := range keyFiles {
		_, data, err := readKeys(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		if data != nil {
			fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
		}
	}
	return []byte(sums.String()), nil
}

// Remove takes every line with this key out of root's key files.
func (m *Manager) Remove(fingerprint, by string) error {
	have, err := m.keys()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(have, func(h listed) bool { return h.Fingerprint == fingerprint }) {
		return errors.New("There is no key with this fingerprint. Reload the page: the list may be old.")
	}
	dir, persistent, err := m.keyDir(false)
	if err != nil {
		return err
	}
	off, err := m.choice()
	if err != nil {
		return fmt.Errorf("Whether login with the password is off could not be read, so no key was removed: %w", err)
	}
	if off {
		defer m.reseal() // the files change below
		last, err := m.lastWayIn(dir, persistent, fingerprint)
		if err != nil {
			return fmt.Errorf("No key was removed, because it could not be checked that another one still logs in: %w", err)
		}
		if last {
			return errors.New("No other key here is sure to log in, so this may be the last key that can, and login with the password is off. Allow the password first, or add a key without restrictions.")
		}
	}
	var done []string
	var unsure error
	for _, name := range keyFiles {
		path := filepath.Join(dir, name)
		_, old, err := readKeys(path)
		if err == nil {
			var kept []string
			lines := strings.SplitAfter(string(old), "\n")
			for _, line := range lines {
				if k, ok := ParseLine(line); !ok || k.Fingerprint != fingerprint {
					kept = append(kept, line)
				}
			}
			if len(kept) == len(lines) {
				continue
			}
			err = writeFile(path, []byte(strings.Join(kept, "")))
			if errors.Is(err, errUnconfirmed) {
				unsure, err = fmt.Errorf("The key was removed, but %w", err), nil
			}
		}
		if err != nil {
			if len(done) == 0 {
				return fmt.Errorf("The key was not removed: %w", err)
			}
			from := strings.Join(done, ", ")
			m.logChange(by, "removed the key "+fingerprint+" from "+from+" only")
			return fmt.Errorf("The key was removed from %s, but not from %s, so it may still log in: %w", from, name, err)
		}
		done = append(done, name)
	}
	m.logChange(by, "removed the key "+fingerprint)
	rec, err := m.readRecords()
	if err == nil {
		delete(rec, fingerprint)
		err = m.writeRecords(rec)
	}
	if unsure != nil {
		return unsure
	}
	if err != nil {
		return fmt.Errorf("The key was removed, but the record of dates could not be saved: %w", err)
	}
	return nil
}

// choice says whether login with the password was switched off. An error means
// it is not known, which is not the same as "no".
func (m *Manager) choice() (off bool, err error) {
	_, err = os.Lstat(m.marker())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// sshd runs the server program in a test mode. Without host keys (SSH never
// started) it gets one that is thrown away.
func (m *Manager) sshd(args ...string) (string, error) {
	// -t and -T ask for this folder, which only MOS's ssh start makes
	if m.RunDir == "/run" {
		if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
			return "", err
		}
	}
	if pubs, _ := filepath.Glob(filepath.Join(m.HostKeys, "ssh_host_*_key")); len(pubs) == 0 {
		tmp, err := os.MkdirTemp(m.RunDir, "ssh-access-*")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(tmp)
		key := filepath.Join(tmp, "key")
		gen, wait, done := bounded(toolLimit, m.Keygen, "-q", "-t", "ed25519", "-N", "", "-f", key)
		defer done()
		if out, err := gen.CombinedOutput(); wait(err) != nil {
			return "", fmt.Errorf("ssh-keygen: %v: %s", err, out)
		}
		args = append(args, "-h", key)
	}
	if m.Config != "" {
		args = append(args, "-f", m.Config)
	}
	var out, errOut bytes.Buffer
	cmd, wait, done := bounded(toolLimit, m.SSHD, args...)
	defer done()
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := wait(cmd.Run()); err != nil {
		return "", fmt.Errorf("sshd: %v: %s", err, strings.TrimSpace(errOut.String()))
	}
	return out.String(), nil
}

// effective is what the SSH server would do for a login as root.
func (m *Manager) effective() (map[string]string, error) {
	out, err := m.sshd("-T", "-C", "user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22")
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		k, v, _ := strings.Cut(line, " ")
		if _, seen := values[k]; !seen {
			values[k] = v
		} else if k == "listenaddress" || k == "allowusers" || k == "denyusers" {
			values[k] += " " + v
		}
	}
	return values, nil
}

func (m *Manager) running() bool {
	data, err := readSmall(m.PidFile)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	return err == nil && pid > 1 && syscall.Kill(pid, 0) == nil
}

func (m *Manager) reload() error {
	if !m.running() {
		return nil // SSH is off: the file is read when it starts
	}
	// a server told to start over with a configuration it rejects does not come back
	if _, err := m.sshd("-t"); err != nil {
		return fmt.Errorf("The SSH server was not reloaded, because it rejects its configuration: %w", err)
	}
	before, err := os.Stat(m.PidFile)
	if err != nil {
		return fmt.Errorf("the SSH server's process file could not be read: %w", err)
	}
	// open sessions are processes of their own and stay
	cmd, wait, done := bounded(reloadLimit, m.Reload[0], m.Reload[1:]...)
	defer done()
	out, err := cmd.CombinedOutput()
	if err = wait(err); err != nil {
		return fmt.Errorf("the SSH server did not reload: %v: %s", err, strings.TrimSpace(string(out)))
	}
	// The server writes its pid file anew once it listens with what it has just
	// read. Until then a question would be answered from the old configuration,
	// and a second reload would be lost.
	for range 100 {
		time.Sleep(100 * time.Millisecond)
		now, err := os.Stat(m.PidFile)
		if err == nil && (!os.SameFile(before, now) || !now.ModTime().Equal(before.ModTime())) && m.running() {
			return nil
		}
	}
	return errors.New("the SSH server did not come back after its reload")
}

// apply writes or removes the plugin's own configuration file, has sshd check the
// whole configuration and reloads. On any failure the old file comes back.
func (m *Manager) apply(off bool, confirm ...func(e map[string]string) error) (err error) {
	old, err := readSmall(m.conf())
	if errors.Is(err, fs.ErrNotExist) {
		old = nil
	} else if err != nil {
		return err
	}
	if !off && old == nil {
		return nil // nothing of ours to take away
	}
	if off {
		if err := os.MkdirAll(m.ConfDir, 0o755); err != nil {
			return err
		}
	}
	told := false // whether the server has been asked to take up the new state
	defer func() {
		if err != nil {
			err = errors.Join(err, restore(m.conf(), old))
			if told {
				err = errors.Join(err, m.reload())
			}
		}
	}()
	if off {
		err = writeFile(m.conf(), []byte(confText))
	} else {
		err = removeFile(m.conf())
	}
	if err != nil {
		return err
	}
	if _, err := m.sshd("-t"); err != nil {
		return fmt.Errorf("The SSH server rejects its configuration, so nothing was changed: %w", err)
	}
	if off {
		e, err := m.effective()
		if err != nil {
			return err
		}
		if e["passwordauthentication"] != "no" || e["kbdinteractiveauthentication"] != "no" {
			return errors.New("Another line of the SSH configuration still allows the password, so nothing was changed. Look in /etc/ssh/sshd_config and sshd_config.d.")
		}
		told = true
		if err := m.reload(); err != nil {
			return err
		}
		for _, check := range confirm {
			if err := check(e); err != nil {
				return err
			}
		}
		return nil
	}
	told = true
	return m.reload()
}

var errNoKey = errors.New("There is no key that can log in. Add one first: a key without restrictions, Ed25519 or RSA of at least 2048 bits, which the SSH server accepts.")

// overridden says where a Match block would treat other clients in another way.
func (m *Manager) overridden() (string, error) {
	file := m.Config
	if file == "" {
		file = "/etc/ssh/sshd_config"
	}
	return matchBlock(file, filepath.Dir(file), false, 0)
}

// allowed says why login with the password must not be turned off, or nil, as
// far as files and settings tell; whether a key gets in is the server's to say.
func (m *Manager) allowed(dir string, persistent bool) error {
	if !persistent {
		return fmt.Errorf("%s is not on the boot stick, so the keys in it are gone after a restart. MOS normally links it to the stick; something else made it a folder in memory (ex. a line in boot.sh).", m.SSHDir)
	}
	where, err := m.overridden()
	if err != nil {
		return fmt.Errorf("The SSH configuration could not be read for Match blocks: %w", err)
	}
	if where != "" {
		return errors.New("Login with the password cannot be called off for everybody: " + where + ", so other addresses or users may be treated differently. Take that line out first.")
	}
	e, err := m.effective()
	if err != nil {
		return err
	}
	switch {
	case strings.Contains(e["allowusers"]+" "+e["denyusers"], "@"):
		return errors.New("The SSH configuration lets users in by the address they come from (AllowUsers or DenyUsers with @), so a key that works from the server itself may not work from yours. Take the address out first.")
	case e["pubkeyauthentication"] != "yes":
		return errors.New("The SSH configuration does not allow login with keys (PubkeyAuthentication).")
	case !slices.Contains([]string{"yes", "without-password", "prohibit-password"}, e["permitrootlogin"]):
		return errors.New("The SSH configuration does not let root log in with a key (PermitRootLogin " + e["permitrootlogin"] + ").")
	case e["authenticationmethods"] != "" && e["authenticationmethods"] != "any" &&
		!slices.Contains(strings.Fields(e["authenticationmethods"]), "publickey"):
		return errors.New("The SSH configuration asks for more than a key (AuthenticationMethods " + e["authenticationmethods"] + ").")
	}
	return nil
}

// gettingIn is nil if the running server accepts one of the keys.
func (m *Manager) gettingIn(dir string, e map[string]string, settle bool) error {
	keys, notes, err := m.candidates(dir, e)
	if err != nil {
		return err
	}
	found := false
	if len(keys) > 0 {
		if err := m.ask(e, keys, settle, func(string) bool { found = true; return true }); err != nil {
			return err
		}
	}
	if found {
		return nil
	}
	if len(notes) > 0 {
		return fmt.Errorf("%w %s", errNoKey, strings.Join(notes, ". "))
	}
	if len(keys) > 0 {
		return fmt.Errorf("%w The server was asked and refused every key here (ex. a key size or type it does not take, or a list of revoked keys).", errNoKey)
	}
	return errNoKey
}

// seen is allowed and gettingIn for showing: the answer is kept while nothing it rests on
// changes, so that the page's refreshes do not keep asking the server.
func (m *Manager) seen() error {
	dir, persistent, err := m.keyDir(false)
	if err != nil {
		return err
	}
	if err := m.allowed(dir, persistent); err != nil {
		return err
	}
	e, err := m.effective()
	if err != nil {
		return err
	}
	file, sum := filepath.Join(m.RunDir, "mos-ssh-access.asked"), m.stateSum(dir, e)
	var last struct {
		Sum, Why string
		At       int64
	}
	if data, err := readSmall(file); err == nil && json.Unmarshal(data, &last) == nil && last.Sum == sum {
		// a "no" is asked again soon: it may only be the server holding back
		age := m.Now().Unix() - last.At
		if last.Why == "" && age < 600 {
			return nil
		}
		if last.Why != "" && age < 60 {
			return errors.New(last.Why)
		}
	}
	why := m.gettingIn(dir, e, false)
	last.Sum, last.At, last.Why = sum, m.Now().Unix(), ""
	if why != nil {
		last.Why = why.Error()
	}
	if data, err := json.Marshal(last); err == nil {
		if err := writeFile(file, data); err != nil && m.Log != nil {
			m.Log("the server's answer could not be kept: " + err.Error())
		}
	}
	return why
}

// stateSum changes when the server might answer differently.
func (m *Manager) stateSum(dir string, e map[string]string) string {
	h := sha256.New()
	names := slices.Sorted(maps.Keys(e))
	for _, n := range names {
		fmt.Fprintln(h, n, e[n])
	}
	files := []string{m.PidFile, e["revokedkeys"]}
	order, _ := m.readOrder(e) // gettingIn says why when it cannot be told
	files = append(files, order...)
	for _, name := range keyFiles {
		files = append(files, filepath.Join(dir, name))
	}
	for _, f := range files {
		st, err := os.Stat(f)
		if err == nil {
			fmt.Fprintln(h, f, st.Size(), st.Mode(), st.ModTime().UnixNano())
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (m *Manager) hookState() string {
	data, err := readSmall(m.Hook)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "none"
	case err == nil && string(data) == hookText:
		return "ours"
	}
	return "foreign" // the owner's own script: never touched
}

func (m *Manager) setHook(on bool) error {
	state := m.hookState()
	switch {
	case on && state == "none":
		if err := os.MkdirAll(filepath.Dir(m.Hook), 0o700); err != nil {
			return err
		}
		return writeFile(m.Hook, []byte(hookText))
	case !on && state == "ours":
		return removeFile(m.Hook)
	}
	return nil
}

// off writes the choice into the server and keeps it only if a key still gets in
// with it, as asked of the reloaded server.
func (m *Manager) off() error {
	dir, persistent, err := m.keyDir(true)
	if err != nil {
		return err
	}
	if err := m.allowed(dir, persistent); err != nil {
		return err
	}
	e, err := m.effective()
	if err != nil {
		return err
	}
	if keys, notes, err := m.candidates(dir, e); err != nil {
		return err
	} else if len(keys) == 0 && len(notes) > 0 {
		return fmt.Errorf("%w %s", errNoKey, strings.Join(notes, ". "))
	} else if len(keys) == 0 {
		return errNoKey
	}
	return m.apply(true, func(e map[string]string) error { return m.gettingIn(dir, e, true) })
}

// keepOff writes the choice into a server that is not running and cannot be
// asked. Only for key files it accepted a key from before (sealed).
func (m *Manager) keepOff() error {
	dir, persistent, err := m.keyDir(false)
	if err != nil {
		return err
	}
	if err := m.allowed(dir, persistent); err != nil {
		return err
	}
	e, err := m.effective()
	if err != nil {
		return err
	}
	keys, _, err := m.candidates(dir, e)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errNoKey
	}
	return m.apply(true)
}

// PasswordOff turns login with the password off, if a key can log in.
func (m *Manager) PasswordOff(by string) error {
	if err := os.MkdirAll(m.Stick, 0o700); err != nil {
		return err
	}
	if err := m.off(); err != nil {
		return err
	}
	if err := writeFile(m.marker(), []byte(markerText)); err != nil {
		return errors.Join(fmt.Errorf("The choice could not be saved on the stick, so the password stays allowed: %w", err), m.apply(false), removeFile(m.marker()))
	}
	m.logChange(by, "turned login with the password off")
	if err := errors.Join(m.writeSeal(), m.setHook(true)); err != nil {
		return fmt.Errorf("Login with the password is off, but the early hook could not be written, so after a restart it is open until plugins load: %w", err)
	}
	return nil
}

// PasswordOn allows the password again.
func (m *Manager) PasswordOn(by string) error {
	// the configuration first: if sshd refuses, the choice stays as it was
	if err := m.apply(false); err != nil {
		return err
	}
	if err := errors.Join(m.setHook(false), removeFile(m.marker()), removeFile(m.seal())); err != nil {
		return err
	}
	m.logChange(by, "allowed login with the password")
	return nil
}

// Start is run at every boot and after an update: the configuration is in memory
// and is written again, only if a key can still log in.
func (m *Manager) Start() error {
	off, err := m.choice()
	if err != nil {
		msg := "Whether login with the password was switched off could not be read, so nothing was changed: " + err.Error()
		if m.Notify != nil {
			m.Notify("SSH Access", msg)
		}
		return errors.New(msg)
	}
	if !off {
		// the marker was deleted by hand: the hook goes too
		return errors.Join(m.setHook(false), removeFile(m.seal()), m.apply(false))
	}
	if why := m.off(); why != nil {
		// A stopped server lets nobody in or out, so it is no reason to open the
		// password for the day it is switched on; the next start asks it again.
		if !m.running() && m.sealed() && m.keepOff() == nil {
			return m.setHook(true)
		}
		msg := "Login with the password was left ON, so that you are not locked out. " + why.Error()
		if m.Notify != nil {
			m.Notify("SSH Access", msg)
		}
		return errors.Join(errors.New(msg), m.apply(false), removeFile(m.seal()))
	}
	return errors.Join(m.writeSeal(), m.setHook(true))
}

// Uninstall allows the password again. Keys stay.
func (m *Manager) Uninstall(by string) error {
	forgot := errors.Join(m.setHook(false), removeFile(m.marker()), removeFile(m.seal()))
	if err := m.apply(false); err != nil {
		msg := "Login with the password is still off in the running SSH server, which could not be changed. Restart the server, " +
			"or mend what is named here and switch SSH off and on. The web terminal of MOS works without SSH. " + err.Error()
		if m.Notify != nil {
			m.Notify("SSH Access", msg)
		}
		// the choice is gone: our file goes too, so that nothing brings it back
		return errors.Join(errors.New(msg), forgot, removeFile(m.conf()))
	}
	if forgot != nil {
		return forgot
	}
	if m.Log != nil {
		m.Log(by + " uninstalled SSH Access: login with the password is allowed again, the keys stay")
	}
	return nil
}

type hostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Bits        int    `json:"bits,omitempty"`
}

// Status is what the page shows.
type Status struct {
	SSHEnabled    bool      `json:"ssh_enabled"`
	Running       bool      `json:"running"`
	PasswordOff   bool      `json:"password_off"`   // the choice
	Password      string    `json:"password_login"` // what the server does: yes or no
	Persistent    bool      `json:"persistent"`
	CannotTurnOff string    `json:"cannot_turn_off,omitempty"`
	Keys          []listed  `json:"keys"`
	HostKeys      []hostKey `json:"host_keys"`
	Hook          string    `json:"hook"`
	HookText      string    `json:"hook_text,omitempty"`
	Changes       []string  `json:"changes"`
	Problems      []string  `json:"problems"`
}

// Status reads only.
func (m *Manager) Status() (Status, error) {
	off, choiceErr := m.choice()
	s := Status{Running: m.running(), PasswordOff: off, Hook: m.hookState(), Changes: []string{}, Problems: []string{}, HostKeys: []hostKey{}}
	var network struct {
		Services struct {
			SSH struct {
				Enabled bool `json:"enabled"`
			} `json:"ssh"`
		} `json:"services"`
	}
	data, err := readSmall(m.Network)
	if err == nil {
		err = json.Unmarshal(data, &network)
	}
	if err != nil {
		s.Problems = append(s.Problems, "MOS's network settings could not be read, so whether SSH is switched on is judged by the running server only: "+err.Error())
		network.Services.SSH.Enabled = s.Running
	}
	s.SSHEnabled = network.Services.SSH.Enabled
	if choiceErr != nil {
		s.Problems = append(s.Problems, "Whether login with the password was switched off could not be read: "+choiceErr.Error())
	}
	if _, err := m.readRecords(); err != nil {
		s.Problems = append(s.Problems, "When and by whom keys were added could not be read, so the list leaves it out: "+err.Error())
	}
	if s.Keys, err = m.keys(); err != nil {
		return s, err
	}
	if _, s.Persistent, err = m.keyDir(false); err != nil {
		return s, err
	}
	if e, err := m.effective(); err != nil {
		s.Problems = append(s.Problems, "The SSH configuration cannot be read: "+err.Error())
	} else {
		s.Password = e["passwordauthentication"]
	}
	if !s.PasswordOff {
		if why := m.seen(); why != nil {
			s.CannotTurnOff = why.Error()
		}
	}
	if s.PasswordOff && s.Password == "yes" {
		s.Problems = append(s.Problems, "You switched login with the password off, but the server allows it now. Press \"Switch it off again\" to try once more; if it cannot be done, the reason is shown.")
	}
	if s.PasswordOff && s.Password == "no" {
		if where, err := m.overridden(); err != nil || where != "" {
			s.Password = "unknown"
			s.Problems = append(s.Problems, "Login with the password cannot be called off: "+where+errText(err)+". Other addresses or users may still use a password, or be refused their key.")
		} else if why := m.seen(); errors.Is(why, errNoKey) {
			s.Problems = append(s.Problems, "Login with the password is off and no key can log in by SSH, so nobody gets in that way. Allow the password, or add a key. "+why.Error())
		} else if why != nil {
			s.Problems = append(s.Problems, "Login with the password is off, and whether a key can still log in could not be checked: "+why.Error())
		}
	}
	if s.Hook == "foreign" {
		s.HookText = hookText
	}
	pubs, err := filepath.Glob(filepath.Join(m.HostKeys, "ssh_host_*_key.pub"))
	if err != nil {
		return s, err
	}
	for _, p := range pubs {
		keys, _, err := readKeys(p)
		if err != nil || len(keys) != 1 {
			s.Problems = append(s.Problems, "A host key cannot be read: "+p)
			continue
		}
		s.HostKeys = append(s.HostKeys, hostKey{keys[0].Type, keys[0].Fingerprint, keys[0].Bits})
	}
	data, err = readSmall(m.changes())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.Problems = append(s.Problems, "The list of last changes could not be read: "+err.Error())
	}
	if err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		slices.Reverse(lines)
		s.Changes = lines[:min(len(lines), 10)]
	}
	return s, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
