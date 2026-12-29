package sshaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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
if [ -f /boot/config/ssh/password-login-off ] && [ -f /boot/config/ssh/root/authorized_keys ]; then
	# only for a key without restrictions: Ed25519, ECDSA, a security key, or RSA of 2048 bits or more
	cr=$(printf '\r')
	while read -r type blob rest || [ -n "$type" ]; do
		case $type in
		ssh-ed25519 | ecdsa-sha2-nistp256 | ecdsa-sha2-nistp384 | ecdsa-sha2-nistp521 | sk-ssh-ed25519@openssh.com | sk-ecdsa-sha2-nistp256@openssh.com) min=0 ;;
		ssh-rsa) min=2048 ;;
		*) continue ;;
		esac
		bits=$(printf '%s %s\n' "$type" "${blob%"$cr"}" | /usr/bin/ssh-keygen -l -f - 2>/dev/null) || continue
		[ "${bits%% *}" -ge "$min" ] || continue
		/bin/mkdir -p /etc/ssh/sshd_config.d
		printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' >/etc/ssh/sshd_config.d/00-mos-ssh-access.conf
		break
	done </boot/config/ssh/root/authorized_keys
fi
`

func (m *Manager) marker() string  { return filepath.Join(m.Stick, "password-login-off") }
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
	var unsure error
	if err := writeFile(path, append(data, line+"\n"...)); errors.Is(err, errUnconfirmed) {
		unsure = fmt.Errorf("The key is in the file, but %w", err)
	} else if err != nil {
		return k, fmt.Errorf("The key was not saved: %w", err)
	}
	m.logChange(by, "added the key "+k.Fingerprint+" ("+k.Type+")")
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

// serverReads gives the key files the SSH server looks at; both, if it cannot say.
func (m *Manager) serverReads() []string {
	e, err := m.effective()
	if err != nil {
		return keyFiles
	}
	read := strings.Fields(e["authorizedkeysfile"])
	return slices.DeleteFunc(slices.Clone(keyFiles), func(name string) bool { return !slices.Contains(read, ".ssh/"+name) })
}

// lastWayIn reports that the key with this fingerprint logs in and no other does.
func (m *Manager) lastWayIn(dir, fingerprint string) (bool, error) {
	this, others := false, false
	for _, name := range m.serverReads() {
		keys, _, err := readKeys(filepath.Join(dir, name))
		if err != nil {
			return false, err
		}
		for _, k := range keys {
			if k.Weak != "" {
				continue
			}
			if err := keygenReads(m.Keygen, k.Type+" "+k.blob); errors.Is(err, errNotChecked) {
				return false, err
			} else if err != nil {
				continue
			}
			if k.Fingerprint == fingerprint {
				this = true
			} else {
				others = true
			}
		}
	}
	return this && !others, nil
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
	dir, _, err := m.keyDir(false)
	if err != nil {
		return err
	}
	off, err := m.choice()
	if err != nil {
		return fmt.Errorf("Whether login with the password is off could not be read, so no key was removed: %w", err)
	}
	if off {
		last, err := m.lastWayIn(dir, fingerprint)
		if err != nil {
			return fmt.Errorf("No key was removed, because it could not be checked that another one still logs in: %w", err)
		}
		if last {
			return errors.New("This is the last key that can log in, and login with the password is off. Allow the password first, or add another key.")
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
	// open sessions are processes of their own and stay
	cmd, wait, done := bounded(reloadLimit, m.Reload[0], m.Reload[1:]...)
	defer done()
	out, err := cmd.CombinedOutput()
	if err = wait(err); err != nil {
		return fmt.Errorf("the SSH server did not reload: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// apply writes or removes the plugin's own configuration file, has sshd check the
// whole configuration and reloads. On any failure the old file comes back.
func (m *Manager) apply(off bool) (err error) {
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
	defer func() {
		if err != nil {
			err = errors.Join(err, restore(m.conf(), old), m.reload())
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
	}
	return m.reload()
}

// canTurnOff says why login with the password must not be turned off, or nil.
func (m *Manager) canTurnOff(create bool) error {
	dir, persistent, err := m.keyDir(create)
	if err != nil {
		return err
	}
	if !persistent {
		return fmt.Errorf("%s is not on the boot stick, so the keys in it are gone after a restart. MOS normally links it to the stick; something else made it a folder in memory (ex. a line in boot.sh).", m.SSHDir)
	}
	e, err := m.effective()
	if err != nil {
		return err
	}
	switch {
	case e["pubkeyauthentication"] != "yes":
		return errors.New("The SSH configuration does not allow login with keys (PubkeyAuthentication).")
	case !slices.Contains([]string{"yes", "without-password", "prohibit-password"}, e["permitrootlogin"]):
		return errors.New("The SSH configuration does not let root log in with a key (PermitRootLogin " + e["permitrootlogin"] + ").")
	case e["authenticationmethods"] != "" && e["authenticationmethods"] != "any":
		return errors.New("The SSH configuration asks for more than a key (AuthenticationMethods " + e["authenticationmethods"] + ").")
	}
	read := strings.Fields(e["authorizedkeysfile"])
	for _, name := range keyFiles {
		if !slices.Contains(read, ".ssh/"+name) {
			continue
		}
		path := filepath.Join(dir, name)
		keys, _, err := readKeys(path)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if k.Weak != "" {
				continue
			}
			if err := keygenReads(m.Keygen, k.Type+" "+k.blob); errors.Is(err, errNotChecked) {
				return err
			} else if err != nil {
				continue
			}
			if e["strictmodes"] == "yes" {
				if err := safeForSSHD(path, uint32(os.Getuid())); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return errors.New("There is no key that can log in. Add one first: a key without restrictions, Ed25519 or RSA of at least 2048 bits.")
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

// PasswordOff turns login with the password off, if a key can log in.
func (m *Manager) PasswordOff(by string) error {
	if err := m.canTurnOff(true); err != nil {
		return err
	}
	if err := os.MkdirAll(m.Stick, 0o700); err != nil {
		return err
	}
	if err := m.apply(true); err != nil {
		return err
	}
	if err := writeFile(m.marker(), []byte(markerText)); err != nil {
		return errors.Join(fmt.Errorf("The choice could not be saved on the stick, so the password stays allowed: %w", err), m.apply(false), removeFile(m.marker()))
	}
	m.logChange(by, "turned login with the password off")
	if err := m.setHook(true); err != nil {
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
	if err := errors.Join(m.setHook(false), removeFile(m.marker())); err != nil {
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
		return errors.Join(m.setHook(false), m.apply(false))
	}
	if why := m.canTurnOff(true); why != nil {
		msg := "Login with the password was left ON, so that you are not locked out. " + why.Error()
		if m.Notify != nil {
			m.Notify("SSH Access", msg)
		}
		return errors.Join(errors.New(msg), m.apply(false))
	}
	return errors.Join(m.apply(true), m.setHook(true))
}

// Uninstall allows the password again. Keys stay.
func (m *Manager) Uninstall(by string) error {
	err := errors.Join(m.setHook(false), removeFile(m.marker()), m.apply(false))
	if err != nil {
		return err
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
		if why := m.canTurnOff(false); why != nil {
			s.CannotTurnOff = why.Error()
		}
	}
	if s.PasswordOff && s.Password == "yes" {
		s.Problems = append(s.Problems, "You switched login with the password off, but the server allows it now. Press \"Switch it off again\" to try once more; if it cannot be done, the reason is shown.")
	}
	if s.PasswordOff && s.Password == "no" {
		if why := m.canTurnOff(false); why != nil {
			s.Problems = append(s.Problems, "Login with the password is off and no key can log in by SSH, so nobody gets in that way. Allow the password, or add a key. "+why.Error())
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
