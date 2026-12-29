package sshaccess

// Whether a key can log in is the SSH server's decision: its own settings, the
// files and their permissions, revocation lists, key sizes, algorithms. So the
// running server is asked. It answers an offered public key with "accepted"
// before any signature is asked for, so the public half is enough; nobody is
// logged in.

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var sshClient = "/usr/bin/ssh"

var (
	errNoAnswer = errors.New("the SSH server gave no answer")
	accepted    = regexp.MustCompile(`Server accepts key: .* (SHA256:[A-Za-z0-9+/]+)`)
)

// server gives the address and port to ask, from what the server listens on.
func server(e map[string]string) (host, port string, err error) {
	for _, l := range strings.Fields(e["listenaddress"]) {
		h, p, err := net.SplitHostPort(l)
		if err != nil {
			continue
		}
		switch h {
		case "0.0.0.0":
			return "127.0.0.1", p, nil
		case "::":
			h = "::1"
		}
		if host == "" {
			host, port = h, p
		}
	}
	if host == "" {
		return "", "", errors.New("the SSH configuration does not say where the server listens")
	}
	return host, port, nil
}

// ask offers the keys to the running server and calls take for each it would let
// in, until take says that is enough. settle waits for a server that reloads.
func (m *Manager) ask(e map[string]string, keys []Key, settle bool, take func(fingerprint string) (enough bool)) error {
	if !m.running() {
		return errors.New("SSH is not running, so the server cannot be asked whether it would let a key in. Switch SSH on (Network services) first.")
	}
	host, port, err := server(e)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(m.RunDir, "ssh-ask-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// the server closes the connection after MaxAuthTries refusals
	size := 5
	if tries, err := strconv.Atoi(e["maxauthtries"]); err == nil {
		size = max(1, min(size, tries-1))
	}
	for start := 0; start < len(keys); start += size {
		args := []string{"-v", "-F", "/dev/null", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes",
			"-o", "PreferredAuthentications=publickey", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5", "-p", port}
		// OpenSSH holds back an address that asks without logging in: each
		// connection comes from an address of its own, never from 127.0.0.1,
		// so that nobody else is held back.
		if host == "127.0.0.1" {
			args = append(args, "-b", fmt.Sprintf("127.0.0.%d", 2+start/size%250))
		}
		for i, k := range keys[start:min(start+size, len(keys))] {
			file := filepath.Join(dir, strconv.Itoa(start+i)+".pub")
			if err := os.WriteFile(file, []byte(k.Type+" "+k.blob+"\n"), 0o600); err != nil {
				return err
			}
			args = append(args, "-i", file)
		}
		out, err := m.connect(append(args, "root@"+host, "true"), settle && start == 0)
		if err != nil {
			return err
		}
		for _, found := range accepted.FindAllStringSubmatch(out, -1) {
			if take(found[1]) {
				return nil
			}
		}
	}
	return nil
}

// connect runs one question. The client fails in the end, having no private key;
// what counts is that the server spoke about authentication.
func (m *Manager) connect(args []string, settle bool) (string, error) {
	for try := 0; ; try++ {
		var out bytes.Buffer
		cmd, wait, done := bounded(toolLimit, sshClient, args...)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := wait(cmd.Run())
		done()
		text := out.String()
		if strings.Contains(text, "Authentications that can continue") {
			return text, nil
		}
		if errors.Is(err, errTooSlow) {
			return "", fmt.Errorf("%w: %w", errNoAnswer, err)
		}
		if !settle || try >= 20 {
			lines := strings.Split(strings.TrimSpace(text), "\n")
			return "", fmt.Errorf("%w (%s). After several questions in a row it holds back for a minute: try again then.", errNoAnswer, strings.TrimSpace(lines[len(lines)-1]))
		}
		time.Sleep(250 * time.Millisecond)
	}
}
