// Package sshaccess manages the keys that may log in as root by SSH, and
// whether a password may.
package sshaccess

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Key types a person logs in with. DSA and certificate lines are refused by name.
var keyTypes = []string{
	"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
	"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
}

// MinRSA is the shortest RSA key that is added or counted as a way in.
const MinRSA = 2048

// Key is one line of an authorized_keys file.
type Key struct {
	Options     string `json:"options,omitempty"`
	Type        string `json:"type"`
	Comment     string `json:"comment"`
	Fingerprint string `json:"fingerprint"`
	Bits        int    `json:"bits,omitempty"` // RSA only
	Weak        string `json:"weak,omitempty"` // why it does not count as a way in
	blob        string
}

func isType(s string) bool {
	return slices.Contains(keyTypes, s) || s == "ssh-dss" || strings.HasSuffix(s, "-cert-v01@openssh.com")
}

// field takes the first field off s; spaces inside double quotes belong to it,
// as sshd reads options.
func field(s string) (string, string) {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) && s[i+1] == '"' {
				i++
			}
		case '"':
			quoted = !quoted
		case ' ', '\t':
			if !quoted {
				return s[:i], strings.TrimLeft(s[i:], " \t")
			}
		}
	}
	return s, ""
}

// ParseLine reads one authorized_keys line. ok is false for a blank line, a
// comment and anything that holds no key.
func ParseLine(line string) (k Key, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return k, false
	}
	first, rest := field(line)
	if !isType(first) {
		k.Options = first
		first, rest = field(rest)
		if !isType(first) {
			return Key{}, false
		}
	}
	k.Type = first
	k.blob, k.Comment = field(rest)
	raw, err := base64.StdEncoding.DecodeString(k.blob)
	if err != nil {
		return Key{}, false
	}
	name, after, good := sshString(raw)
	if !good || string(name) != k.Type {
		return Key{}, false
	}
	sum := sha256.Sum256(raw)
	k.Fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	if k.Type == "ssh-rsa" {
		_, after, good = sshString(after) // e
		n, _, good2 := sshString(after)
		if !good || !good2 {
			return Key{}, false
		}
		k.Bits = new(big.Int).SetBytes(n).BitLen()
	}
	k.Comment = printable(k.Comment)
	switch {
	case k.Type == "ssh-dss":
		k.Weak = "DSA: the SSH server does not accept it."
	case strings.Contains(k.Type, "-cert-"):
		k.Weak = "A certificate, not a key."
	case k.Type == "ssh-rsa" && k.Bits < MinRSA:
		k.Weak = fmt.Sprintf("RSA with %d bits is too short.", k.Bits)
	case k.Options != "":
		k.Weak = "It has restrictions, so it may not give a login."
	}
	return k, true
}

func sshString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

// privateKey reports text that holds a private key. It is looked for first, and
// such text is never written, logged or repeated back.
func privateKey(text string) bool {
	return privateMarks.MatchString(text)
}

// The headers of private key files, not the words: a public key's comment may
// well speak of private keys.
var privateMarks = regexp.MustCompile(`(?i)(BEGIN|END)( [A-Z0-9]+)* PRIVATE KEY|PUTTY-USER-KEY-FILE|PRIVATE-LINES:`)

// CheckPasted checks text pasted to be added. withOptions says the person has
// seen the restrictions of the key and wants them.
func CheckPasted(keygen, text string, withOptions bool) (Key, string, error) {
	if len(text) > 16<<10 {
		return Key{}, "", errors.New("That is too long to be one public key (limit 16 KiB). A public key is one line, ex. ssh-ed25519 AAAA... name@computer")
	}
	if privateKey(text) {
		return Key{}, "", errors.New("That is a PRIVATE key. It was not saved and not logged. Paste the public key instead: the one line from the file ending in .pub. " +
			"If the private key was sent or shown anywhere else, make a new pair.")
	}
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if text == "" {
		return Key{}, "", errors.New("Nothing was pasted. A public key is one line, ex. ssh-ed25519 AAAA... name@computer")
	}
	if strings.HasPrefix(text, "---- BEGIN SSH2 PUBLIC KEY") {
		return Key{}, "", errors.New("This is PuTTY's \"public key\" file format, which the SSH server does not read. In PuTTYgen copy the box at the top, \"Public key for pasting into OpenSSH authorized_keys file\".")
	}
	if strings.ContainsAny(text, "\n\r") {
		return Key{}, "", errors.New("That is more than one line. Add one key at a time. A key cut into several lines (ex. by a mail program) has to be joined into one.")
	}
	if strings.ContainsFunc(text, func(r rune) bool { return r != '\t' && !unicode.IsPrint(r) }) {
		return Key{}, "", errors.New("The text holds invisible control characters. Copy the key again from the .pub file.")
	}
	k, ok := ParseLine(text)
	if !ok {
		return Key{}, "", errors.New("This is not a public key. It should look like: ssh-ed25519 AAAA... name@computer")
	}
	if k.Type == "ssh-dss" || strings.Contains(k.Type, "-cert-") || k.Type == "ssh-rsa" && k.Bits < MinRSA {
		return k, "", fmt.Errorf("%s Make a new one: ssh-keygen -t ed25519", k.Weak)
	}
	if k.Options != "" {
		if strings.Contains(strings.ToLower(k.Options), "cert-authority") {
			return k, "", errors.New("This line makes the server trust everybody a certificate authority signs. It is not added here.")
		}
		if !withOptions {
			return k, "", fmt.Errorf("This key comes with restrictions: %s. They change what the login may do (ex. command= runs one program instead of a shell). Tick \"Keep these restrictions\" if that is what you want, or paste the key without them.", k.Options)
		}
	}
	if err := keygenReads(keygen, text); err != nil {
		return k, "", err
	}
	return k, text, nil
}

// errNotChecked is not a verdict on the key: ssh-keygen gave none.
var errNotChecked = errors.New("ssh-keygen could not be run")

// keygenReads asks OpenSSH itself whether the line holds a key.
func keygenReads(keygen, line string) error {
	cmd, wait, done := bounded(toolLimit, keygen, "-l", "-f", "-")
	defer done()
	cmd.Stdin = strings.NewReader(line + "\n")
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	_, err := cmd.Output()
	if err = wait(err); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return fmt.Errorf("%w, so the key was not checked: %w", errNotChecked, err)
		}
		return fmt.Errorf("ssh-keygen does not accept this key: %s", strings.TrimSpace(errOut.String()))
	}
	return nil
}

// readKeys gives the keys of a file; a missing file has none.
func readKeys(path string) ([]Key, []byte, error) {
	data, err := readSmall(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var keys []Key
	for line := range strings.SplitSeq(string(data), "\n") {
		if k, ok := ParseLine(line); ok {
			keys = append(keys, k)
		}
	}
	return keys, data, nil
}
