package sshaccess

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The settings that, inside a Match block, can make the server treat another
// client than the one asking here in another way.
var matters = map[string]bool{
	"passwordauthentication": true, "kbdinteractiveauthentication": true, "challengeresponseauthentication": true,
	"skeyauthentication": true, "pubkeyauthentication": true, "authenticationmethods": true, "permitrootlogin": true,
	"authorizedkeysfile": true, "authorizedkeyscommand": true, "pubkeyacceptedalgorithms": true,
	"pubkeyacceptedkeytypes": true, "requiredrsasize": true, "revokedkeys": true,
	"allowusers": true, "denyusers": true, "allowgroups": true, "denygroups": true,
}

// words splits a configuration line as sshd does: quotes group, a backslash
// keeps a quote, a backslash or a space, and # at the start of a word ends it.
func words(s string) (out []string, err error) {
	for i := 0; i < len(s); {
		if s[i] == ' ' || s[i] == '\t' {
			i++
			continue
		}
		if s[i] == '#' {
			break
		}
		var word []byte
		quote := byte(0)
		for ; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"' || s[i+1] == '\\' || quote == 0 && s[i+1] == ' ') {
				i++
				word = append(word, s[i])
			} else if quote == 0 && (c == ' ' || c == '\t') {
				break
			} else if quote == 0 && (c == '"' || c == '\'') {
				quote = c
			} else if quote != 0 && c == quote {
				quote = 0
			} else {
				word = append(word, c)
			}
		}
		if quote != 0 {
			return nil, errors.New("a quote is not closed")
		}
		out = append(out, string(word))
	}
	return out, nil
}

// The keyword of a line, which may stand in quotes and be followed by "=".
var directive = regexp.MustCompile(`^\s*(?:"([A-Za-z0-9]+)"|([A-Za-z0-9]+))(?:\s*=\s*|\s+)(.*)$`)

// matchBlock finds the first such setting inside a Match block of a configuration
// file and the files it includes, and says where: "file line 7 sets X".
func matchBlock(file, base string, inMatch bool, depth int) (string, error) {
	if depth > 16 {
		return "", errors.New("the SSH configuration includes itself")
	}
	data, err := readSmall(file)
	if err != nil {
		return "", err
	}
	for n, line := range strings.Split(string(data), "\n") {
		found := directive.FindStringSubmatch(strings.TrimRight(line, " \t\r"))
		if found == nil {
			continue
		}
		word := strings.ToLower(found[1] + found[2])
		if word != "match" && word != "include" && word != "authorizedkeysfile" && !matters[word] {
			continue
		}
		values, err := words(found[3])
		if err != nil {
			return "", fmt.Errorf("%s line %d: %w", file, n+1, err)
		}
		unfollowable := fmt.Errorf("%s line %d names a file in a way that cannot be followed here (ex. with ~, [ ] or, for keys, a space)", file, n+1)
		if word == "authorizedkeysfile" && slices.ContainsFunc(values, func(v string) bool { return strings.ContainsAny(v, " \t") }) {
			return "", unfollowable
		}
		switch {
		case word == "match":
			inMatch = len(values) != 1 || !strings.EqualFold(values[0], "all")
		case word == "include":
			for _, pattern := range values {
				// ~ and [ ] mean something else to the server than to this search
				if strings.HasPrefix(pattern, "~") || strings.Contains(pattern, "[") {
					return "", unfollowable
				}
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(base, pattern)
				}
				files, err := filepath.Glob(pattern)
				if err != nil {
					return "", err
				}
				for _, f := range files {
					where, err := matchBlock(f, base, inMatch, depth+1)
					if where != "" || err != nil && !errors.Is(err, fs.ErrNotExist) {
						return where, err
					}
				}
			}
		case inMatch && matters[word]:
			return fmt.Sprintf("%s line %d sets %s inside a Match block", file, n+1, found[1]+found[2]), nil
		}
	}
	return "", nil
}
