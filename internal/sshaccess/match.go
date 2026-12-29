package sshaccess

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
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

var directive = regexp.MustCompile(`^\s*([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*)$`)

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
		word, value := strings.ToLower(found[1]), found[2]
		switch {
		case word == "match":
			inMatch = !strings.EqualFold(strings.TrimSpace(value), "all")
		case word == "include":
			for _, pattern := range strings.Fields(value) {
				if strings.HasPrefix(pattern, "#") {
					break
				}
				pattern = strings.Trim(pattern, `"`)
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
			return fmt.Sprintf("%s line %d sets %s inside a Match block", file, n+1, found[1]), nil
		}
	}
	return "", nil
}
