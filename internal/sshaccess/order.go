package sshaccess

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// readOrder gives the files the SSH server reads root's keys from, in its order.
// It fails where that cannot be told.
func (m *Manager) readOrder(e map[string]string) ([]string, error) {
	if c := e["authorizedkeyscommand"]; c != "" && c != "none" {
		return nil, fmt.Errorf("The SSH server also asks a program for keys (AuthorizedKeysCommand %s), which may give a key with restrictions, so it cannot be told what a key may do. Take that setting out first.", c)
	}
	home := filepath.Dir(m.SSHDir)
	var files []string
	for _, name := range strings.Fields(e["authorizedkeysfile"]) {
		if name == "none" {
			continue
		}
		var path strings.Builder
		for i := 0; i < len(name); i++ {
			if name[i] != '%' {
				path.WriteByte(name[i])
				continue
			}
			i++
			token := ""
			if i < len(name) {
				token = name[i : i+1]
			}
			switch token {
			case "%":
				path.WriteString("%")
			case "h":
				path.WriteString(home)
			case "u":
				path.WriteString("root")
			case "U":
				path.WriteString("0")
			default:
				return nil, errors.New("The SSH configuration names a key file in a way that cannot be followed here (AuthorizedKeysFile " + name + ").")
			}
		}
		if file := path.String(); filepath.IsAbs(file) {
			files = append(files, file)
		} else {
			files = append(files, filepath.Join(home, file))
		}
	}
	return files, nil
}
