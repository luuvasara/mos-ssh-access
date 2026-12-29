// mos-ssh-access manages the keys that may log in by SSH on a MOS server.
// usage: mos-ssh-access status | add BASE64 NAME [with-options] | remove FINGERPRINT NAME | password on|off NAME | start | uninstall
// NAME is who makes the change, as the page knows it.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"net"
	"os"
	"regexp"
	"time"

	"sshaccess/internal/sshaccess"
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

func manager() *sshaccess.Manager {
	m := sshaccess.MOS()
	m.Log = func(line string) {
		w, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_NOTICE, "mos-ssh-access")
		if err != nil {
			fmt.Fprintln(os.Stderr, "no system log:", err)
			return
		}
		defer w.Close()
		_ = w.Notice(line)
	}
	m.Notify = func(title, message string) {
		c, err := net.DialTimeout("unix", "/var/run/mos-notify.sock", 2*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, "no notification:", err)
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_ = json.NewEncoder(c).Encode(map[string]string{"title": title, "message": message, "priority": "warning"})
	}
	return m
}

func run(m *sshaccess.Manager, args []string, out io.Writer) error {
	usage := errors.New("usage: mos-ssh-access status | add BASE64 NAME [with-options] | remove FINGERPRINT NAME | password on|off NAME | start | uninstall")
	if len(args) == 0 {
		return usage
	}
	unlock, err := m.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	who := func(s string) string {
		if nameRE.MatchString(s) {
			return s
		}
		return "unknown"
	}
	var answer any = map[string]bool{"ok": true}
	switch {
	case args[0] == "status" && len(args) == 1:
		answer, err = m.Status()
	case args[0] == "add" && (len(args) == 3 || len(args) == 4 && args[3] == "with-options"):
		text, derr := base64.StdEncoding.DecodeString(args[1])
		if derr != nil {
			return usage
		}
		_, err = m.Add(string(text), who(args[2]), len(args) == 4)
	case args[0] == "remove" && len(args) == 3:
		err = m.Remove(args[1], who(args[2]))
	case args[0] == "password" && len(args) == 3 && args[1] == "off":
		err = m.PasswordOff(who(args[2]))
	case args[0] == "password" && len(args) == 3 && args[1] == "on":
		err = m.PasswordOn(who(args[2]))
	case args[0] == "start" && len(args) == 1:
		err = m.Start()
	case args[0] == "uninstall" && len(args) == 1:
		err = m.Uninstall("MOS")
	default:
		return usage
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(answer)
}

func main() {
	if err := run(manager(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
