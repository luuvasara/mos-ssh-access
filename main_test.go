package main

import (
	"io"
	"strings"
	"sync"
	"testing"

	"sshaccess/internal/sshaccess"
)

func TestUsage(t *testing.T) {
	m := sshaccess.MOS()
	m.RunDir = t.TempDir()
	for _, args := range [][]string{{}, {"add"}, {"add", "%%%", "a"}, {"password", "maybe", "a"}, {"remove", "x"}, {"add", "eA==", "a", "force"}} {
		if err := run(m, args, io.Discard); err == nil || err.Error()[:6] != "usage:" {
			t.Errorf("%q: %v", args, err)
		}
	}
}

// Every command waits for the one that is changing things.
func TestEveryCommandTakesTheLock(t *testing.T) {
	m := sshaccess.MOS()
	m.RunDir = t.TempDir()
	unlock, err := m.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	var wait sync.WaitGroup
	for _, args := range [][]string{{"status"}, {"add", "eA==", "a"}, {"remove", "x", "a"}, {"password", "on", "a"}, {"password", "off", "a"}, {"start"}, {"uninstall"}} {
		wait.Go(func() {
			if err := run(m, args, io.Discard); err == nil || !strings.Contains(err.Error(), "another change is still running") {
				t.Errorf("%q: %v", args, err)
			}
		})
	}
	wait.Wait()
}
