package main

import (
	"io"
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
