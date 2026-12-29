package sshaccess

import (
	"context"
	"errors"
	"os/exec"
	"time"
)

// No program started here may keep the page, or the server's start, waiting.
var (
	toolLimit   = 20 * time.Second // ssh-keygen, sshd -t and -T
	reloadLimit = 30 * time.Second // MOS's ssh start script
	pipeLimit   = 3 * time.Second  // a child left behind with the output still open
)

var errTooSlow = errors.New("it did not answer in time")

// bounded gives a command that is killed after limit. wait turns its error into
// one that says so, and accepts a program that ended well but left a child.
func bounded(limit time.Duration, name string, args ...string) (cmd *exec.Cmd, wait func(error) error, done context.CancelFunc) {
	ctx, done := context.WithTimeout(context.Background(), limit)
	cmd = exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = pipeLimit
	return cmd, func(err error) error {
		if errors.Is(err, exec.ErrWaitDelay) {
			return nil
		}
		if err != nil && ctx.Err() != nil {
			return errTooSlow
		}
		return err
	}, done
}
