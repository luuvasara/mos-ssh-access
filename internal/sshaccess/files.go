package sshaccess

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

const maxFile = 1 << 20

// readSmall reads a plain file of at most 1 MiB. A missing file is fs.ErrNotExist.
func readSmall(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = fmt.Errorf("%s is larger than 1 MiB", path)
	}
	return data, err
}

// writeFile replaces a file in one step: a new file beside it, on disk, then
// renamed over it. A link in place of the file is refused.
func writeFile(path string, data []byte) error {
	if st, err := os.Lstat(path); err == nil && !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file, so it was left alone", path)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".new-*") // mode 0600; on FAT the mount options decide
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return confirm(dir)
}

// errUnconfirmed: the change is made, but it may not be on disk yet.
var errUnconfirmed = errors.New("writing it to disk could not be confirmed")

func confirm(dir string) error {
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("%w: %w", errUnconfirmed, err)
	}
	return nil
}

// syncDir puts a folder's change on disk; a variable so that tests can fail it.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// removeFile takes a file away, on disk too; a missing file is no error.
func removeFile(path string) error {
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return confirm(filepath.Dir(path))
}

// restore puts a file back as it was; a nil old means it did not exist.
func restore(path string, old []byte) error {
	if old == nil {
		return removeFile(path)
	}
	return writeFile(path, old)
}

// safeForSSHD follows sshd's StrictModes: the file and every folder above it
// belong to root or uid, and nobody else may write them.
func safeForSSHD(path string, uid uint32) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	for p := real; ; p = filepath.Dir(p) {
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("the owner of " + p + " cannot be read")
		}
		// a sticky folder such as /tmp is not special to sshd
		if sys.Uid != 0 && sys.Uid != uid || st.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s may be written by others than root (mode %04o), so the SSH server ignores the keys", p, st.Mode().Perm())
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}
