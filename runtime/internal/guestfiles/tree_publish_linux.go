package guestfiles

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func publishDirectory(parent *os.Root, temporary, name string) error {
	parentFD, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = parentFD.Close() }()
	flags := uint(unix.RENAME_EXCHANGE)
	if _, err := parent.Lstat(name); errors.Is(err, os.ErrNotExist) {
		flags = unix.RENAME_NOREPLACE
	} else if err != nil {
		return err
	}
	return unix.Renameat2(int(parentFD.Fd()), temporary, int(parentFD.Fd()), name, flags)
}

func checkTreeReceiver() error { return nil }

// The final component can be replaced after Lstat. Kernel no-follow handling
// must reject a symlink instead of chmod following it outside the staging tree.
func makeTreeDirectoryWritable(parent *os.Root, name string) error {
	if !validTreePath(name) || strings.Contains(name, "/") {
		return errors.New("staging directory must be one local name")
	}
	file, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return unix.Fchmodat(int(file.Fd()), name, 0o700, unix.AT_SYMLINK_NOFOLLOW)
}
