//go:build unix

package guestfiles

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// openNoFollowParent walks absParent from "/" component by component using
// atomic kernel O_NOFOLLOW | O_DIRECTORY openat calls so neither static nor
// concurrently replaced symlinks (relative or absolute) are ever followed.
func openNoFollowParent(absParent string) (_ *os.Root, err error) {
	curFD, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	relParent := strings.TrimPrefix(absParent, string(filepath.Separator))
	if relParent != "" {
		for part := range strings.SplitSeq(relParent, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				return nil, errors.New("local destination ancestor must not traverse parent directories")
			}
			nextFD, openErr := openOrCreateNoFollowDir(curFD, part)
			if openErr != nil {
				return nil, openErr
			}
			_ = unix.Close(curFD)
			curFD = nextFD
		}
	}

	var want unix.Stat_t
	if err := unix.Fstat(curFD, &want); err != nil {
		return nil, err
	}
	openTarget := absParent
	if runtime.GOOS == "linux" {
		openTarget = fmt.Sprintf("/proc/self/fd/%d", curFD)
	}
	root, err := os.OpenRoot(openTarget)
	if err != nil {
		return nil, err
	}
	if err := verifyRootIdentity(root, want); err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

func openOrCreateNoFollowDir(parentFD int, name string) (int, error) {
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(parentFD, name, flags, 0)
	if err == nil {
		return fd, nil
	}
	if errors.Is(err, unix.ENOENT) {
		if mkErr := unix.Mkdirat(parentFD, name, 0o755); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			return -1, mkErr
		}
		if syncErr := unix.Fsync(parentFD); syncErr != nil {
			return -1, syncErr
		}
		fd, err = unix.Openat(parentFD, name, flags, 0)
		if err == nil {
			return fd, nil
		}
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return -1, errors.New("local destination ancestor must be a real directory")
	}
	return -1, err
}

func verifyRootIdentity(root *os.Root, want unix.Stat_t) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var got unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &got); err != nil {
		return err
	}
	if got.Dev != want.Dev || got.Ino != want.Ino {
		return errors.New("local destination ancestor changed while opening")
	}
	return nil
}
