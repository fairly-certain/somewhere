package machined

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// A fork can retain this open file description until exec closes CLOEXEC
// descriptors. Explicitly unlock after database closure so that such a copy
// cannot prolong a clean owner's lifetime. Process death still releases locks
// through the kernel when every inherited descriptor has closed.
func closeRegistryLock(file *os.File) error {
	return errors.Join(unix.Flock(int(file.Fd()), unix.LOCK_UN), file.Close())
}

func lockRegistry(filename string) (*os.File, error) {
	file, err := openPrivateFile(filename)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("runtime registry already has an owner: %w", err)
	}
	return file, nil
}

func openPrivateFile(filename string) (*os.File, error) {
	fd, err := unix.Open(filename, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), filename)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = file.Close()
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || int(stat.Uid) != os.Geteuid() {
		_ = file.Close()
		return nil, fmt.Errorf("runtime file %s must be regular and owned by the service", filename)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func checkStateOwner(directory string) error {
	var stat unix.Stat_t
	if err := unix.Lstat(directory, &stat); err != nil {
		return err
	}
	if int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("runtime state directory %s must be owned by the service", directory)
	}
	return nil
}
