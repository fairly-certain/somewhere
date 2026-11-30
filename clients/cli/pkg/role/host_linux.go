package role

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// InspectHostMarker checks the fixed host marker without creating paths.
func InspectHostMarker() (bool, error) { return canonicalHostMarker(false) }

// InstallHostMarker publishes only a host marker, without replacing a guest or
// unknown marker. The installer calls this through its pinned root-owned binary.
func InstallHostMarker() error {
	if os.Geteuid() != 0 {
		return errors.New("host role installation requires root")
	}
	_, err := canonicalHostMarker(true)
	return err
}

func canonicalHostMarker(apply bool) (bool, error) {
	root, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(root) }()
	return hostMarkerAt(root, apply)
}

func hostMarkerAt(root int, apply bool) (bool, error) {
	etc, err := openRoleDirectory(root, "etc", false)
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(etc) }()
	directory, err := openRoleDirectory(etc, "somewhere", apply)
	if !apply && errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(directory) }()
	present, err := inspectRoleFile(directory, apply)
	if err != nil || present || !apply {
		return present, err
	}
	if err := publishHostMarker(directory); err != nil {
		return false, err
	}
	return true, nil
}

func openRoleDirectory(parent int, name string, create bool) (int, error) {
	created := false
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if create && errors.Is(err, unix.ENOENT) {
		if err := unix.Mkdirat(parent, name, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, err
		} else {
			created = err == nil
		}
		fd, err = unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return -1, fmt.Errorf("open role directory %s without redirection: %w", name, err)
	}
	fail := func(err error) (int, error) { _ = unix.Close(fd); return -1, err }
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return fail(err)
	}
	if info.Uid != 0 || info.Mode&0o022 != 0 {
		return fail(fmt.Errorf("role directory %s must be root-owned and not writable by other accounts", name))
	}
	if created {
		if err := errors.Join(unix.Fchmod(fd, 0o755), unix.Fsync(parent)); err != nil {
			return fail(err)
		}
	} else if info.Mode&0o111 != 0o111 {
		return fail(fmt.Errorf("role directory %s must permit public traversal", name))
	}
	return fd, nil
}

// Installation replay syncs retained valid state as well as newly published
// state. Review remains observational, including when a marker already exists.
func inspectRoleFile(directory int, durable bool) (bool, error) {
	fd, err := unix.Openat(directory, "role", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect host role without redirection: %w", err)
	}
	file := os.NewFile(uintptr(fd), MarkerPath)
	defer func() { _ = file.Close() }()
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return false, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Uid != 0 || info.Mode&0o7777 != 0o644 || info.Nlink != 1 || info.Size > 16 {
		return false, errors.New("host role marker must be a single regular root-owned file with mode 0644")
	}
	data, err := io.ReadAll(io.LimitReader(file, 17))
	if err != nil {
		return false, err
	}
	if len(data) > 16 || strings.ToLower(strings.TrimSpace(string(data))) != string(Host) {
		return false, errors.New("refusing to replace a guest or unknown role marker")
	}
	if durable {
		if err := errors.Join(file.Sync(), unix.Fsync(directory)); err != nil {
			return false, err
		}
	}
	return true, nil
}

func publishHostMarker(directory int) error {
	name := ".role-" + rand.Text()
	fd, err := unix.Openat(directory, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Unlinkat(directory, name, 0) }()
	file := os.NewFile(uintptr(fd), MarkerPath)
	_, writeErr := file.WriteString("host\n")
	err = errors.Join(writeErr, file.Chmod(0o644), file.Sync(), file.Close())
	if err != nil {
		return err
	}
	if err := unix.Renameat2(directory, name, directory, "role", unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			present, inspectErr := inspectRoleFile(directory, true)
			if inspectErr != nil {
				return inspectErr
			}
			if present {
				return nil
			}
		}
		return fmt.Errorf("publish host role without replacement: %w", err)
	}
	return unix.Fsync(directory)
}
