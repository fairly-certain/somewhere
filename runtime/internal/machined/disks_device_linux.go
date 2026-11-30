package machined

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"golang.org/x/sys/unix"
)

var zvolDevicePattern = regexp.MustCompile(`^/dev/zd[0-9]+$`)

func (n nativeDisks) openVolume(ctx context.Context, dataset string, bytes int64, access volumeAccess) (*os.File, error) {
	devicePath := "/dev/zvol/" + dataset
	// udev may still be installing the persistent link after a new zvol. Bound
	// that wait and accept no alternate path or guessed minor number.
	var resolved string
	for attempt := 0; attempt < 100; attempt++ {
		path, err := filepath.EvalSymlinks(devicePath)
		if err == nil {
			resolved = path
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	if !zvolDevicePattern.MatchString(resolved) {
		return nil, errors.New("zvol did not expose a canonical whole-device node")
	}
	root, err := os.OpenRoot("/dev")
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	flags, writable := os.O_RDONLY|unix.O_EXCL, access != volumeReadExclusive
	switch access {
	case volumeReadExclusive:
	case volumeWriteShared:
		flags = os.O_RDWR
	case volumeWriteExclusive:
		flags = os.O_RDWR | unix.O_EXCL
	default:
		return nil, errors.New("invalid volume access mode")
	}
	file, err := root.OpenFile(filepath.Base(resolved), flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*os.File, error) { _ = file.Close(); return nil, err }
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return fail(err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFBLK {
		return fail(errors.New("volume node is not a block device"))
	}
	size, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return fail(err)
	}
	if size != bytes {
		return fail(errors.New("opened block device capacity differs"))
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	// The open descriptor prevents zvol minor-number reuse. zvol_id queries the
	// device's own ZFS identity. Check the node again before any write or chmod.
	identity, err := n.storage.runner.Run(ctx, runner.Command{Name: "/lib/udev/zvol_id", Args: []string{resolved}, Env: map[string]string{"LC_ALL": "C"}})
	if err != nil {
		return fail(fmt.Errorf("identify opened zvol: %w", err))
	}
	if strings.TrimSpace(string(identity.Stdout)) != dataset {
		return fail(errors.New("opened block device belongs to another dataset"))
	}
	var current unix.Stat_t
	if err := unix.Lstat(resolved, &current); err != nil {
		return fail(err)
	}
	if current.Rdev != stat.Rdev || current.Ino != stat.Ino || current.Dev != stat.Dev || current.Mode&unix.S_IFMT != unix.S_IFBLK {
		return fail(errors.New("volume device node changed during identification"))
	}
	if writable {
		if err := file.Chmod(0o600); err != nil {
			return fail(err)
		}
	}
	return file, nil
}
