package machined

import (
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Full capture faults all guest pages and writes a RAM-sized file. Reserve that
// additional memory before expanding only this checked unit's temporary limit.
// The declarative unit and the guest's configured RAM remain unchanged.
func (a *snapshotAPI) captureMemoryLimit() error {
	if a.unit.cgroup != "/system.slice/"+launchUnitName(a.source) {
		return ErrSuspension
	}
	if err := liveProcess(a.pidfd); err != nil {
		return err
	}
	root, err := os.OpenRoot("/sys/fs/cgroup/system.slice")
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	group, err := root.OpenRoot(launchUnitName(a.source))
	if err != nil {
		return err
	}
	defer func() { _ = group.Close() }()
	file, err := group.OpenFile("memory.max", os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		return err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return ErrSuspension
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	if stat.Uid != 0 || stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return ErrSuspension
	}
	data, err := io.ReadAll(io.LimitReader(file, 128))
	if err != nil {
		return err
	}
	base := (uint64(a.source.Plan.Spec.MemoryMiB) + vmmOverheadMiB) << 20
	expanded := base + (uint64(a.source.Plan.Spec.MemoryMiB) << 20)
	value, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || value != base && value != expanded {
		return errors.Join(ErrSuspension, err)
	}
	if value == expanded {
		return liveProcess(a.pidfd)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := file.WriteString(strconv.FormatUint(expanded, 10) + "\n"); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	after, err := io.ReadAll(io.LimitReader(file, 128))
	if err != nil || strings.TrimSpace(string(after)) != strconv.FormatUint(expanded, 10) {
		return errors.Join(ErrSuspension, err)
	}
	return liveProcess(a.pidfd)
}
