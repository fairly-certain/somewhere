package machined

import (
	"context"
	"errors"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Firecracker 1.17.0's DiskProperties::build_disk_image_id concatenates the
// decimal st_dev, st_rdev and st_ino of its opened backing node, then truncates
// to VIRTIO_BLK_ID_BYTES. drive_id is not the guest-visible block serial.
// Inspect the private jail node, not the distinct /dev/zvol node's inode.
func firecrackerBlockSerial(device, rdev, inode uint64) string {
	serial := strconv.FormatUint(device, 10) + strconv.FormatUint(rdev, 10) + strconv.FormatUint(inode, 10)
	if len(serial) > 20 {
		serial = serial[:20]
	}
	return serial
}

// StorageSerials observes this cold launch's checked native devices. Serials
// are local to a boot, can collide after truncation and are not volume GUIDs.
// The caller checks them both before and after the fixed guest recipe.
func (n nativeLauncher) StorageSerials(ctx context.Context, attempt LaunchAttempt) ([]string, error) {
	if attempt.ResumeGenerationID != "" || attempt.Plan.VMM.RuntimeVersion != "1.17.0" || attempt.Process.PID == 0 || !attempt.Process.ControlReady || !bootIDPattern.MatchString(attempt.Process.GuestBootID) {
		return nil, ErrLaunchConflict
	}
	if err := n.verifyJail(ctx, attempt, jailAfterLaunch); err != nil {
		return nil, err
	}
	unit, err := n.unit(ctx, attempt)
	if err != nil || !unit.active || unit.pending || unit.pid != attempt.Process.PID || unit.invocation != attempt.Process.InvocationID {
		return nil, errors.Join(ErrLaunchConflict, err)
	}
	fd, err := unix.PidfdOpen(int(unit.pid), 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := n.checkVMM(ctx, attempt, unit, fd); err != nil {
		return nil, err
	}
	jail, err := n.openJail(attempt, false, jailAfterLaunch)
	if err != nil {
		return nil, err
	}
	defer func() { _ = jail.Close() }()
	mapping, err := mapLaunchStorage(attempt.Plan.PoolName, attempt.Plan.Root, attempt.Plan.StorageLayout)
	if err != nil {
		return nil, err
	}
	var serials []string
	seen := map[string]bool{}
	for _, node := range mapping.nodes {
		file, err := n.volumeDevice(ctx, attempt, node)
		if err != nil {
			return nil, err
		}
		err = checkVolumeNode(jail, file, node.path, attempt.Plan.Identity, false)
		var backing unix.Stat_t
		err = errors.Join(err, unix.Fstat(int(file.Fd()), &backing), file.Close())
		if err != nil {
			return nil, err
		}
		info, err := jail.Lstat(node.path)
		if err != nil {
			return nil, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Mode != unix.S_IFBLK|0o600 || stat.Uid != attempt.Plan.Identity.UID || stat.Gid != attempt.Plan.Identity.GID || stat.Nlink != 1 || stat.Rdev == 0 || stat.Rdev != backing.Rdev {
			return nil, ErrLaunchConflict
		}
		serial := firecrackerBlockSerial(stat.Dev, stat.Rdev, stat.Ino)
		if seen[serial] {
			return nil, ErrLaunchConflict
		}
		seen[serial] = true
		serials = append(serials, serial)
	}
	if err := liveProcess(fd); err != nil {
		return nil, err
	}
	after, err := n.unit(ctx, attempt)
	if err != nil || !after.active || after.pending || after.pid != unit.pid || after.invocation != unit.invocation {
		return nil, errors.Join(ErrLaunchConflict, err)
	}
	return serials, nil
}
