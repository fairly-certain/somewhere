package machined

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func storageAvailable(directory string) (uint64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(directory, &stat); err != nil {
		return 0, err
	}
	if stat.Bsize <= 0 || stat.Bavail > math.MaxUint64/uint64(stat.Bsize) {
		return 0, errors.New("invalid host space observation")
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}

func backingIdentityAndDiskBytes(file *os.File) (BackingIdentity, uint64, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return BackingIdentity{}, 0, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o7777 != 0o600 || int(stat.Uid) != os.Geteuid() || stat.Nlink != 1 || stat.Size < 0 {
		return BackingIdentity{}, 0, errors.New("backing file must be a private regular file owned only by the runtime")
	}
	var diskBytes uint64
	if stat.Blocks > 0 {
		diskBytes = uint64(stat.Blocks) * 512
	}
	return BackingIdentity{Device: stat.Dev, Inode: stat.Ino, Bytes: uint64(stat.Size)}, diskBytes, nil
}

func backingIdentity(file *os.File) (BackingIdentity, error) {
	identity, _, err := backingIdentityAndDiskBytes(file)
	return identity, err
}

func checkStorageFileOwner(file *os.File) error {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	if int(stat.Uid) != os.Geteuid() {
		return errors.New("storage must be owned by the runtime")
	}
	return nil
}

func prepareStorageBacking(ctx context.Context, root *os.Root, name string, store StoragePool) (BackingIdentity, error) {
	if info, err := root.Lstat(name); err == nil {
		if !info.Mode().IsRegular() {
			return BackingIdentity{}, errors.New("backing path is not a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return BackingIdentity{}, err
	}
	file, err := root.OpenFile(name, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return BackingIdentity{}, err
	}
	defer func() { _ = file.Close() }()
	identity, err := backingIdentity(file)
	if err != nil {
		return BackingIdentity{}, err
	}
	size := uint64(store.Request.CapacityGiB) << 30
	if store.Backing.Inode != 0 {
		if identity != store.Backing || identity.Bytes != size {
			return BackingIdentity{}, errors.New("backing file identity changed")
		}
		return identity, nil
	}
	if identity.Bytes != 0 && identity.Bytes != size {
		return BackingIdentity{}, errors.New("unrecognised partial storage file; preserve it for review")
	}
	if err := ctx.Err(); err != nil {
		return BackingIdentity{}, err
	}
	if identity.Bytes == 0 {
		available, err := storageAvailable(root.Name())
		if err != nil {
			return BackingIdentity{}, err
		}
		if available < size || available-size < 64<<30 {
			return BackingIdentity{}, fmt.Errorf("backing file requires its capacity plus 64 GiB host reserve")
		}
		if err := file.Truncate(int64(store.Request.CapacityGiB) << 30); err != nil {
			return BackingIdentity{}, err
		}
	}
	if err := file.Sync(); err != nil {
		return BackingIdentity{}, err
	}
	folder, err := root.Open(".")
	if err != nil {
		return BackingIdentity{}, err
	}
	if err := errors.Join(folder.Sync(), folder.Close()); err != nil {
		return BackingIdentity{}, err
	}
	return backingIdentity(file)
}

func verifyStorageBacking(root *os.Root, name string, expected BackingIdentity) (uint64, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = file.Close() }()
	actual, diskBytes, err := backingIdentityAndDiskBytes(file)
	if err != nil {
		return 0, err
	}
	if expected.Inode == 0 || actual != expected {
		return 0, errors.New("backing file identity changed")
	}
	return diskBytes, nil
}

// Statx binds the visible mount to its mountinfo record. Merely finding an old
// matching record is insufficient when another filesystem covers that path.
func verifyStorageMountpoint(path, dataset string) error {
	var stat unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_NO_AUTOMOUNT|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &stat); err != nil {
		return err
	}
	if stat.Mask&unix.STATX_MNT_ID == 0 {
		return errors.New("host cannot identify the storage mount")
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	id := strconv.FormatUint(stat.Mnt_id, 10)
	for _, line := range strings.Split(string(data), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		fields := strings.Fields(left)
		if len(fields) < 6 || fields[0] != id {
			continue
		}
		source := strings.Fields(right)
		if len(source) < 3 || fields[4] != path || source[0] != "zfs" || source[1] != dataset {
			return errors.New("visible storage mount does not match its owned dataset")
		}
		return nil
	}
	return errors.New("cannot find the visible storage mount")
}
