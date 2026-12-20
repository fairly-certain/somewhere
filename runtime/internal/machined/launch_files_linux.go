package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"golang.org/x/sys/unix"
)

const launchUnitDirectory = "/run/systemd/system"

type jailPhase uint8

const (
	jailBeforeLaunch jailPhase = iota
	jailAfterLaunch
)

func openLaunchFile(root *os.Root, name string, uid, gid uint32, mode os.FileMode) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	err = unix.Fstat(int(file.Fd()), &stat)
	if err == nil && (stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o7777 != uint32(mode) || stat.Uid != uid || stat.Gid != gid || stat.Nlink != 1) {
		err = errors.New("launch input has unsafe ownership, links or permissions")
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func verifyLaunchFile(ctx context.Context, root *os.Root, name string, expected runtimeimage.File, uid, gid uint32, mode os.FileMode) error {
	return verifyLaunchFileCached(ctx, root, name, expected, uid, gid, mode, nil, "")
}

func verifyLaunchFileCached(ctx context.Context, root *os.Root, name string, expected runtimeimage.File, uid, gid uint32, mode os.FileMode, cache *verifiedSnapshotCache, scope string) error {
	file, err := openLaunchFile(root, name, uid, gid, mode)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	var before unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &before); err != nil {
		return err
	}
	if before.Size != expected.Bytes {
		return errors.New("launch file size differs")
	}
	if cache.lookup(scope, before, expected.SHA256) {
		return nil
	}
	hash := sha256.New()
	if _, err := io.CopyBuffer(hash, launchReader{ctx, file}, make([]byte, 64<<10)); err != nil {
		return err
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return err
	}
	if !snapshotStatUnchanged(before, after) {
		return errors.New("launch file changed during verification")
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if sum != expected.SHA256 {
		return errors.New("launch file bytes differ")
	}
	cache.record(scope, after, sum)
	return nil
}

func installLaunchFile(ctx context.Context, root *os.Root, name string, source io.Reader, expected runtimeimage.File, uid, gid uint32, mode os.FileMode) error {
	return installLaunchFileCached(ctx, root, name, source, expected, uid, gid, mode, nil, "")
}

func installLaunchFileCached(ctx context.Context, root *os.Root, name string, source io.Reader, expected runtimeimage.File, uid, gid uint32, mode os.FileMode, cache *verifiedSnapshotCache, scope string) error {
	if _, err := root.Lstat(name); err == nil {
		return verifyLaunchFileCached(ctx, root, name, expected, uid, gid, mode, cache, scope)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary := "." + name + ".prepare"
	if _, err := root.Lstat(temporary); err == nil {
		file, err := root.OpenFile(temporary, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		var stat unix.Stat_t
		err = unix.Fstat(int(file.Fd()), &stat)
		_ = file.Close()
		if err != nil {
			return err
		}
		// These are the only states of this attempt's pre-publication file.
		ownerOK := int64(stat.Uid) == int64(os.Geteuid()) && int64(stat.Gid) == int64(os.Getegid()) && stat.Mode&0o7777 == 0o600 || stat.Uid == uid && stat.Gid == gid && (stat.Mode&0o7777 == 0o600 || stat.Mode&0o7777 == uint32(mode))
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 || !ownerOK {
			return errors.New("unrecognised partial launch file")
		}
		if err := root.Remove(temporary); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := root.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	size, err := io.CopyBuffer(io.MultiWriter(file, hash), launchReader{ctx, io.LimitReader(source, expected.Bytes+1)}, make([]byte, 64<<10))
	if err != nil {
		return err
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if size != expected.Bytes || sum != expected.SHA256 {
		return errors.New("launch source failed its size or checksum check")
	}
	if err := file.Chown(int(uid), int(gid)); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := root.Rename(temporary, name); err != nil {
		return err
	}
	var finalStat unix.Stat_t
	statErr := unix.Fstat(int(file.Fd()), &finalStat)
	if err := file.Close(); err != nil {
		return err
	}
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return err
	}
	if statErr == nil {
		cache.record(scope, finalStat, sum)
	}
	return nil
}

func bytesLaunchFile(data []byte) runtimeimage.File {
	return runtimeimage.File{SHA256: digest(data), Bytes: int64(len(data))}
}

func (n nativeLauncher) checkUnitFile(attempt LaunchAttempt) error {
	root, err := os.OpenRoot(launchUnitDirectory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return verifyLaunchFile(context.Background(), root, attempt.Plan.UnitName, bytesLaunchFile([]byte(attempt.Plan.Unit)), 0, 0, 0o600)
}

func kernelLaunchFile(plan LaunchReview) (runtimeimage.File, error) {
	for _, file := range plan.Kernel.Files {
		if file.Path == "kernel" && file.Bytes > 0 && file.Bytes <= 256<<20 {
			return file, nil
		}
	}
	return runtimeimage.File{}, errors.New("launch plan has no supported kernel file")
}

func (n nativeLauncher) openJail(attempt LaunchAttempt, create bool, phase jailPhase) (*os.Root, error) {
	if phase != jailBeforeLaunch && phase != jailAfterLaunch || create && phase != jailBeforeLaunch {
		return nil, ErrLaunchConflict
	}
	if err := n.validate(attempt); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(n.directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	for index, name := range []string{"j", "j/firecracker", "j/firecracker/" + attempt.ID, "j/firecracker/" + attempt.ID + "/root"} {
		if create {
			if err := root.Mkdir(name, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, err
			}
		}
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			return nil, errors.New("jail directory has unsafe type or permissions")
		}
		// Jailer hands only the final root directory to the exact VM account.
		// The parent hierarchy remains private state owned by the service.
		if index == 3 && phase == jailAfterLaunch {
			owner, ok := info.Sys().(*syscall.Stat_t)
			if !ok || owner.Uid != attempt.Plan.Identity.UID || owner.Gid != attempt.Plan.Identity.GID {
				return nil, errors.New("running jail root differs from its launch account")
			}
		} else if err := checkStateOwner(filepath.Join(n.directory, name)); err != nil {
			return nil, err
		}
	}
	return root.OpenRoot("j/firecracker/" + attempt.ID + "/root")
}

func (n nativeLauncher) volumeDevice(ctx context.Context, attempt LaunchAttempt, node launchStorageNode) (*os.File, error) {
	disk := nativeDisks{storage: nativeStorage{directory: n.directory, runner: n.runner, pool: attempt.Plan.PoolName}}
	name, err := machineVolumeName(attempt.Plan.PoolName, node.volume.ID, attempt.MachineID)
	if err != nil {
		return nil, err
	}
	file, err := disk.openVolume(ctx, name, node.volume.Bytes, volumeWriteShared)
	if err != nil {
		return nil, err
	}
	properties, err := disk.storage.properties(ctx, name, "guid", storageOwnerProperty, storageRoleProperty, diskResourceProperty, diskMachineProperty, "volsize", "readonly")
	if err == nil {
		for key, want := range map[string]string{storageOwnerProperty: node.volume.StoreID, storageRoleProperty: node.volume.Role, diskResourceProperty: node.volume.ID, diskMachineProperty: attempt.MachineID} {
			if properties[key] != (zfsProperty{want, "local"}) {
				err = errors.New("opened writable volume owner differs")
			}
		}
		if properties["guid"].value != node.volume.GUID || properties["volsize"].value != strconv.FormatInt(node.volume.Bytes, 10) || properties["readonly"].value != "off" {
			err = errors.New("opened writable volume identity or capacity differs")
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func (n nativeLauncher) checkVolumeNodes(ctx context.Context, jail *os.Root, attempt LaunchAttempt, create bool) error {
	mapping, err := mapLaunchStorage(attempt.Plan.PoolName, attempt.Plan.Root, attempt.Plan.StorageLayout)
	if err != nil {
		return err
	}
	for _, node := range mapping.nodes {
		file, err := n.volumeDevice(ctx, attempt, node)
		if err != nil {
			return err
		}
		err = checkVolumeNode(jail, file, node.path, attempt.Plan.Identity, create)
		err = errors.Join(err, file.Close())
		if err != nil {
			return err
		}
	}
	return nil
}

func checkVolumeNode(jail *os.Root, file *os.File, path string, identity HostIdentity, create bool) error {
	var device unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &device); err != nil {
		return err
	}
	if device.Mode&unix.S_IFMT != unix.S_IFBLK || device.Rdev == 0 {
		return ErrLaunchConflict
	}
	directory, err := jail.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	fd := int(directory.Fd())
	var node unix.Stat_t
	err = unix.Fstatat(fd, path, &node, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) && create {
		if device.Rdev > math.MaxInt {
			return errors.New("unsupported writable device identity")
		}
		if err := unix.Mknodat(fd, path, unix.S_IFBLK|0o600, int(device.Rdev)); err != nil {
			return err
		}
		if err := unix.Fchownat(fd, path, int(identity.UID), int(identity.GID), unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		err = unix.Fstatat(fd, path, &node, unix.AT_SYMLINK_NOFOLLOW)
	}
	if err != nil {
		return err
	}
	if create && node.Mode == unix.S_IFBLK|0o600 && node.Rdev == device.Rdev && node.Uid == 0 && node.Gid == 0 && node.Nlink == 1 {
		if err := unix.Fchownat(fd, path, int(identity.UID), int(identity.GID), unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if err := unix.Fstatat(fd, path, &node, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
	}
	if node.Mode != unix.S_IFBLK|0o600 || node.Rdev != device.Rdev || node.Uid != identity.UID || node.Gid != identity.GID || node.Nlink != 1 {
		return errors.New("private writable device differs from its checked volume")
	}
	return directory.Sync()
}

func (n nativeLauncher) Prepare(ctx context.Context, attempt LaunchAttempt) error {
	if attempt.Stage != "planned" {
		return ErrLaunchConflict
	}
	bootID, err := currentHostBootID()
	if err != nil {
		return err
	}
	if bootID != attempt.HostBootID {
		return ErrLaunchConflict
	}
	unit, err := n.unit(ctx, attempt)
	if err != nil {
		return err
	}
	if unit.active {
		return errors.New("cannot prepare an existing process's jail")
	}
	jail, err := n.openJail(attempt, true, jailBeforeLaunch)
	if err != nil {
		return err
	}
	defer func() { _ = jail.Close() }()
	kernel, err := kernelLaunchFile(attempt.Plan)
	if err != nil {
		return err
	}
	object, err := artifactObject(attempt.Plan.Kernel)
	if err != nil {
		return err
	}
	artifacts, err := os.OpenRoot(filepath.Join(n.directory, "artifacts", object))
	if err != nil {
		return err
	}
	defer func() { _ = artifacts.Close() }()
	// The management service runs with Group=sw-admin. Imported data may
	// retain that GID, including after a portable restore. Require root UID and
	// private regular-file modes without assuming its group number is zero.
	sourceInfo, err := artifacts.Lstat("kernel")
	if err != nil {
		return err
	}
	sourceStat, ok := sourceInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot identify retained kernel ownership")
	}
	source, err := openLaunchFile(artifacts, "kernel", 0, sourceStat.Gid, 0o400)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	uid, gid := attempt.Plan.Identity.UID, attempt.Plan.Identity.GID
	if err := installLaunchFileCached(ctx, jail, "kernel", source, kernel, uid, gid, 0o400, n.verified, attempt.ID+":kernel"); err != nil {
		return err
	}
	boot, err := json.Marshal(attempt.Plan.BootConfig)
	if err != nil {
		return err
	}
	if err := installLaunchFile(ctx, jail, "boot.json", bytes.NewReader(boot), bytesLaunchFile(boot), uid, gid, 0o400); err != nil {
		return err
	}
	if err := n.checkVolumeNodes(ctx, jail, attempt, true); err != nil {
		return err
	}
	if strings.Contains(attempt.Plan.Unit, " internal vmm-launch --state-dir ") {
		if err := prepareBootInvocation(n.directory, attempt); err != nil {
			return err
		}
	}
	units, err := os.OpenRoot(launchUnitDirectory)
	if err != nil {
		return err
	}
	defer func() { _ = units.Close() }()
	unitData := []byte(attempt.Plan.Unit)
	if err := installLaunchFile(ctx, units, attempt.Plan.UnitName, bytes.NewReader(unitData), bytesLaunchFile(unitData), 0, 0, 0o600); err != nil {
		return err
	}
	reload, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = n.runner.Run(reload, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"daemon-reload"}, Env: map[string]string{"LC_ALL": "C"}})
	return err
}

func (n nativeLauncher) verifyJail(ctx context.Context, attempt LaunchAttempt, phase jailPhase) error {
	if err := n.validate(attempt); err != nil {
		return err
	}
	bootID, err := currentHostBootID()
	if err != nil {
		return err
	}
	if bootID != attempt.HostBootID {
		return ErrLaunchConflict
	}
	jail, err := n.openJail(attempt, false, phase)
	if err != nil {
		return err
	}
	defer func() { _ = jail.Close() }()
	kernel, err := kernelLaunchFile(attempt.Plan)
	if err != nil {
		return err
	}
	uid, gid := attempt.Plan.Identity.UID, attempt.Plan.Identity.GID
	if err := verifyLaunchFileCached(ctx, jail, "kernel", kernel, uid, gid, 0o400, n.verified, attempt.ID+":kernel"); err != nil {
		return err
	}
	boot, err := json.Marshal(attempt.Plan.BootConfig)
	if err != nil {
		return err
	}
	if err := verifyLaunchFile(ctx, jail, "boot.json", bytesLaunchFile(boot), uid, gid, 0o400); err != nil {
		return err
	}
	return n.checkVolumeNodes(ctx, jail, attempt, false)
}
