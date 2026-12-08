package machined

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"golang.org/x/sys/unix"
)

func cleanupMountID(file *os.File) (uint64, error) {
	var info unix.Statx_t
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_MNT_ID, &info); err != nil {
		return 0, err
	}
	if info.Mask&unix.STATX_MNT_ID == 0 {
		return 0, ErrMachineDestruction
	}
	return info.Mnt_id, nil
}

func cleanupRootMount(root *os.Root) (uint64, error) {
	file, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	defer func() { _ = file.Close() }()
	return cleanupMountID(file)
}

func cleanupNodeKind(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return "directory"
	case unix.S_IFREG:
		return "regular"
	case unix.S_IFSOCK:
		return "socket"
	case unix.S_IFCHR:
		return "character"
	case unix.S_IFBLK:
		return "block"
	default:
		return ""
	}
}

// O_PATH does not open a device, block on a FIFO or follow a symlink. Mount
// identity is checked before reading bytes or descending into a directory.
func inspectCleanupFile(ctx context.Context, root *os.Root, name string, mount uint64) (CleanupFileIdentity, error) {
	return inspectCleanupFileLimit(ctx, root, name, mount, 256<<20+1)
}

func cleanupContentStamp(stat unix.Stat_t) unix.Stat_t {
	// Reading content can change atime. Ownership, links, size, mtime and
	// ctime must still match, including writes that restore the old mtime.
	stat.Atim = unix.Timespec{}
	return stat
}

func inspectCleanupFileLimit(ctx context.Context, root *os.Root, name string, mount uint64, maximum int64) (CleanupFileIdentity, error) {
	var item CleanupFileIdentity
	file, err := root.OpenFile(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return item, err
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return item, err
	}
	actualMount, err := cleanupMountID(file)
	if err != nil || actualMount != mount {
		return item, errors.Join(ErrMachineDestruction, err)
	}
	item = CleanupFileIdentity{Path: name, Kind: cleanupNodeKind(stat.Mode), Mode: stat.Mode & 0o7777, UID: stat.Uid, GID: stat.Gid, Device: stat.Dev, Inode: stat.Ino, Rdev: stat.Rdev, Links: 1, Bytes: stat.Size}
	if item.Kind == "" || item.Mode > 0o777 || item.Kind != "directory" && stat.Nlink != 1 {
		return item, ErrMachineDestruction
	}
	if item.Kind == "directory" {
		item.Links = 0
	} // Directory link counts change during removal.
	if item.Kind == "regular" {
		if stat.Size < 0 || stat.Size > maximum {
			return item, ErrMachineDestruction
		}
		content, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return item, err
		}
		defer func() { _ = content.Close() }()
		var opened unix.Stat_t
		if err := unix.Fstat(int(content.Fd()), &opened); err != nil {
			return item, err
		}
		openedMount, err := cleanupMountID(content)
		if err != nil || openedMount != mount || opened != stat {
			return item, errors.Join(ErrMachineDestruction, err)
		}
		stamp := cleanupContentStamp(stat)
		hash := sha256.New()
		size, err := io.Copy(hash, launchReader{ctx, content})
		if err != nil || size != stat.Size {
			return item, errors.Join(ErrMachineDestruction, err)
		}
		var after unix.Stat_t
		if err := unix.Fstat(int(content.Fd()), &after); err != nil || cleanupContentStamp(after) != stamp {
			return item, errors.Join(ErrMachineDestruction, err)
		}
		item.SHA256 = hex.EncodeToString(hash.Sum(nil))
	}
	return item, validateCleanupFile(item)
}

func sameCleanupFile(a, b CleanupFileIdentity) bool {
	if a.Kind == "directory" && b.Kind == "directory" {
		a.Bytes, b.Bytes = 0, 0
		a.Links, b.Links = 0, 0
	}
	return a == b
}

func cleanupDirectoryNames(root *os.Root, name string) ([]string, error) {
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	names, err := file.Readdirnames(-1)
	slices.Sort(names)
	return names, err
}

func cleanupExpectedFile(a LaunchAttempt, name string) (runtimeimage.File, error) {
	switch name {
	case "root/kernel", "root/.kernel.prepare":
		return kernelLaunchFile(a.Plan)
	case "root/boot.json", "root/.boot.json.prepare":
		data, err := json.Marshal(a.Plan.BootConfig)
		if err != nil {
			return runtimeimage.File{}, err
		}
		return bytesLaunchFile(data), nil
	case "root/firecracker":
		for _, item := range a.Plan.VMM.Files {
			if item.Path == "firecracker" && item.Bytes > 0 && item.Bytes <= 128<<20 {
				return item, nil
			}
		}
	}
	return runtimeimage.File{}, ErrMachineDestruction
}

func checkCleanupJailFile(a LaunchAttempt, item CleanupFileIdentity) error {
	if item.Kind != cleanupJailKind(item.Path) || item.Kind == "" {
		return ErrMachineDestruction
	}
	serviceUID, serviceGID := int64(os.Geteuid()), int64(os.Getegid())
	guest := item.UID == a.Plan.Identity.UID && item.GID == a.Plan.Identity.GID
	service := int64(item.UID) == serviceUID && (int64(item.GID) == serviceGID || item.GID == 0)
	if item.Kind == "directory" {
		if item.Mode != 0o700 || !guest && !service {
			return ErrMachineDestruction
		}
		return nil
	}
	partial := strings.Contains(item.Path, "/.") && strings.HasSuffix(item.Path, ".prepare")
	if partial {
		expected, err := cleanupExpectedFile(a, item.Path)
		if err != nil || !guest && !service || item.Mode != 0o600 && item.Mode != 0o400 || item.Bytes > expected.Bytes+1 {
			return errors.Join(ErrMachineDestruction, err)
		}
		return nil
	}
	// The unit's PIDFile is written by the service, not the guest. systemd
	// removes it on a clean stop, but a VMM killed by a host shutdown leaves it.
	if item.Path == "root/firecracker.pid" {
		if !service || item.Mode != 0o600 || item.Bytes > 32 {
			return ErrMachineDestruction
		}
		return nil
	}
	if !guest {
		return ErrMachineDestruction
	}
	switch item.Kind {
	case "regular":
		expected, err := cleanupExpectedFile(a, item.Path)
		mode := uint32(0o400)
		if item.Path == "root/firecracker" {
			mode = 0o500
		}
		if err == nil && item.Path == "root/firecracker" && !a.Process.ControlReady && a.Process.GuestBootID == "" && item.Mode == mode && item.Bytes < expected.Bytes {
			return nil
		}
		if err != nil || item.Mode != mode || item.Bytes != expected.Bytes || item.SHA256 != expected.SHA256 {
			return errors.Join(ErrMachineDestruction, err)
		}
	case "socket":
		if item.Mode != 0o700 {
			return ErrMachineDestruction
		}
	case "character":
		if item.Mode != 0o600 {
			return ErrMachineDestruction
		}
		host, err := os.Lstat("/" + strings.TrimPrefix(item.Path, "root/"))
		if err != nil {
			return err
		}
		info, ok := host.Sys().(*syscall.Stat_t)
		if !ok || info.Mode&unix.S_IFMT != unix.S_IFCHR || info.Rdev != item.Rdev {
			return ErrMachineDestruction
		}
	case "block":
		mapping, err := mapLaunchStorage(a.Plan.PoolName, a.Plan.Root, a.Plan.StorageLayout)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(mapping.nodes, func(node launchStorageNode) bool { return item.Path == "root/"+node.path }) {
			return ErrMachineDestruction
		}
		// This is an alias inside the checked jail, not the volume itself. Removing
		// it never opens or changes the underlying device. Its rdev is pinned below.
		if item.Mode != 0o600 || item.Rdev == 0 {
			return ErrMachineDestruction
		}
	default:
		return ErrMachineDestruction
	}
	return nil
}

func (n nativeLauncher) cleanupBootRoot(a LaunchAttempt) (*os.Root, uint64, error) {
	state, err := os.OpenRoot(n.directory)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = state.Close() }()
	mount, err := cleanupRootMount(state)
	if err != nil {
		return nil, 0, err
	}
	root, err := openBootDirectory(n.directory, a.ID)
	if err != nil {
		return nil, 0, err
	}
	actual, err := cleanupRootMount(root)
	if err != nil || actual != mount {
		_ = root.Close()
		return nil, 0, errors.Join(ErrMachineDestruction, err)
	}
	return root, mount, nil
}

func (n nativeLauncher) reviewJailFiles(ctx context.Context, a LaunchAttempt) (LaunchFileCleanup, error) {
	boot, err := currentHostBootID()
	set := LaunchFileCleanup{AttemptID: a.ID, MachineID: a.MachineID, HostBootID: boot, Jail: []CleanupFileIdentity{}, Retained: []CleanupFileIdentity{}}
	if err != nil {
		return set, err
	}
	root, mount, err := n.cleanupBootRoot(a)
	if errors.Is(err, os.ErrNotExist) {
		return set, nil
	}
	if err != nil {
		return set, err
	}
	defer func() { _ = root.Close() }()
	parent, err := inspectCleanupFile(ctx, root, ".", mount)
	if err != nil {
		return set, err
	}
	set.Parent = &parent
	names, err := cleanupDirectoryNames(root, ".")
	if err != nil {
		return set, err
	}
	for _, name := range names {
		if name == "root" {
			continue
		}
		mode := cleanupDiagnosticMode(name)
		if mode == 0 {
			return set, ErrMachineDestruction
		}
		item, err := inspectCleanupFile(ctx, root, name, mount)
		if err != nil {
			return set, err
		}
		if item.Kind != "regular" || int64(item.UID) != int64(os.Geteuid()) || item.GID != 0 && item.GID != parent.GID || item.Mode != mode && (!strings.HasPrefix(name, ".") || item.Mode != 0o400) || item.Bytes > bootLogLimit+1 {
			return set, ErrMachineDestruction
		}
		if name == "launch.json" {
			invocation, err := loadBootInvocation(root, a.ID)
			if err != nil || invocation != invocationFor(a) {
				return set, errors.Join(ErrMachineDestruction, err)
			}
		}
		set.Retained = append(set.Retained, item)
	}
	pending := []string{"root"}
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		item, err := inspectCleanupFile(ctx, root, name, mount)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return set, err
		}
		if err := checkCleanupJailFile(a, item); err != nil {
			return set, err
		}
		set.Jail = append(set.Jail, item)
		if len(set.Jail) > 32 {
			return set, ErrMachineDestruction
		}
		if item.Kind == "directory" {
			names, err := cleanupDirectoryNames(root, name)
			if err != nil {
				return set, err
			}
			for _, child := range names {
				pending = append(pending, name+"/"+child)
			}
		}
	}
	slices.SortFunc(set.Jail, func(a, b CleanupFileIdentity) int { return cmp.Compare(a.Path, b.Path) })
	return set, validateLaunchFileCleanup(set)
}

func compareCleanupRemainder(current, reviewed LaunchFileCleanup) error {
	if current.AttemptID != reviewed.AttemptID || current.MachineID != reviewed.MachineID {
		return ErrMachineDestruction
	}
	if current.Parent == nil {
		if reviewed.Parent != nil {
			return ErrMachineDestruction
		}
	} else if reviewed.Parent == nil || !sameCleanupFile(*current.Parent, *reviewed.Parent) {
		return ErrMachineDestruction
	}
	if !slices.Equal(current.Retained, reviewed.Retained) {
		return ErrMachineDestruction
	}
	for _, entry := range current.Jail {
		index := slices.IndexFunc(reviewed.Jail, func(item CleanupFileIdentity) bool { return item.Path == entry.Path })
		if index < 0 || !sameCleanupFile(entry, reviewed.Jail[index]) {
			return ErrMachineDestruction
		}
	}
	return nil
}

// No caller can supply deletion paths. The entry identity was captured by the
// native owner and published before removal. Absence also requires a parent sync.
func removeCleanupFile(ctx context.Context, root *os.Root, mount uint64, entry CleanupFileIdentity) error {
	return removeCleanupFileLimit(ctx, root, mount, entry, 256<<20+1)
}

func removeCleanupFileLimit(ctx context.Context, root *os.Root, mount uint64, entry CleanupFileIdentity, maximum int64) error {
	current, err := inspectCleanupFileLimit(ctx, root, entry.Path, mount, maximum)
	if errors.Is(err, os.ErrNotExist) {
		return syncCleanupParent(ctx, root, mount, entry.Path)
	}
	if err != nil {
		return err
	}
	if !sameCleanupFile(current, entry) {
		return ErrMachineDestruction
	}
	if err := root.Remove(entry.Path); err != nil {
		return err
	}
	return syncCleanupParent(ctx, root, mount, entry.Path)
}

// Root.OpenFile follows in-root symlinks after an O_NOFOLLOW error. Use kernel
// directory opens for every component so a replaced parent cannot redirect sync.
func openCleanupSyncParent(root *os.Root, name string) (*os.File, error) {
	parent, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(name, "/") {
		if part == "." {
			continue
		}
		if part == "" || part == ".." {
			_ = parent.Close()
			return nil, ErrMachineDestruction
		}
		fd, err := unix.Openat(int(parent.Fd()), part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = parent.Close()
		if err != nil {
			return nil, err
		}
		parent = os.NewFile(uintptr(fd), part)
	}
	return parent, nil
}

// A lost reply may follow unlink but precede fsync. Even absence needs a durable
// parent before acknowledgement. Removed ancestors are adopted by syncing their
// closest existing parent inside the checked root and mount.
func syncCleanupParent(ctx context.Context, root *os.Root, mount uint64, name string) error {
	parentName := path.Dir(name)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		parent, err := openCleanupSyncParent(root, parentName)
		if errors.Is(err, os.ErrNotExist) && parentName != "." {
			parentName = path.Dir(parentName)
			continue
		}
		if err != nil {
			return err
		}
		defer func() { _ = parent.Close() }()
		actual, err := cleanupMountID(parent)
		if err != nil || actual != mount {
			return errors.Join(ErrMachineDestruction, err)
		}
		return parent.Sync()
	}
}

func (n nativeLauncher) removeJailFiles(ctx context.Context, a LaunchAttempt, set LaunchFileCleanup) error {
	current, err := n.reviewJailFiles(ctx, a)
	if err != nil {
		return err
	}
	if err := compareCleanupRemainder(current, set); err != nil {
		return err
	}
	if current.Parent == nil {
		return nil
	}
	root, mount, err := n.cleanupBootRoot(a)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// Reverse lexical order removes every child before its directory.
	for _, entry := range slices.Backward(set.Jail) {
		if err := removeCleanupFile(ctx, root, mount, entry); err != nil {
			return err
		}
	}
	remaining, err := n.reviewJailFiles(ctx, a)
	if err != nil {
		return err
	}
	if len(remaining.Jail) != 0 {
		return ErrMachineDestruction
	}
	return compareCleanupRemainder(remaining, set)
}

// The jailed identity cannot write while we check and unlink. A process outside
// its expected unit is not ours to kill and blocks cleanup instead.
func requireIdleJailIdentity(ctx context.Context, identity HostIdentity) error {
	if identity.UID == 0 || identity.GID == 0 {
		return ErrMachineDestruction
	}
	ids, err := liveHostIdentityIDs(ctx)
	if err != nil {
		return err
	}
	if slices.Contains(ids.UIDs, identity.UID) || slices.Contains(ids.GIDs, identity.GID) {
		return ErrMachineDestruction
	}
	return nil
}

func (n nativeLauncher) requireInactiveFiles(ctx context.Context, a LaunchAttempt) error {
	unit, _, err := n.retirementUnit(ctx, a)
	if err != nil || unit.active {
		return errors.Join(ErrMachineDestruction, err)
	}
	if _, err := retirementCgroup(launchUnitName(a)); err != nil {
		return err
	}
	if unpreparedColdAttempt(a) {
		return nil
	}
	return requireIdleJailIdentity(ctx, a.Plan.Identity)
}

func (n nativeLauncher) ReviewFiles(ctx context.Context, a LaunchAttempt) (LaunchFileCleanup, error) {
	if err := n.requireInactiveFiles(ctx, a); err != nil {
		return LaunchFileCleanup{}, err
	}
	set, err := n.reviewJailFiles(ctx, a)
	if err != nil {
		return set, err
	}
	units, err := os.OpenRoot(launchUnitDirectory)
	if err != nil {
		return set, err
	}
	defer func() { _ = units.Close() }()
	mount, err := cleanupRootMount(units)
	if err != nil {
		return set, err
	}
	entry, err := inspectCleanupFile(ctx, units, launchUnitName(a), mount)
	if err == nil {
		set.Unit = &entry
	} else if !errors.Is(err, os.ErrNotExist) {
		return set, err
	}
	return set, validateLaunchFileCleanup(set)
}

func (n nativeLauncher) reloadRemovedUnit(ctx context.Context, a LaunchAttempt) error {
	if _, err := n.runner.Run(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"daemon-reload"}, Env: map[string]string{"LC_ALL": "C"}}); err != nil {
		return err
	}
	// A failed unit may remain cached after its fragment is removed. This scoped
	// reset retains our exit.json and is accepted only after positive inspection.
	_, _ = n.runner.Run(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"reset-failed", "--", launchUnitName(a)}, Env: map[string]string{"LC_ALL": "C"}})
	return n.requireInactiveFiles(ctx, a)
}

func (n nativeLauncher) RemoveFiles(ctx context.Context, a LaunchAttempt, set LaunchFileCleanup) error {
	if !unpreparedColdAttempt(a) {
		if err := n.validate(a); err != nil {
			return err
		}
	}
	if validateLaunchFileCleanup(set) != nil || set.AttemptID != a.ID || set.MachineID != a.MachineID {
		return ErrMachineDestruction
	}
	if unpreparedColdAttempt(a) && (set.Parent != nil || set.Unit != nil || len(set.Jail) != 0 || len(set.Retained) != 0) {
		return ErrMachineDestruction
	}
	units, err := os.OpenRoot(launchUnitDirectory)
	if err != nil {
		return err
	}
	defer func() { _ = units.Close() }()
	mount, err := cleanupRootMount(units)
	if err != nil {
		return err
	}
	unit, err := inspectCleanupFile(ctx, units, launchUnitName(a), mount)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return err
	}
	if !missing && (set.Unit == nil || !sameCleanupFile(unit, *set.Unit)) {
		return ErrMachineDestruction
	}
	if err := n.requireInactiveFiles(ctx, a); err != nil {
		if !missing || set.Unit == nil {
			return err
		}
		// Only a persisted identity permits recovery of our unlink/reload gap.
		// Already absent units take no control-plane action on completed replay.
		if err := requireIdleJailIdentity(ctx, a.Plan.Identity); err != nil {
			return err
		}
		if err := n.reloadRemovedUnit(ctx, a); err != nil {
			return err
		}
	}
	current, err := n.reviewJailFiles(ctx, a)
	if err != nil {
		return err
	}
	if err := compareCleanupRemainder(current, set); err != nil {
		return err
	}
	if set.Unit != nil {
		if err := removeCleanupFile(ctx, units, mount, *set.Unit); err != nil {
			return err
		}
	}
	if !missing {
		if err := n.reloadRemovedUnit(ctx, a); err != nil {
			return err
		}
	}
	if err := n.removeJailFiles(ctx, a, set); err != nil {
		return err
	}
	if _, err := units.Lstat(launchUnitName(a)); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(ErrMachineDestruction, err)
	}
	return n.requireInactiveFiles(ctx, a)
}

func (n nativeLauncher) requireInactiveUnitNoProc(ctx context.Context, a LaunchAttempt) error {
	unit, _, err := n.retirementUnit(ctx, a)
	if err != nil || unit.active {
		return errors.Join(ErrMachineDestruction, err)
	}
	if _, err := retirementCgroup(launchUnitName(a)); err != nil {
		return err
	}
	return nil
}

func (n nativeLauncher) reloadRemovedUnits(ctx context.Context, unitNames []string) error {
	if _, err := n.runner.Run(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"daemon-reload"}, Env: map[string]string{"LC_ALL": "C"}}); err != nil {
		return err
	}
	args := make([]string, 0, len(unitNames)+2)
	args = append(args, "reset-failed", "--")
	args = append(args, unitNames...)
	_, _ = n.runner.Run(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: args, Env: map[string]string{"LC_ALL": "C"}})
	return nil
}

// RemoveFilesBatch removes launch units and jail files across every attempt of one machine
// while amortizing `liveHostIdentityIDs` (/proc scan) and `systemctl daemon-reload` to one pass
// instead of repeating them per launch attempt.
func (n nativeLauncher) RemoveFilesBatch(ctx context.Context, attempts []LaunchAttempt, sets []LaunchFileCleanup) error {
	if len(sets) != len(attempts) {
		return ErrMachineDestruction
	}
	if len(sets) == 0 {
		return nil
	}
	units, err := os.OpenRoot(launchUnitDirectory)
	if err != nil {
		return err
	}
	defer func() { _ = units.Close() }()
	mount, err := cleanupRootMount(units)
	if err != nil {
		return err
	}

	var liveIDs *identityAllocations
	checkIdle := func(identity HostIdentity) error {
		if identity.UID == 0 || identity.GID == 0 {
			return ErrMachineDestruction
		}
		if liveIDs == nil {
			ids, err := liveHostIdentityIDs(ctx)
			if err != nil {
				return err
			}
			liveIDs = &ids
		}
		if slices.Contains(liveIDs.UIDs, identity.UID) || slices.Contains(liveIDs.GIDs, identity.GID) {
			return ErrMachineDestruction
		}
		return nil
	}

	missing := make([]bool, len(attempts))
	var recoverReload []string
	for i, a := range attempts {
		set := sets[i]
		if !unpreparedColdAttempt(a) {
			if err := n.validate(a); err != nil {
				return err
			}
		}
		if validateLaunchFileCleanup(set) != nil || set.AttemptID != a.ID || set.MachineID != a.MachineID {
			return ErrMachineDestruction
		}
		if unpreparedColdAttempt(a) && (set.Parent != nil || set.Unit != nil || len(set.Jail) != 0 || len(set.Retained) != 0) {
			return ErrMachineDestruction
		}
		unit, err := inspectCleanupFile(ctx, units, launchUnitName(a), mount)
		isMissing := errors.Is(err, os.ErrNotExist)
		if err != nil && !isMissing {
			return err
		}
		if !isMissing && (set.Unit == nil || !sameCleanupFile(unit, *set.Unit)) {
			return ErrMachineDestruction
		}
		missing[i] = isMissing
		inactiveErr := n.requireInactiveUnitNoProc(ctx, a)
		if inactiveErr == nil && !unpreparedColdAttempt(a) {
			inactiveErr = checkIdle(a.Plan.Identity)
		}
		if inactiveErr != nil {
			if !isMissing || set.Unit == nil {
				return inactiveErr
			}
			if err := checkIdle(a.Plan.Identity); err != nil {
				return err
			}
			recoverReload = append(recoverReload, launchUnitName(a))
		}
	}
	if len(recoverReload) > 0 {
		if err := n.reloadRemovedUnits(ctx, recoverReload); err != nil {
			return err
		}
		liveIDs = nil
		for i, a := range attempts {
			if err := n.requireInactiveUnitNoProc(ctx, a); err != nil {
				return err
			}
			if !unpreparedColdAttempt(a) {
				if err := checkIdle(a.Plan.Identity); err != nil {
					return err
				}
			}
			_ = i
		}
	}

	for i, a := range attempts {
		current, err := n.reviewJailFiles(ctx, a)
		if err != nil {
			return err
		}
		if err := compareCleanupRemainder(current, sets[i]); err != nil {
			return err
		}
	}

	var removedUnits []string
	for i, a := range attempts {
		set := sets[i]
		if set.Unit != nil {
			if err := removeCleanupFile(ctx, units, mount, *set.Unit); err != nil {
				return err
			}
		}
		if !missing[i] {
			removedUnits = append(removedUnits, launchUnitName(a))
		}
	}
	if len(removedUnits) > 0 {
		if err := n.reloadRemovedUnits(ctx, removedUnits); err != nil {
			return err
		}
	}

	for i, a := range attempts {
		if err := n.removeJailFiles(ctx, a, sets[i]); err != nil {
			return err
		}
		if _, err := units.Lstat(launchUnitName(a)); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(ErrMachineDestruction, err)
		}
	}

	// Single post-removal verification pass across every attempt.
	liveIDs = nil
	for _, a := range attempts {
		if err := n.requireInactiveUnitNoProc(ctx, a); err != nil {
			return err
		}
		if !unpreparedColdAttempt(a) {
			if err := checkIdle(a.Plan.Identity); err != nil {
				return err
			}
		}
	}
	return nil
}
