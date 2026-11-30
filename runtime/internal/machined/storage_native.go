package machined

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const storageOwnerProperty = "dev.fairlycertain.somewhere:store"
const storageRoleProperty = "dev.fairlycertain.somewhere:role"

type nativeStorage struct {
	directory string
	runner    runner.Runner
	pool      zfsPoolName
}

func (n nativeStorage) directoryPath() (string, error) {
	resolved, err := filepath.EvalSymlinks(n.directory)
	if err != nil {
		return "", err
	}
	if resolved != n.directory || !filepath.IsAbs(resolved) || strings.IndexFunc(resolved, unicode.IsSpace) >= 0 || strings.ContainsRune(resolved, '\\') || resolved == "/var/lib/incus" || strings.HasPrefix(resolved, "/var/lib/incus/") {
		return "", errors.New("owned storage requires an unredirected absolute state path outside Incus, without whitespace")
	}
	root, err := os.OpenRoot(resolved)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Lstat("storage"); err == nil {
		if err := checkStorageDirectory(root, "storage", true); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return filepath.Join(resolved, "storage"), nil
}

func (n nativeStorage) Plan(ctx context.Context, request StorageRequest) (StoragePlan, error) {
	if err := ctx.Err(); err != nil {
		return StoragePlan{}, err
	}
	directory, err := n.directoryPath()
	if err != nil {
		return StoragePlan{}, err
	}
	available, err := storageAvailable(n.directory)
	if err != nil {
		return StoragePlan{}, err
	}
	return StoragePlan{Request: request, Pool: n.pool.name(), Directory: directory, StateDirectory: filepath.Join(directory, "states"), HostAvailableBytes: available, HostReserveBytes: 64 << 30}, nil
}

func (n nativeStorage) backingPath(store StoragePool) (string, error) {
	if !importIDPattern.MatchString(store.ID) {
		return "", errors.New("invalid storage identity")
	}
	directory, err := n.directoryPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(directory, "pool-"+store.ID+".img"), nil
}

func privateStorageDirectory(root *os.Root, name string) error {
	if err := root.Mkdir(name, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkStorageDirectory(root, name, true); err != nil {
		return err
	}
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func checkStorageDirectory(root *os.Root, name string, private bool) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() || (private && info.Mode().Perm() != 0o700) {
		return errors.New("storage directory must be private and not a symlink")
	}
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return errors.New("storage directory changed while opening")
	}
	return checkStorageFileOwner(file)
}

func (n nativeStorage) openRoot(create bool) (*os.Root, error) {
	if _, err := n.directoryPath(); err != nil {
		return nil, err
	}
	parent, err := os.OpenRoot(n.directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	if create {
		if err := privateStorageDirectory(parent, "storage"); err != nil {
			return nil, err
		}
	} else if err := checkStorageDirectory(parent, "storage", true); err != nil {
		return nil, err
	}
	return parent.OpenRoot("storage")
}

func (n nativeStorage) Backing(ctx context.Context, store StoragePool) (BackingIdentity, error) {
	if err := ctx.Err(); err != nil {
		return BackingIdentity{}, err
	}
	path, err := n.backingPath(store)
	if err != nil {
		return BackingIdentity{}, err
	}
	if store.Backing.Inode == 0 {
		pool, err := n.activePool(ctx)
		if err != nil {
			return BackingIdentity{}, err
		}
		if pool != nil {
			return BackingIdentity{}, errors.New("refusing an existing pool before backing-file identity is recorded")
		}
	}
	root, err := n.openRoot(true)
	if err != nil {
		return BackingIdentity{}, err
	}
	defer func() { _ = root.Close() }()
	return prepareStorageBacking(ctx, root, filepath.Base(path), store)
}

func (n nativeStorage) command(ctx context.Context, name string, args ...string) (string, error) {
	command := runner.Command{Name: "/usr/sbin/" + name, Args: args, Env: map[string]string{"LC_ALL": "C"}}
	if name == "zpool" {
		command.UnsetEnv = []string{"ZPOOL_VDEV_NAME_FOLLOW_LINKS", "ZPOOL_VDEV_NAME_GUID"}
	}
	result, err := n.runner.Run(ctx, command)
	if err != nil {
		// The tool's own first stderr line, such as "dataset does not exist",
		// is the cause a refusal's detail needs. It is bounded and host-side.
		if reason := nativeCommandReason(result.Stderr); reason != "" {
			return "", fmt.Errorf("%s %s failed: %w: %s", name, args[0], err, reason)
		}
		return "", fmt.Errorf("%s %s failed: %w", name, args[0], err)
	}
	return string(result.Stdout), nil
}

// nativeCommandReason returns a host tool's first stderr line, bounded.
func nativeCommandReason(stderr []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(stderr)), "\n")
	line = strings.ToValidUTF8(strings.TrimSpace(line), "?")
	if len(line) > 256 {
		line = strings.ToValidUTF8(line[:256], "") + "..."
	}
	return line
}

func zfsNumber(value string) (uint64, error) {
	number, err := strconv.ParseUint(value, 10, 64)
	if err != nil || value == "" || strings.TrimSpace(value) != value {
		return 0, errors.New("invalid numeric ZFS observation")
	}
	return number, nil
}

func (n nativeStorage) activePool(ctx context.Context) (*PoolObservation, error) {
	output, err := n.command(ctx, "zpool", "list", "-H", "-p", "-o", "name,guid,size,alloc,free,health,autotrim")
	if err != nil {
		return nil, err
	}
	var observation *PoolObservation
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if line == "" || line == "no pools available" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 7 {
			return nil, errors.New("invalid ZFS pool list")
		}
		if fields[0] != n.pool.name() {
			continue
		}
		if observation != nil {
			return nil, errors.New("duplicate pool observation")
		}
		guid, err := zfsNumber(fields[1])
		if err != nil || guid == 0 {
			return nil, errors.New("invalid pool GUID")
		}
		size, err := zfsNumber(fields[2])
		if err != nil {
			return nil, err
		}
		allocated, err := zfsNumber(fields[3])
		if err != nil {
			return nil, err
		}
		free, err := zfsNumber(fields[4])
		if err != nil {
			return nil, err
		}
		if allocated > size || free > size || fields[5] != "ONLINE" {
			return nil, errors.New("owned pool is not healthy")
		}
		if fields[6] != "on" && fields[6] != "off" {
			return nil, errors.New("invalid ZFS autotrim observation")
		}
		observation = &PoolObservation{GUID: fields[1], SizeBytes: size, AllocatedBytes: allocated, FreeBytes: free, Health: fields[5], AutoTrim: fields[6]}
	}
	return observation, nil
}

type zfsProperty struct{ value, source string }

func (n nativeStorage) properties(ctx context.Context, dataset string, names ...string) (map[string]zfsProperty, error) {
	output, err := n.command(ctx, "zfs", "get", "-H", "-p", "-o", "property,value,source", strings.Join(names, ","), dataset)
	if err != nil {
		return nil, err
	}
	values := make(map[string]zfsProperty)
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			return nil, errors.New("invalid ZFS property observation")
		}
		if _, ok := values[fields[0]]; ok {
			return nil, errors.New("duplicate ZFS property observation")
		}
		values[fields[0]] = zfsProperty{fields[1], fields[2]}
	}
	if len(values) != len(names) {
		return nil, errors.New("incomplete ZFS property observation")
	}
	for _, name := range names {
		if _, ok := values[name]; !ok {
			return nil, errors.New("missing ZFS property")
		}
	}
	return values, nil
}

func (n nativeStorage) Observe(ctx context.Context, store StoragePool) (PoolObservation, error) {
	path, err := n.backingPath(store)
	if err != nil {
		return PoolObservation{}, err
	}
	root, err := n.openRoot(false)
	if err != nil {
		return PoolObservation{}, err
	}
	defer func() { _ = root.Close() }()
	backingDiskBytes, err := verifyStorageBacking(root, filepath.Base(path), store.Backing)
	if err != nil {
		return PoolObservation{}, err
	}
	observation, err := n.activePool(ctx)
	if err != nil {
		return PoolObservation{}, err
	}
	if observation == nil {
		return PoolObservation{}, errPoolNotImported
	}
	observation.BackingDiskBytes = backingDiskBytes
	if backingDiskBytes > observation.AllocatedBytes {
		observation.ReclaimableBytes = backingDiskBytes - observation.AllocatedBytes
	}
	if store.GUID != "" && observation.GUID != store.GUID {
		return PoolObservation{}, errors.New("pool GUID differs from its recorded identity")
	}
	properties, err := n.properties(ctx, n.pool.name(), storageOwnerProperty, "canmount", "mountpoint", "compression", "sync", "exec", "setuid", "devices", "readonly")
	if err != nil {
		return PoolObservation{}, err
	}
	if properties[storageOwnerProperty] != (zfsProperty{store.ID, "local"}) {
		return PoolObservation{}, errors.New("pool belongs to another owner")
	}
	for property, want := range map[string]string{"canmount": "off", "mountpoint": "none", "compression": "lz4", "sync": "standard", "exec": "off", "setuid": "off", "devices": "off", "readonly": "off"} {
		if properties[property].value != want {
			return PoolObservation{}, fmt.Errorf("owned pool has unexpected %s", property)
		}
	}
	// Match the exact configured file. The directory and opened inode were
	// checked above; resolving names again adds no identity proof and older
	// libzfs truncates successfully resolved paths to 63 bytes.
	status, err := n.command(ctx, "zpool", "status", "-P", n.pool.name())
	if err != nil {
		return PoolObservation{}, err
	}
	if err := singlePoolBacking(n.pool, status, path); err != nil {
		return PoolObservation{}, err
	}
	return *observation, nil
}

// A single owned file is the supported pool topology. Refuse extra devices,
// logs, caches and redirected backing paths rather than silently adopting them.
func singlePoolBacking(pool zfsPoolName, status, path string) error {
	configuration := false
	var rows [][]string
	for _, line := range strings.Split(status, "\n") {
		line = strings.TrimSpace(line)
		if line == "config:" {
			configuration = true
			continue
		}
		if strings.HasPrefix(line, "errors:") {
			break
		}
		if !configuration || line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "NAME" {
			continue
		}
		rows = append(rows, fields)
	}
	if len(rows) != 2 || len(rows[0]) != 5 || len(rows[1]) != 5 || rows[0][0] != pool.name() || rows[1][0] != path || rows[0][1] != "ONLINE" || rows[1][1] != "ONLINE" {
		return fmt.Errorf("pool does not use exactly its registered backing file %q: observed topology rows %q", path, rows)
	}
	return nil
}

func (n nativeStorage) EnsurePool(ctx context.Context, store StoragePool) (PoolObservation, error) {
	observation, err := n.Observe(ctx, store)
	if err == nil {
		return observation, nil
	}
	if !errors.Is(err, errPoolNotImported) {
		return PoolObservation{}, err
	}
	path, err := n.backingPath(store)
	if err != nil {
		return PoolObservation{}, err
	}
	if store.GUID != "" {
		if _, err := zfsNumber(store.GUID); err != nil {
			return PoolObservation{}, err
		}
		if _, err := n.command(ctx, "zpool", "import", "-N", "-o", "cachefile=none", "-d", path, store.GUID); err != nil {
			return PoolObservation{}, err
		}
	} else {
		_, createErr := n.command(ctx, "zpool", "create", "-m", "none", "-o", "cachefile=none", "-o", "ashift=12", "-o", "autotrim=on",
			"-O", storageOwnerProperty+"="+store.ID, "-O", "canmount=off", "-O", "compression=lz4", "-O", "sync=standard", "-O", "exec=off", "-O", "setuid=off", "-O", "devices=off", "-O", "readonly=off", n.pool.name(), path)
		if createErr != nil {
			// A previous create may have committed its labels before the owner
			// died. Import only this recorded file, without forcing takeover.
			if _, err := n.command(ctx, "zpool", "import", "-N", "-o", "cachefile=none", "-d", path, n.pool.name()); err != nil {
				return PoolObservation{}, errors.Join(createErr, err)
			}
		}
	}
	return n.Observe(ctx, store)
}

func (n nativeStorage) datasetExists(ctx context.Context, name string) (bool, error) {
	output, err := n.command(ctx, "zfs", "list", "-H", "-o", "name", "-r", n.pool.name())
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if line == name {
			return true, nil
		}
	}
	return false, nil
}

func (n nativeStorage) EnsureDatasets(ctx context.Context, store StoragePool) (map[string]string, error) {
	directory, err := n.directoryPath()
	if err != nil {
		return nil, err
	}
	root, err := n.openRoot(false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	datasets := make(map[string]string)
	for _, role := range []string{"images", "machines", "states"} {
		guid, err := n.ensureDataset(ctx, store, root, directory, role)
		if err != nil {
			return nil, err
		}
		datasets[role] = guid
	}
	if _, err := n.command(ctx, "zpool", "sync", n.pool.name()); err != nil {
		return nil, err
	}
	return datasets, nil
}

func (n nativeStorage) ensureDataset(ctx context.Context, store StoragePool, root *os.Root, directory, role string) (string, error) {
	name := n.pool.name() + "/" + role
	mountpoint, canmount := "none", "off"
	if role == "states" {
		mountpoint, canmount = filepath.Join(directory, "states"), "on"
	}
	exists, err := n.datasetExists(ctx, name)
	if err != nil {
		return "", err
	}
	if !exists {
		if store.Stage != "pool-ready" {
			return "", errors.New("a previously prepared storage dataset is missing")
		}
		if role == "states" {
			if err := emptyStorageMountpoint(root); err != nil {
				return "", err
			}
		}
		args := []string{"create", "-o", storageOwnerProperty + "=" + store.ID, "-o", storageRoleProperty + "=" + role, "-o", "canmount=" + canmount, "-o", "mountpoint=" + mountpoint}
		if role == "states" {
			args = append(args, "-o", fmt.Sprintf("quota=%d", uint64(store.Request.StateQuotaGiB)<<30))
		}
		if _, err := n.command(ctx, "zfs", append(args, name)...); err != nil {
			return "", err
		}
	}
	properties, err := n.properties(ctx, name, storageOwnerProperty, storageRoleProperty, "type", "guid", "canmount", "mountpoint", "mounted", "quota", "sync", "exec", "setuid", "devices", "readonly")
	if err != nil {
		return "", err
	}
	if properties[storageOwnerProperty] != (zfsProperty{store.ID, "local"}) || properties[storageRoleProperty] != (zfsProperty{role, "local"}) || properties["type"].value != "filesystem" || properties["canmount"].value != canmount || properties["mountpoint"].value != mountpoint {
		return "", errors.New("storage dataset ownership or configuration differs")
	}
	guid, err := zfsNumber(properties["guid"].value)
	if err != nil || guid == 0 {
		return "", errors.New("invalid owned dataset GUID")
	}
	if expected := store.Datasets[role]; expected != "" && expected != properties["guid"].value {
		return "", errors.New("owned dataset GUID changed")
	}
	for key, want := range map[string]string{"sync": "standard", "exec": "off", "setuid": "off", "devices": "off", "readonly": "off"} {
		if properties[key].value != want {
			return "", errors.New("storage dataset has unsafe properties")
		}
	}
	if role == "states" {
		quota, err := zfsNumber(properties["quota"].value)
		if err != nil || quota != uint64(store.Request.StateQuotaGiB)<<30 {
			return "", errors.New("saved-state quota differs from its recorded limit")
		}
		if properties["mounted"].value != "yes" {
			if err := emptyStorageMountpoint(root); err != nil {
				return "", err
			}
			if _, err := n.command(ctx, "zfs", "mount", name); err != nil {
				return "", err
			}
		}
		mounted, err := n.properties(ctx, name, "mounted")
		if err != nil {
			return "", err
		}
		if mounted["mounted"].value != "yes" {
			return "", errors.New("owned saved-state dataset did not mount")
		}
		if err := verifyStorageMountpoint(mountpoint, name); err != nil {
			return "", err
		}
		if err := sealStorageMountpoint(root); err != nil {
			return "", err
		}
	}
	return properties["guid"].value, nil
}

func emptyStorageMountpoint(root *os.Root) error {
	if err := privateStorageDirectory(root, "states"); err != nil {
		return err
	}
	file, err := root.Open("states")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	entries, err := file.ReadDir(-1)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("refusing to hide files underneath a storage mount")
	}
	return nil
}

func sealStorageMountpoint(root *os.Root) error {
	if err := checkStorageDirectory(root, "states", false); err != nil {
		return err
	}
	if err := root.Chmod("states", 0o700); err != nil {
		return err
	}
	file, err := root.Open("states")
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}
