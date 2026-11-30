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

	"golang.org/x/sys/unix"
)

func captureMemoryName(id string) string { return "save-" + id + "-memory" }
func captureStateName(id string) string  { return "save-" + id + "-state" }
func (n nativeSnapshots) captureDirectory(id string) (*os.Root, error) {
	if !importIDPattern.MatchString(id) {
		return nil, ErrSuspension
	}
	root, err := os.OpenRoot(n.directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	for _, path := range []string{"memory-captures", "memory-captures/" + id} {
		if err := root.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	return n.openCaptureDirectory(id)
}
func (n nativeSnapshots) openCaptureDirectory(id string) (*os.Root, error) {
	if !importIDPattern.MatchString(id) {
		return nil, ErrSuspension
	}
	root, err := os.OpenRoot(n.directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	for _, path := range []string{".", "memory-captures", "memory-captures/" + id} {
		info, err := root.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			return nil, ErrSuspension
		}
		if err := checkStateOwner(filepath.Join(n.directory, path)); err != nil {
			return nil, err
		}
	}
	return root.OpenRoot("memory-captures/" + id)
}
func snapshotRoom(root *os.Root, memory int64) error {
	if memory <= 0 {
		return ErrSuspension
	}
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &fs); err != nil {
		return err
	}
	if fs.Bsize <= 0 || uint64(fs.Bsize) > 1<<30 || fs.Bavail > math.MaxInt64/uint64(fs.Bsize) {
		return ErrSuspension
	}
	available := fs.Bavail * uint64(fs.Bsize)
	if available < uint64(memory)+(64<<20)+(2<<30) {
		return errors.New("insufficient snapshot storage including memory, state and 2 GiB reserve")
	}
	return nil
}
func readSnapshotReceipt(root *os.Root) (SnapshotArtifacts, error) {
	var item SnapshotArtifacts
	uid, gid, ownerErr := snapshotFileOwner()
	if ownerErr != nil {
		return item, ownerErr
	}

	file, err := openLaunchFile(root, "receipt.json", uid, gid, 0o400)
	if err != nil {
		return item, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 64<<10+1))
	if err != nil || len(data) > 64<<10 {
		return item, ErrSuspension
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&item) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return item, ErrSuspension
	}
	return item, validateSnapshotArtifacts(item)
}
func writeSnapshotReceipt(root *os.Root, item SnapshotArtifacts) error {
	uid, gid, err := snapshotFileOwner()
	if err != nil {
		return err
	}

	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	return installLaunchFile(context.Background(), root, "receipt.json", bytes.NewReader(raw), bytesLaunchFile(raw), uid, gid, 0o400)
}
func inspectSnapshotFile(ctx context.Context, root *os.Root, name string, minBytes, maxBytes int64) (SnapshotFile, error) {
	var item SnapshotFile
	uid, gid, ownerErr := snapshotFileOwner()
	if ownerErr != nil {
		return item, ownerErr
	}

	return inspectSnapshotOwned(ctx, root, name, minBytes, maxBytes, uid, gid, 0o400)
}

func inspectSnapshotOwned(ctx context.Context, root *os.Root, name string, minBytes, maxBytes int64, uid, gid uint32, mode os.FileMode) (SnapshotFile, error) {
	var item SnapshotFile
	file, err := openLaunchFile(root, name, uid, gid, mode)
	if err != nil {
		return item, err
	}
	defer func() { _ = file.Close() }()
	var before unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &before); err != nil {
		return item, err
	}
	if before.Size < minBytes || before.Size > maxBytes || before.Blocks < 0 {
		return item, ErrSuspension
	}
	hash, err := hashSnapshotReader(ctx, file, before.Size)
	if err != nil {
		return item, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return item, err
	}
	if before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Uid != after.Uid || before.Gid != after.Gid || before.Nlink != after.Nlink || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim || before.Blocks != after.Blocks {
		return item, ErrSuspension
	}
	if after.Blocks < 0 || after.Blocks > math.MaxInt64/512 {
		return item, ErrSuspension
	}
	return SnapshotFile{SHA256: hash, Bytes: after.Size, PhysicalBytes: uint64(after.Blocks) * 512, Device: after.Dev, Inode: after.Ino}, nil
}
func hashSnapshotReader(ctx context.Context, source io.Reader, expected int64) (string, error) {
	hash := sha256.New()
	size, err := io.CopyBuffer(hash, launchReader{ctx, io.LimitReader(source, expected+1)}, make([]byte, 64<<10))
	if err != nil || size != expected {
		return "", errors.Join(ErrSuspension, err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
func sealSnapshotFile(ctx context.Context, source *os.Root, name string, target *os.Root, destination string, identity HostIdentity, minBytes, maxBytes int64) (SnapshotFile, error) {
	var item SnapshotFile
	file, err := openLaunchFile(source, name, identity.UID, identity.GID, 0o600)
	if err != nil {
		return item, err
	}
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return item, err
	}
	if stat.Size < minBytes || stat.Size > maxBytes {
		return item, ErrSuspension
	}
	if err := file.Chown(os.Geteuid(), os.Getegid()); err != nil {
		return item, err
	}
	if err := file.Chmod(0o400); err != nil {
		return item, err
	}
	if err := file.Sync(); err != nil {
		return item, err
	}
	from, err := source.Open(".")
	if err != nil {
		return item, err
	}
	defer func() { _ = from.Close() }()
	to, err := target.Open(".")
	if err != nil {
		return item, err
	}
	defer func() { _ = to.Close() }()
	if err := unix.Renameat2(int(from.Fd()), name, int(to.Fd()), destination, unix.RENAME_NOREPLACE); err != nil {
		return item, err
	}
	if err := errors.Join(from.Sync(), to.Sync()); err != nil {
		return item, err
	}
	item, err = inspectSnapshotFile(ctx, target, destination, minBytes, maxBytes)
	if err != nil || item.Device != stat.Dev || item.Inode != stat.Ino {
		return item, errors.Join(ErrSuspension, err)
	}
	return item, nil
}
func (n nativeSnapshots) Verify(ctx context.Context, source LaunchAttempt, item SnapshotArtifacts) error {
	if err := snapshotArtifactsForSource(source, item); err != nil {
		return err
	}

	return n.verifyCaptureFiles(ctx, item)
}

func (n nativeSnapshots) verifyCaptureFiles(ctx context.Context, item SnapshotArtifacts) error {
	if validateSnapshotArtifacts(item) != nil {
		return ErrSuspension
	}
	root, err := n.openCaptureDirectory(item.ID)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	memory, err := inspectSnapshotFile(ctx, root, "memory", item.Memory.Bytes, item.Memory.Bytes)
	if err != nil || memory != item.Memory {
		return errors.Join(ErrSuspension, err)
	}
	state, err := inspectSnapshotFile(ctx, root, "state", item.State.Bytes, item.State.Bytes)
	if err != nil || state != item.State {
		return errors.Join(ErrSuspension, err)
	}
	return nil
}

func snapshotFileOwner() (uint32, uint32, error) {
	uid, gid := os.Geteuid(), os.Getegid()
	if uid < 0 || int64(uid) > math.MaxUint32 || gid < 0 || int64(gid) > math.MaxUint32 {
		return 0, 0, ErrSuspension
	}
	return uint32(uid), uint32(gid), nil
}
