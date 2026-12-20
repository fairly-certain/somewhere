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
	"reflect"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

const (
	snapshotCopyBufferSize     = 4 << 20
	maxVerifiedSnapshotEntries = 64
)

type verifiedSnapshotKey struct {
	scope  string
	dev    uint64
	ino    uint64
	size   int64
	blocks int64
	mode   uint32
	uid    uint32
	gid    uint32
	mtim   unix.Timespec
	ctim   unix.Timespec
}

func makeVerifiedSnapshotKey(scope string, stat unix.Stat_t) verifiedSnapshotKey {
	return verifiedSnapshotKey{
		scope:  scope,
		dev:    stat.Dev,
		ino:    stat.Ino,
		size:   stat.Size,
		blocks: stat.Blocks,
		mode:   stat.Mode,
		uid:    stat.Uid,
		gid:    stat.Gid,
		mtim:   stat.Mtim,
		ctim:   stat.Ctim,
	}
}

func snapshotStatUnchanged(before, after unix.Stat_t) bool {
	return before.Dev == after.Dev &&
		before.Ino == after.Ino &&
		before.Mode == after.Mode &&
		before.Uid == after.Uid &&
		before.Gid == after.Gid &&
		before.Nlink == after.Nlink &&
		before.Size == after.Size &&
		before.Mtim == after.Mtim &&
		before.Ctim == after.Ctim &&
		before.Blocks == after.Blocks
}

type verifiedSnapshotCache struct {
	mu      sync.Mutex
	entries map[verifiedSnapshotKey]string
	order   []verifiedSnapshotKey
	hashes  atomic.Int64
	clones  atomic.Int64
	copies  atomic.Int64
}

func newVerifiedSnapshotCache() *verifiedSnapshotCache {
	return &verifiedSnapshotCache{entries: make(map[verifiedSnapshotKey]string)}
}

func (c *verifiedSnapshotCache) lookup(scope string, stat unix.Stat_t, wantSHA string) bool {
	if c == nil || scope == "" || wantSHA == "" {
		return false
	}
	c.mu.Lock()
	got, ok := c.entries[makeVerifiedSnapshotKey(scope, stat)]
	c.mu.Unlock()
	return ok && got == wantSHA
}

func (c *verifiedSnapshotCache) record(scope string, stat unix.Stat_t, sha string) {
	if c == nil || scope == "" || sha == "" {
		return
	}
	key := makeVerifiedSnapshotKey(scope, stat)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[verifiedSnapshotKey]string)
	}
	if _, exists := c.entries[key]; exists {
		c.entries[key] = sha
		return
	}
	for len(c.order) >= maxVerifiedSnapshotEntries {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
	c.order = append(c.order, key)
	c.entries[key] = sha
}

func (n nativeResumes) savedDirectory(attempt LaunchAttempt, create bool) (*os.Root, error) {
	if err := n.validate(attempt); err != nil {
		return nil, err
	}
	parent, err := openBootDirectory(n.directory, attempt.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	jail, err := parent.OpenRoot("root")
	if err != nil {
		return nil, err
	}
	defer func() { _ = jail.Close() }()
	if create {
		if err := jail.Mkdir("saved", 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, err := jail.Lstat("saved")
		if err != nil {
			return nil, err
		}
		var stat unix.Stat_t
		if err := unix.Lstat(attempt.Plan.JailRoot+"/saved", &stat); err != nil {
			return nil, err
		}
		if !info.IsDir() || stat.Uid != 0 || (stat.Gid != attempt.Plan.Identity.GID || info.Mode().Perm() != 0o550) && (int64(stat.Gid) != int64(os.Getegid()) || info.Mode().Perm() != 0o700) {
			return nil, ErrResume
		}
		if err := jail.Chown("saved", 0, int(attempt.Plan.Identity.GID)); err != nil {
			return nil, err
		}
		if err := jail.Chmod("saved", 0o550); err != nil {
			return nil, err
		}
	}
	info, err := jail.Lstat("saved")
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Lstat(attempt.Plan.JailRoot+"/saved", &stat); err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o550 || stat.Uid != 0 || stat.Gid != attempt.Plan.Identity.GID {
		return nil, ErrResume
	}
	return jail.OpenRoot("saved")
}

func (n nativeResumes) PrepareFiles(ctx context.Context, generation SavedGeneration, attempt LaunchAttempt) (ResumeFiles, error) {
	var files ResumeFiles
	if validateSavedGeneration(generation) != nil || attempt.ResumeGenerationID != generation.ID || attempt.MachineID != generation.Machine.ID {
		return files, ErrResume
	}
	target, err := n.savedDirectory(attempt, true)
	if err != nil {
		return files, err
	}
	defer func() { _ = target.Close() }()
	boot, err := openBootDirectory(n.directory, attempt.ID)
	if err != nil {
		return files, err
	}
	defer func() { _ = boot.Close() }()
	if file, err := openBootFile(boot, "resume-files.json", 0o400); err == nil {
		defer func() { _ = file.Close() }()
		if err := decodeResumeFiles(file, &files); err != nil {
			return files, err
		}
		return files, n.verifyResumeFiles(ctx, generation, attempt, files)
	} else if !errors.Is(err, os.ErrNotExist) {
		return files, err
	}
	source, err := n.openCaptureDirectory(generation.Artifacts.ID)
	if err != nil {
		return files, err
	}
	defer func() { _ = source.Close() }()
	if err := n.verifyCaptureFilesStat(ctx, generation.Artifacts); err != nil {
		return files, err
	}
	uid, gid, err := snapshotFileOwner()
	if err != nil {
		return files, err
	}
	memory, err := installSnapshotFile(ctx, target, "memory", source, "memory", generation.Artifacts.Memory, uid, gid, 0, attempt.Plan.Identity.GID, n.verified, attempt.ID)
	if err != nil {
		return files, err
	}
	state, err := installSnapshotFile(ctx, target, "state", source, "state", generation.Artifacts.State, uid, gid, 0, attempt.Plan.Identity.GID, n.verified, attempt.ID)
	if err != nil {
		return files, err
	}
	files = ResumeFiles{GenerationID: generation.ID, AttemptID: attempt.ID, Memory: memory, State: state}
	if err := validateResumeFiles(files, generation, attempt.ID); err != nil {
		return files, err
	}
	data, err := json.Marshal(files)
	if err != nil {
		return files, err
	}
	err = installLaunchFile(ctx, boot, "resume-files.json", bytes.NewReader(data), bytesLaunchFile(data), uid, gid, 0o400)
	return files, err
}

// verifyCaptureFilesStat checks capture file identity, ownership, mode, link count
// and size without re-hashing the multi-GiB memory file. It still hashes state,
// which is small; the full memory digest is verified once during PrepareFiles (or
// the first LoadPaused check after a restart).
func (n nativeResumes) verifyCaptureFilesStat(ctx context.Context, item SnapshotArtifacts) error {
	if validateSnapshotArtifacts(item) != nil {
		return ErrSuspension
	}
	root, err := n.openCaptureDirectory(item.ID)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	uid, gid, err := snapshotFileOwner()
	if err != nil {
		return err
	}
	memFile, err := openLaunchFile(root, "memory", uid, gid, 0o400)
	if err != nil {
		return err
	}
	var stat unix.Stat_t
	statErr := unix.Fstat(int(memFile.Fd()), &stat)
	_ = memFile.Close()
	if statErr != nil {
		return statErr
	}
	if stat.Blocks < 0 || stat.Blocks > math.MaxInt64/512 || stat.Size != item.Memory.Bytes || stat.Dev != item.Memory.Device || stat.Ino != item.Memory.Inode || uint64(stat.Blocks)*512 != item.Memory.PhysicalBytes {
		return ErrSuspension
	}
	state, err := inspectSnapshotOwned(ctx, root, "state", item.State.Bytes, item.State.Bytes, uid, gid)
	if err != nil || state != item.State {
		return errors.Join(ErrSuspension, err)
	}
	return nil
}

func (n nativeResumes) verifyCaptureFilesCached(ctx context.Context, scope string, item SnapshotArtifacts) error {
	if validateSnapshotArtifacts(item) != nil {
		return ErrSuspension
	}
	root, err := n.openCaptureDirectory(item.ID)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	uid, gid, err := snapshotFileOwner()
	if err != nil {
		return err
	}
	memory, err := inspectSnapshotCached(ctx, root, "memory", item.Memory, uid, gid, 0o400, n.verified, scope)
	if err != nil || memory != item.Memory {
		return errors.Join(ErrSuspension, err)
	}
	state, err := inspectSnapshotCached(ctx, root, "state", item.State, uid, gid, 0o400, n.verified, scope)
	if err != nil || state != item.State {
		return errors.Join(ErrSuspension, err)
	}
	return nil
}

func (n nativeResumes) verifyResumeFiles(ctx context.Context, generation SavedGeneration, attempt LaunchAttempt, files ResumeFiles) error {
	if validateResumeFiles(files, generation, attempt.ID) != nil || attempt.ResumeGenerationID != generation.ID {
		return ErrResume
	}
	root, err := n.savedDirectory(attempt, false)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	memory, err := inspectSnapshotCached(ctx, root, "memory", files.Memory, 0, attempt.Plan.Identity.GID, 0o440, n.verified, attempt.ID)
	if err != nil || !reflect.DeepEqual(memory, files.Memory) {
		return errors.Join(ErrResume, err)
	}
	state, err := inspectSnapshotCached(ctx, root, "state", files.State, 0, attempt.Plan.Identity.GID, 0o440, n.verified, attempt.ID)
	if err != nil || !reflect.DeepEqual(state, files.State) {
		return errors.Join(ErrResume, err)
	}
	return nil
}

// inspectSnapshotCached verifies ownership, mode, single-link invariant and exact
// metadata. When cache already verified this exact inode and stat tuple for scope
// and expected.SHA256, it skips re-hashing the file contents.
func inspectSnapshotCached(ctx context.Context, root *os.Root, name string, expected SnapshotFile, uid, gid uint32, mode os.FileMode, cache *verifiedSnapshotCache, scope string) (SnapshotFile, error) {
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
	if before.Blocks < 0 || before.Blocks > math.MaxInt64/512 || before.Size != expected.Bytes {
		return item, ErrSuspension
	}
	if expected.Inode != 0 && (before.Dev != expected.Device || before.Ino != expected.Inode || uint64(before.Blocks)*512 != expected.PhysicalBytes) {
		return item, ErrSuspension
	}
	if cache.lookup(scope, before, expected.SHA256) {
		return SnapshotFile{SHA256: expected.SHA256, Bytes: before.Size, PhysicalBytes: uint64(before.Blocks) * 512, Device: before.Dev, Inode: before.Ino}, nil
	}
	if cache != nil {
		cache.hashes.Add(1)
	}
	hash, err := hashSnapshotReaderBuf(ctx, file, before.Size, snapshotCopyBufferSize)
	if err != nil {
		return item, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return item, err
	}
	if !snapshotStatUnchanged(before, after) || after.Blocks < 0 || after.Blocks > math.MaxInt64/512 {
		return item, ErrSuspension
	}
	if hash != expected.SHA256 {
		return item, ErrSuspension
	}
	cache.record(scope, after, hash)
	return SnapshotFile{SHA256: hash, Bytes: after.Size, PhysicalBytes: uint64(after.Blocks) * 512, Device: after.Dev, Inode: after.Ino}, nil
}

func removeRecognisedPrepareFile(dstRoot *os.Root, dstName string, dstUID, dstGID uint32, dstMode os.FileMode) error {
	temporary := "." + dstName + ".prepare"
	if _, err := dstRoot.Lstat(temporary); err == nil {
		file, err := dstRoot.OpenFile(temporary, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		var stat unix.Stat_t
		err = unix.Fstat(int(file.Fd()), &stat)
		_ = file.Close()
		if err != nil {
			return err
		}
		ownerOK := int64(stat.Uid) == int64(os.Geteuid()) && int64(stat.Gid) == int64(os.Getegid()) && stat.Mode&0o7777 == 0o600 || stat.Uid == dstUID && stat.Gid == dstGID && (stat.Mode&0o7777 == 0o600 || stat.Mode&0o7777 == uint32(dstMode))
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 || !ownerOK {
			return errors.New("unrecognised partial launch file")
		}
		if err := dstRoot.Remove(temporary); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// installSnapshotFile materialises dstName inside dstRoot from srcName inside
// srcRoot while hashing the multi-GiB image at most once. On filesystems that
// support FICLONE (XFS, Btrfs, bcachefs, ZFS 2.2+), it creates an independent
// copy-on-write inode (preserving Nlink==1 and separate ownership/mode) with
// zero bytes copied; otherwise it copies and hashes in a single 4 MiB-buffered
// pass.
func installSnapshotFile(ctx context.Context, dstRoot *os.Root, dstName string, srcRoot *os.Root, srcName string, expected SnapshotFile, srcUID, srcGID, dstUID, dstGID uint32, cache *verifiedSnapshotCache, scope string) (SnapshotFile, error) {
	const dstMode os.FileMode = 0o440
	if _, err := dstRoot.Lstat(dstName); err == nil {
		return inspectSnapshotCached(ctx, dstRoot, dstName, SnapshotFile{SHA256: expected.SHA256, Bytes: expected.Bytes}, dstUID, dstGID, dstMode, cache, scope)
	} else if !errors.Is(err, os.ErrNotExist) {
		return SnapshotFile{}, err
	}
	temporary := "." + dstName + ".prepare"
	if err := removeRecognisedPrepareFile(dstRoot, dstName, dstUID, dstGID, dstMode); err != nil {
		return SnapshotFile{}, err
	}
	src, err := openLaunchFile(srcRoot, srcName, srcUID, srcGID, 0o400)
	if err != nil {
		return SnapshotFile{}, err
	}
	defer func() { _ = src.Close() }()
	var srcBefore unix.Stat_t
	if err := unix.Fstat(int(src.Fd()), &srcBefore); err != nil {
		return SnapshotFile{}, err
	}
	if srcBefore.Blocks < 0 || srcBefore.Blocks > math.MaxInt64/512 || srcBefore.Size != expected.Bytes {
		return SnapshotFile{}, ErrSuspension
	}
	if expected.Inode != 0 && (srcBefore.Dev != expected.Device || srcBefore.Ino != expected.Inode || uint64(srcBefore.Blocks)*512 != expected.PhysicalBytes) {
		return SnapshotFile{}, ErrSuspension
	}
	dst, err := dstRoot.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return SnapshotFile{}, err
	}
	published := false
	defer func() {
		if dst != nil {
			_ = dst.Close()
		}
		if !published {
			_ = dstRoot.Remove(temporary)
		}
	}()
	if cloneErr := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); cloneErr == nil {
		if cache != nil {
			cache.clones.Add(1)
		}
		if !cache.lookup(scope, srcBefore, expected.SHA256) {
			if _, err := dst.Seek(0, io.SeekStart); err != nil {
				return SnapshotFile{}, err
			}
			if cache != nil {
				cache.hashes.Add(1)
			}
			sum, err := hashSnapshotReaderBuf(ctx, dst, expected.Bytes, snapshotCopyBufferSize)
			if err != nil {
				return SnapshotFile{}, err
			}
			if sum != expected.SHA256 {
				return SnapshotFile{}, errors.New("launch source failed its size or checksum check")
			}
		}
	} else {
		if cache != nil {
			cache.copies.Add(1)
			cache.hashes.Add(1)
		}
		hash := sha256.New()
		size, err := io.CopyBuffer(io.MultiWriter(dst, hash), launchReader{ctx, io.LimitReader(src, expected.Bytes+1)}, make([]byte, snapshotCopyBufferSize))
		if err != nil {
			return SnapshotFile{}, err
		}
		if size != expected.Bytes || hex.EncodeToString(hash.Sum(nil)) != expected.SHA256 {
			return SnapshotFile{}, errors.New("launch source failed its size or checksum check")
		}
	}
	var srcAfter unix.Stat_t
	if err := unix.Fstat(int(src.Fd()), &srcAfter); err != nil {
		return SnapshotFile{}, err
	}
	if !snapshotStatUnchanged(srcBefore, srcAfter) {
		return SnapshotFile{}, ErrSuspension
	}
	if err := dst.Chown(int(dstUID), int(dstGID)); err != nil {
		return SnapshotFile{}, err
	}
	if err := dst.Chmod(dstMode); err != nil {
		return SnapshotFile{}, err
	}
	if err := dst.Sync(); err != nil {
		return SnapshotFile{}, err
	}
	if err := dstRoot.Rename(temporary, dstName); err != nil {
		return SnapshotFile{}, err
	}
	published = true
	var dstStat unix.Stat_t
	if err := unix.Fstat(int(dst.Fd()), &dstStat); err != nil {
		return SnapshotFile{}, err
	}
	if dstStat.Blocks < 0 || dstStat.Blocks > math.MaxInt64/512 || dstStat.Size != expected.Bytes {
		return SnapshotFile{}, ErrSuspension
	}
	file := dst
	dst = nil
	if err := file.Close(); err != nil {
		return SnapshotFile{}, err
	}
	directory, err := dstRoot.Open(".")
	if err != nil {
		return SnapshotFile{}, err
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return SnapshotFile{}, err
	}
	if err := directory.Close(); err != nil {
		return SnapshotFile{}, err
	}
	cache.record(scope, srcAfter, expected.SHA256)
	cache.record(scope, dstStat, expected.SHA256)
	return SnapshotFile{
		SHA256:        expected.SHA256,
		Bytes:         dstStat.Size,
		PhysicalBytes: uint64(dstStat.Blocks) * 512,
		Device:        dstStat.Dev,
		Inode:         dstStat.Ino,
	}, nil
}

func hashSnapshotReaderBuf(ctx context.Context, source io.Reader, expected int64, bufSize int) (string, error) {
	hash := sha256.New()
	size, err := io.CopyBuffer(hash, launchReader{ctx, io.LimitReader(source, expected+1)}, make([]byte, bufSize))
	if err != nil || size != expected {
		return "", errors.Join(ErrSuspension, err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func decodeResumeFiles(reader io.Reader, files *ResumeFiles) error {
	decoder := json.NewDecoder(io.LimitReader(reader, 16385))
	decoder.DisallowUnknownFields()
	if decoder.Decode(files) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return ErrResume
	}
	return nil
}
