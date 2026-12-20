package machined

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestInstallAndInspectSnapshotHashesMemoryOnceAcrossResume(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	if err := os.Chmod(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dstDir := t.TempDir()
	if err := os.Chmod(dstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srcRoot.Close() }()
	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dstRoot.Close() }()

	uid, gid, err := snapshotFileOwner()
	if err != nil {
		t.Fatal(err)
	}
	memBytes := bytes.Repeat([]byte{0x42}, 256<<10)
	if err := srcRoot.WriteFile("memory", memBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	expected, err := inspectSnapshotOwned(t.Context(), srcRoot, "memory", int64(len(memBytes)), int64(len(memBytes)), uid, gid)
	if err != nil {
		t.Fatal(err)
	}

	cache := newVerifiedSnapshotCache()
	scope := strings.Repeat("a", 32)

	// Prepare: installs memory (reflink or single-pass 4 MiB copy+hash) with 1 hash total.
	installed, err := installSnapshotFile(t.Context(), dstRoot, "memory", srcRoot, "memory", expected, uid, gid, uid, gid, cache, scope)
	if err != nil {
		t.Fatal(err)
	}
	if installed.SHA256 != expected.SHA256 || installed.Bytes != expected.Bytes || installed.Inode == 0 {
		t.Fatalf("unexpected installed snapshot metadata: got %+v want %+v", installed, expected)
	}
	if got := cache.hashes.Load(); got != 1 {
		t.Fatalf("expected 1 hash during install, got %d", got)
	}
	if got := cache.clones.Load() + cache.copies.Load(); got != 1 {
		t.Fatalf("expected exactly 1 clone or copy during install, got %d", got)
	}

	// Capture file must remain independent (Nlink == 1, distinct inode).
	var srcStat, dstStat unix.Stat_t
	srcFile, err := openLaunchFile(srcRoot, "memory", uid, gid, 0o400)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(int(srcFile.Fd()), &srcStat); err != nil {
		_ = srcFile.Close()
		t.Fatal(err)
	}
	_ = srcFile.Close()
	dstFile, err := openLaunchFile(dstRoot, "memory", uid, gid, 0o440)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(int(dstFile.Fd()), &dstStat); err != nil {
		_ = dstFile.Close()
		t.Fatal(err)
	}
	_ = dstFile.Close()
	if srcStat.Nlink != 1 || dstStat.Nlink != 1 || srcStat.Ino == dstStat.Ino {
		t.Fatalf("expected independent single-link inodes, got src=(ino=%d nlink=%d) dst=(ino=%d nlink=%d)", srcStat.Ino, srcStat.Nlink, dstStat.Ino, dstStat.Nlink)
	}

	// Pre-load capture check + pre-load resume check + post-load resume check: 0 extra hashes.
	capCheck, err := inspectSnapshotCached(t.Context(), srcRoot, "memory", expected, uid, gid, 0o400, cache, scope)
	if err != nil || !reflect.DeepEqual(capCheck, expected) {
		t.Fatalf("cached capture check failed: got %+v err=%v", capCheck, err)
	}
	preLoad, err := inspectSnapshotCached(t.Context(), dstRoot, "memory", installed, uid, gid, 0o440, cache, scope)
	if err != nil || !reflect.DeepEqual(preLoad, installed) {
		t.Fatalf("cached pre-load check failed: got %+v err=%v", preLoad, err)
	}
	postLoad, err := inspectSnapshotCached(t.Context(), dstRoot, "memory", installed, uid, gid, 0o440, cache, scope)
	if err != nil || !reflect.DeepEqual(postLoad, installed) {
		t.Fatalf("cached post-load check failed: got %+v err=%v", postLoad, err)
	}
	if got := cache.hashes.Load(); got != 1 {
		t.Fatalf("expected resume sequence to hash memory exactly once, got %d hashes", got)
	}

	// Tamper checks must still reject alias, mode drift, and replacement inode.
	if err := dstRoot.Link("memory", "memory-alias"); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectSnapshotCached(t.Context(), dstRoot, "memory", installed, uid, gid, 0o440, cache, scope); err == nil {
		t.Fatal("hardlink alias accepted")
	}
	if err := dstRoot.Remove("memory-alias"); err != nil {
		t.Fatal(err)
	}
	if err := dstRoot.Chmod("memory", 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectSnapshotCached(t.Context(), dstRoot, "memory", installed, uid, gid, 0o440, cache, scope); err == nil {
		t.Fatal("wrong permissions accepted")
	}
	if err := dstRoot.Chmod("memory", 0o440); err != nil {
		t.Fatal(err)
	}
	if err := dstRoot.WriteFile("memory.replacement", memBytes, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := dstRoot.Rename("memory.replacement", "memory"); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectSnapshotCached(t.Context(), dstRoot, "memory", installed, uid, gid, 0o440, cache, scope); err == nil {
		t.Fatal("replacement inode accepted")
	}
}

func TestInstallSnapshotFileRemovesTemporaryOnFailure(t *testing.T) {
	t.Parallel()
	srcDir := t.TempDir()
	if err := os.Chmod(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dstDir := t.TempDir()
	if err := os.Chmod(dstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srcRoot.Close() }()
	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dstRoot.Close() }()

	uid, gid, err := snapshotFileOwner()
	if err != nil {
		t.Fatal(err)
	}
	memBytes := bytes.Repeat([]byte{0x5a}, 64<<10)
	if err := srcRoot.WriteFile("memory", memBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	expected, err := inspectSnapshotOwned(t.Context(), srcRoot, "memory", int64(len(memBytes)), int64(len(memBytes)), uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	expected.SHA256 = strings.Repeat("0", 64)

	if _, err := installSnapshotFile(t.Context(), dstRoot, "memory", srcRoot, "memory", expected, uid, gid, uid, gid, newVerifiedSnapshotCache(), strings.Repeat("b", 32)); err == nil {
		t.Fatal("expected checksum mismatch to fail installSnapshotFile")
	}
	entries, err := os.ReadDir(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected failed installSnapshotFile to leave no files behind, got %v", entries)
	}
}
