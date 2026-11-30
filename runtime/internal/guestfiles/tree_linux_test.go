package guestfiles

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type archiveEntry struct {
	header tar.Header
	data   []byte
}

func treeArchive(t *testing.T, entries ...archiveEntry) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	for _, entry := range entries {
		entry.header.ModTime = time.Unix(0, 0)
		entry.header.Size = int64(len(entry.data))
		if err := writer.WriteHeader(&entry.header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
func TestReceiveDirectoryPublishesOnlyCompleteTreeAndRemovesOldEntries(t *testing.T) {
	t.Parallel()
	home, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(home, "target")
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(target, "readonly"), 0o700) })
	if err := os.MkdirAll(filepath.Join(target, "readonly"), 0o700); err != nil {
		t.Fatal(err)
	}
	oldFile := filepath.Join(target, "version")
	if err := os.WriteFile(oldFile, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldReader, err := os.Open(oldFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = oldReader.Close() }()
	outsideFile := filepath.Join(outside, "kept")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(target, "outside-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "readonly", "old"), []byte("old private data"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(target, "readonly"), 0); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0, 255, 128, '\n', 'x'}, 10000)
	archive := treeArchive(t,
		archiveEntry{header: tar.Header{Name: "nested/", Typeflag: tar.TypeDir, Mode: 0o750}},
		archiveEntry{header: tar.Header{Name: "nested/run.sh", Typeflag: tar.TypeReg, Mode: 0o755}, data: data},
		archiveEntry{header: tar.Header{Name: "empty", Typeflag: tar.TypeDir, Mode: 0o700}},
		archiveEntry{header: tar.Header{Name: ".private", Typeflag: tar.TypeReg, Mode: 0o600}, data: []byte("hidden data")})
	reader, writer := io.Pipe()
	defer func() { _ = reader.Close(); _ = writer.Close() }()
	finished := make(chan error, 1)
	go func() {
		err := ReceiveDirectory(t.Context(), home, target, metadataFor(archive, 0o750), reader)
		_ = reader.CloseWithError(err)
		finished <- err
	}()
	if _, err := writer.Write(archive[:2048]); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(oldFile); err != nil || string(got) != "old" {
		t.Fatal("partial archive changed the published tree", err)
	}
	if _, err := writer.Write(archive[2048:]); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(target, "nested", "run.sh")); err != nil || !bytes.Equal(got, data) {
		t.Fatal("new tree bytes differ", err)
	}
	for name, mode := range map[string]os.FileMode{".": 0o750, "nested": 0o750, "nested/run.sh": 0o755, "empty": 0o700, ".private": 0o600} {
		info, err := os.Stat(filepath.Join(target, name))
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal("new tree permission bits differ", name, info, err)
		}
	}
	if got, err := io.ReadAll(oldReader); err != nil || string(got) != "old" {
		t.Fatal("replacement rewrote a file held by an old reader", err)
	}
	if _, err := os.Lstat(oldFile); !os.IsNotExist(err) {
		t.Fatal("old entry survived complete replacement", err)
	}
	if got, err := os.ReadFile(outsideFile); err != nil || string(got) != "outside" {
		t.Fatal("old-tree cleanup followed a symlink", err)
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 1 {
		t.Fatal("successful replacement leaked private staging", entries, err)
	}
}
func TestReceiveDirectoryRejectsInvalidArchiveWithoutChangingOldTree(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"hash", "cancel", "truncated", "missing-footer", "extra-input", "trailing-data", "duplicate", "parent-order", "absolute", "traversal", "symlink", "hardlink", "device", "mode", "extended-metadata"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			target := filepath.Join(home, "target")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			old := filepath.Join(target, "old")
			if err := os.WriteFile(old, []byte("old complete tree"), 0o600); err != nil {
				t.Fatal(err)
			}
			entry := archiveEntry{header: tar.Header{Name: "file", Typeflag: tar.TypeReg, Mode: 0o600}, data: []byte("new")}
			var additional []archiveEntry
			switch fault {
			case "duplicate":
				additional = append(additional, entry)
			case "parent-order":
				entry.header.Name = "missing/file"
			case "absolute":
				entry.header.Name = filepath.Join(home, "escaped")
			case "traversal":
				entry.header.Name = "../escaped"
			case "symlink":
				entry.header.Typeflag, entry.header.Linkname, entry.data = tar.TypeSymlink, "../outside", nil
			case "hardlink":
				entry.header.Typeflag, entry.header.Linkname, entry.data = tar.TypeLink, "file", nil
			case "device":
				entry.header.Typeflag, entry.data = tar.TypeChar, nil
			case "mode":
				entry.header.Mode = 0o4755
			case "extended-metadata":
				entry.header.PAXRecords = map[string]string{"FORGE.unsupported": "value"}
			}
			archive := treeArchive(t, append([]archiveEntry{entry}, additional...)...)
			if fault == "missing-footer" {
				archive = archive[:len(archive)-1024]
			}
			if fault == "trailing-data" {
				archive = append(archive, bytes.Repeat([]byte{'x'}, 512)...)
			}
			metadata := metadataFor(archive, 0o750)
			if fault == "hash" {
				metadata.SHA256 = strings.Repeat("0", 64)
			}
			if fault == "truncated" {
				archive = archive[:len(archive)-512]
			}
			if fault == "extra-input" {
				archive = append(archive, 1)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var input io.Reader = bytes.NewReader(archive)
			if fault == "cancel" {
				input = &cancelFileAtEOF{reader: bytes.NewReader(archive), cancel: cancel}
			}
			err := ReceiveDirectory(ctx, home, target, metadata, input)
			if err == nil {
				t.Fatal("accepted invalid directory archive", fault)
			}
			if fault == "hash" && !strings.Contains(err.Error(), "SHA-256") {
				t.Fatal("hash case failed before reaching content verification", err)
			}
			if fault == "missing-footer" && !strings.Contains(err.Error(), "end marker") {
				t.Fatal("footer case failed for another reason", err)
			}
			if got, err := os.ReadFile(old); err != nil || string(got) != "old complete tree" {
				t.Fatal("bad archive changed the old tree", err)
			}
			entries, err := os.ReadDir(home)
			if err != nil || len(entries) != 1 {
				t.Fatal("bad archive escaped or leaked staging", entries, err)
			}
		})
	}
}
func TestReceiveDirectorySupportsEmptyAndZeroPermissionTrees(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	target := filepath.Join(home, "target")
	t.Cleanup(func() { _ = os.Chmod(target, 0o700) })
	archive := treeArchive(t,
		archiveEntry{header: tar.Header{Name: "empty", Typeflag: tar.TypeDir, Mode: 0}},
		archiveEntry{header: tar.Header{Name: "private", Typeflag: tar.TypeReg, Mode: 0}, data: []byte("private")})
	if err := ReceiveDirectory(t.Context(), home, target, metadataFor(archive, 0), bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0 {
		t.Fatal("root mode differs", info, err)
	}
	empty := treeArchive(t)
	if err := ReceiveDirectory(t.Context(), home, target, metadataFor(empty, 0o700), bytes.NewReader(empty)); err != nil {
		_ = os.Chmod(target, 0o700)
		t.Fatal("could not replace a zero-permission old tree", err)
	}
	entries, err := os.ReadDir(target)
	if err != nil || len(entries) != 0 {
		t.Fatal("empty archive did not replace old contents", entries, err)
	}
	entries, err = os.ReadDir(home)
	if err != nil || len(entries) != 1 {
		t.Fatal("old zero-permission tree was not removed", entries, err)
	}
}

func TestTreeCleanupPermissionChangeCannotFollowReplacedDirectory(t *testing.T) {
	t.Parallel()
	parentPath := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside data"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(parentPath, "replaced")); err != nil {
		t.Fatal(err)
	}
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	if err := makeTreeDirectoryWritable(parent, "replaced"); err == nil {
		t.Fatal("cleanup chmod followed a replaced directory")
	}
	info, err := os.Stat(outside)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatal("cleanup changed permissions outside its parent", info, err)
	}
}

func TestReceiveDirectoryRefusesExistingFileOrSymlink(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			target := filepath.Join(home, "target")
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
				t.Fatal(err)
			}
			if kind == "file" {
				if err := os.WriteFile(target, []byte("existing file"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Symlink(outside, target); err != nil {
				t.Fatal(err)
			}
			archive := treeArchive(t)
			if err := ReceiveDirectory(t.Context(), home, target, metadataFor(archive, 0o700), bytes.NewReader(archive)); err == nil {
				t.Fatal("replaced a non-directory target", kind)
			}
			info, err := os.Lstat(target)
			if err != nil || info.IsDir() {
				t.Fatal("refusal changed the target", info, err)
			}
			if got, err := os.ReadFile(outside); err != nil || string(got) != "outside" {
				t.Fatal("refusal changed the symlink target", err)
			}
		})
	}
}
