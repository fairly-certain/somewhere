package conversion

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

type copyEntry struct {
	name string
	data []byte
	kind byte
	link string
}

func copyFixture(t *testing.T, compressed bool, change func(*BackupCopyRequest, *[]copyEntry)) (string, string, BackupCopyRequest, []copyEntry) {
	t.Helper()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	rootDevice := []Device{{Name: "root", Type: "disk", Path: "/", Pool: "source-pool"}}
	m := Machine{Name: "int-1234", UUID: "49b1453d-5b4e-427b-9785-174c51639750", Type: "virtual-machine", Architecture: "x86_64", State: "stopped", CPU: "6", Memory: "10GiB", Devices: rootDevice,
		Snapshots: []Snapshot{{Name: "ready", Devices: rootDevice}}}
	q := BackupCopyRequest{Inventory: Inventory{Schema: 2, Source: "incus-local", CapturedAt: time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC), Server: Server{Name: "source-host"}, Projects: []Project{{Name: "default", Machines: []Machine{m}}}}, Project: "default", SourceUUID: m.UUID, BudgetBytes: 32 << 20}
	index := "name: int-1234\ntype: virtual-machine\noptimized: false\nsnapshots: [ready]\nconfig:\n  container:\n    name: int-1234\n    config:\n      volatile.uuid: 49b1453d-5b4e-427b-9785-174c51639750\n      limits.cpu: '6'\n      limits.memory: 10GiB\n"
	root, snapshot := make([]byte, 512<<10), make([]byte, 256<<10)
	copy(root, "root files, dirty worktrees and database bytes belong here")
	copy(root[len(root)-32:], "root tail")
	copy(snapshot, "independent historical root bytes")
	entries := []copyEntry{{name: "backup/index.yaml", data: []byte(index)}, {name: "backup/virtual-machine", kind: tar.TypeDir},
		{name: "backup/virtual-machine/backup.yaml", data: []byte("private configuration retained intact")},
		{name: "backup/virtual-machine/source-link", kind: tar.TypeSymlink, link: "/source-only/path"},
		{name: "backup/virtual-machine-snapshots/ready.img", data: snapshot}, {name: "backup/virtual-machine.img", data: root}}
	if change != nil {
		change(&q, &entries)
	}
	archive := filepath.Join(parent, "source.backup")
	writeCopyFixture(t, archive, compressed, entries)
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	q.ArchiveSHA256 = hex.EncodeToString(sum[:])
	return archive, filepath.Join(parent, "destination"), q, entries
}

func writeCopyFixture(t *testing.T, filename string, compressed bool, entries []copyEntry) {
	t.Helper()
	f, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var output io.Writer = f
	var gz *gzip.Writer
	if compressed {
		gz = gzip.NewWriter(f)
		output = gz
	}
	tw := tar.NewWriter(output)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: kind, Linkname: e.link, Mode: 0o600, Size: int64(len(e.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBackupCopyPreservesIndependentRootHistoryAndOriginalMetadata(t *testing.T) {
	t.Parallel()
	for _, compressed := range []bool{false, true} {
		t.Run(map[bool]string{false: "tar", true: "gzip"}[compressed], func(t *testing.T) {
			t.Parallel()
			archive, destination, q, entries := copyFixture(t, compressed, nil)
			original, err := os.ReadFile(archive)
			if err != nil {
				t.Fatal(err)
			}
			result, err := PrepareBackupCopy(t.Context(), archive, destination, q)
			if err != nil {
				t.Fatal(err)
			}
			if result.Stage != "copied" || result.Source.UUID != q.SourceUUID || result.Source.CPU != "6" || result.Source.Memory != "10GiB" || len(result.Disks) != 2 {
				t.Fatalf("copy receipt: %+v", result)
			}
			retained, err := os.ReadFile(filepath.Join(destination, "source.backup"))
			if err != nil || !bytes.Equal(retained, original) {
				t.Fatalf("original archive metadata was not retained: %v", err)
			}
			for _, disk := range result.Disks {
				entry := entries[len(entries)-1]
				if disk.Snapshot != "" {
					entry = entries[len(entries)-2]
				}
				data, err := os.ReadFile(filepath.Join(destination, disk.File))
				sum := sha256.Sum256(entry.data)
				if err != nil || !bytes.Equal(data, entry.data) || disk.Bytes != int64(len(entry.data)) || disk.SHA256 != hex.EncodeToString(sum[:]) {
					t.Fatalf("disk bytes changed: %+v, %v", disk, err)
				}
				info, err := os.Stat(filepath.Join(destination, disk.File))
				if err != nil || info.Mode().Perm() != 0o400 {
					t.Fatalf("copy permissions: %v, %v", info, err)
				}
				stat, ok := info.Sys().(*syscall.Stat_t)
				if !ok || stat.Blocks*512 >= info.Size() {
					t.Fatal("zero disk ranges were allocated instead of retained as holes")
				}
			}
			if _, err := os.Stat(filepath.Join(destination, "backup")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("archive metadata was extracted onto the host")
			}
			before, err := os.Stat(filepath.Join(destination, "root.raw"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(archive); err != nil {
				t.Fatal(err)
			}
			replayed, err := PrepareBackupCopy(t.Context(), archive, destination, q)
			after, statErr := os.Stat(filepath.Join(destination, "root.raw"))
			if err != nil || statErr != nil || !reflect.DeepEqual(result, replayed) || !os.SameFile(before, after) {
				t.Fatalf("replay without original archive changed copies: %v %v", err, statErr)
			}
			// A lost final receipt write must resume its existing matching prefix.
			receipt, err := os.ReadFile(filepath.Join(destination, "copy.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(destination, "copy.json")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(destination, "copy.json.partial"), receipt[:len(receipt)/2], 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := PrepareBackupCopy(t.Context(), archive, destination, q); err != nil {
				t.Fatalf("lost receipt recovery: %v", err)
			}
		})
	}
}

func TestBackupCopyRefusesIncompleteOrDifferentEvidence(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change func(*BackupCopyRequest, *[]copyEntry)
	}{
		{"uuid", func(_ *BackupCopyRequest, e *[]copyEntry) {
			(*e)[0].data = bytes.ReplaceAll((*e)[0].data, []byte("49b1453d"), []byte("59b1453d"))
		}},
		{"limits", func(_ *BackupCopyRequest, e *[]copyEntry) {
			(*e)[0].data = bytes.ReplaceAll((*e)[0].data, []byte("10GiB"), []byte("12GiB"))
		}},
		{"optimized", func(_ *BackupCopyRequest, e *[]copyEntry) {
			(*e)[0].data = bytes.ReplaceAll((*e)[0].data, []byte("optimized: false"), []byte("optimized: true"))
		}},
		{"snapshot-list", func(_ *BackupCopyRequest, e *[]copyEntry) {
			(*e)[0].data = bytes.ReplaceAll((*e)[0].data, []byte("[ready]"), []byte("[]"))
		}},
		{"missing-root", func(_ *BackupCopyRequest, e *[]copyEntry) { *e = (*e)[:len(*e)-1] }},
		{"missing-history", func(_ *BackupCopyRequest, e *[]copyEntry) { *e = append((*e)[:len(*e)-2], (*e)[len(*e)-1]) }},
		{"extra-history", func(_ *BackupCopyRequest, e *[]copyEntry) {
			*e = append(*e, copyEntry{name: "backup/virtual-machine-snapshots/undeclared.img", data: make([]byte, 512)})
		}},
		{"duplicate-disk", func(_ *BackupCopyRequest, e *[]copyEntry) { *e = append(*e, (*e)[len(*e)-1]) }},
		{"traversal", func(_ *BackupCopyRequest, e *[]copyEntry) {
			*e = append(*e, copyEntry{name: "backup/virtual-machine/../../outside", data: []byte("no")})
		}},
		{"disk-link", func(_ *BackupCopyRequest, e *[]copyEntry) {
			(*e)[len(*e)-1] = copyEntry{name: "backup/virtual-machine.img", kind: tar.TypeSymlink, link: "backup/virtual-machine-snapshots/ready.img"}
		}},
		{"budget", func(q *BackupCopyRequest, _ *[]copyEntry) { q.BudgetBytes = (16 << 20) + 512 }},
		{"running", func(q *BackupCopyRequest, _ *[]copyEntry) { q.Inventory.Projects[0].Machines[0].State = "running" }},
		{"stateful-history", func(q *BackupCopyRequest, _ *[]copyEntry) {
			q.Inventory.Projects[0].Machines[0].Snapshots[0].Stateful = true
		}},
		{"extra-persistent-disk", func(q *BackupCopyRequest, _ *[]copyEntry) {
			q.Inventory.Projects[0].Machines[0].Devices = append(q.Inventory.Projects[0].Machines[0].Devices, Device{Type: "disk", Path: "/data", Source: "other"})
		}},
		{"missing-history-device-evidence", func(q *BackupCopyRequest, _ *[]copyEntry) {
			q.Inventory.Projects[0].Machines[0].Snapshots[0].Devices = nil
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			archive, destination, q, _ := copyFixture(t, true, c.change)
			_, err := PrepareBackupCopy(t.Context(), archive, destination, q)
			if err == nil {
				t.Fatal("incomplete or changed evidence was accepted")
			}
			if _, err := os.Stat(filepath.Join(destination, "copy.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed copy published a receipt")
			}
		})
	}
}

func TestBackupCopyPreservesConflictingRetainedBytes(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"root.raw", "source.backup", "intent.json", "copy.json", "root.raw.partial", "source.backup.partial"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			archive, destination, q, _ := copyFixture(t, true, nil)
			if _, err := PrepareBackupCopy(t.Context(), archive, destination, q); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(destination, target)
			if strings.HasSuffix(target, ".partial") {
				if err := os.Rename(strings.TrimSuffix(file, ".partial"), file); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(file, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("conflicting retained bytes"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := PrepareBackupCopy(t.Context(), archive, destination, q); err == nil {
				t.Fatal("conflicting retained bytes were accepted")
			}
			data, err := os.ReadFile(file)
			if err != nil || string(data) != "conflicting retained bytes" {
				t.Fatal("conflict was repaired or removed")
			}
		})
	}
}

func TestBackupCopyRequiresCompleteFramingAndApprovedDigest(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"missing-tar-end", "trailing-data", "gzip-checksum", "wrong-digest"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			archive, destination, q, _ := copyFixture(t, kind == "gzip-checksum", nil)
			raw, err := os.ReadFile(archive)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "missing-tar-end":
				raw = raw[:len(raw)-1024]
			case "trailing-data":
				raw = append(raw, []byte("unparsed trailing data")...)
			case "gzip-checksum":
				raw[len(raw)-8] ^= 1
			case "wrong-digest":
				q.ArchiveSHA256 = strings.Repeat("f", 64)
			}
			if kind != "wrong-digest" {
				q.ArchiveSHA256 = copyDigest(raw)
			}
			if err := os.WriteFile(archive, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := PrepareBackupCopy(t.Context(), archive, destination, q); err == nil {
				t.Fatal("incomplete or unapproved archive accepted")
			}
			if _, err := os.Stat(filepath.Join(destination, "copy.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid archive published a receipt")
			}
			_, retained := os.Stat(filepath.Join(destination, "source.backup"))
			if kind == "wrong-digest" {
				if !errors.Is(retained, os.ErrNotExist) {
					t.Fatal("unapproved archive published")
				}
			} else if retained != nil {
				t.Fatalf("framing test failed before approving the complete input bytes: %v", retained)
			}
		})
	}
}

func TestBackupCopyFinishesReadonlyPublicationAfterLostAcknowledgement(t *testing.T) {
	t.Parallel()
	for _, target := range []string{"source.backup", "root.raw"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			archive, destination, q, _ := copyFixture(t, true, nil)
			if _, err := PrepareBackupCopy(t.Context(), archive, destination, q); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(destination, "copy.json")); err != nil {
				t.Fatal(err)
			}
			if target == "source.backup" {
				for _, file := range []string{"root.raw", "snapshot-ready.raw"} {
					if err := os.Remove(filepath.Join(destination, file)); err != nil {
						t.Fatal(err)
					}
				}
			}
			filename := filepath.Join(destination, target)
			before, err := os.Stat(filename)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filename, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := PrepareBackupCopy(t.Context(), archive, destination, q); err != nil {
				t.Fatal(err)
			}
			after, err := os.Stat(filename)
			if err != nil || after.Mode().Perm() != 0o400 || !os.SameFile(before, after) {
				t.Fatalf("lost publication did not retain its inode and complete read-only mode: %v, %v", after, err)
			}
		})
	}
}

func TestBackupCopyRefusesUnsafeFiles(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"source-symlink", "source-hardlink", "public-source", "public-parent", "unmarked-output", "output-symlink"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			archive, destination, q, _ := copyFixture(t, true, nil)
			switch kind {
			case "source-symlink":
				link := archive + "-link"
				if err := os.Symlink(archive, link); err != nil {
					t.Fatal(err)
				}
				archive = link
			case "source-hardlink":
				if err := os.Link(archive, archive+"-link"); err != nil {
					t.Fatal(err)
				}
			case "public-source":
				if err := os.Chmod(archive, 0o644); err != nil {
					t.Fatal(err)
				}
			case "public-parent":
				if err := os.Chmod(filepath.Dir(archive), 0o755); err != nil {
					t.Fatal(err)
				}
			case "unmarked-output":
				if err := os.Mkdir(destination, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(destination, "personal"), []byte("retain"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "output-symlink":
				if err := os.Symlink(filepath.Dir(archive), destination); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := PrepareBackupCopy(t.Context(), archive, destination, q); err == nil {
				t.Fatal("unsafe path accepted")
			}
		})
	}
}

type copyZeroes struct{}

func (copyZeroes) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestBackupCopyProcess(t *testing.T) {
	filename := os.Getenv("SOMEWHERE_BACKUP_COPY_TEST_WORK")
	if filename == "" {
		t.Skip("subprocess worker")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	var work struct {
		Archive   string            `json:"Archive"`
		Directory string            `json:"Directory"`
		Request   BackupCopyRequest `json:"Request"`
	}
	if err := json.Unmarshal(data, &work); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareBackupCopy(t.Context(), work.Archive, work.Directory, work.Request); err != nil {
		t.Fatal(err)
	}
}

func TestBackupCopyContinuesAfterProcessDeathWithoutOriginalSource(t *testing.T) {
	t.Parallel()
	archive, destination, q, entries := copyFixture(t, true, nil)
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range entries[:len(entries)-1] {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: kind, Linkname: e.link, Mode: 0o600, Size: int64(len(e.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	const size = int64(64 << 20)
	if err := tw.WriteHeader(&tar.Header{Name: "backup/virtual-machine.img", Mode: 0o600, Size: size}); err != nil {
		t.Fatal(err)
	}
	data := io.MultiReader(strings.NewReader("root-prefix"), io.LimitReader(copyZeroes{}, size-int64(len("root-prefix"))))
	if _, err := io.Copy(tw, data); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tw.Close(), gz.Close(), f.Close()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	q.ArchiveSHA256 = copyDigest(raw)
	q.BudgetBytes = 1 << 30
	work := struct {
		Archive   string            `json:"Archive"`
		Directory string            `json:"Directory"`
		Request   BackupCopyRequest `json:"Request"`
	}{archive, destination, q}
	request, err := json.Marshal(work)
	if err != nil {
		t.Fatal(err)
	}
	requestFile := filepath.Join(filepath.Dir(archive), "worker.json")
	if err := os.WriteFile(requestFile, request, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBackupCopyProcess$")
	child.Env = append(os.Environ(), "SOMEWHERE_BACKUP_COPY_TEST_WORK="+requestFile)
	var output bytes.Buffer
	child.Stdout = &output
	child.Stderr = &output
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	})
	wait.Until(t, 15*time.Second, func() bool {
		info, err := os.Stat(filepath.Join(destination, "root.raw.partial"))
		return err == nil && info.Size() > 0
	}, "worker did not reach a partial disk")
	if err := child.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("worker was not live: %v", err)
	}
	if _, err := PrepareBackupCopy(t.Context(), archive, destination, q); err == nil {
		t.Fatal("second writer acquired the live workspace")
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = child.Wait()
	waited = true
	if err == nil {
		t.Fatal("worker completed instead of being interrupted")
	}
	if _, err := os.Stat(filepath.Join(destination, "copy.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("interrupted copy published success")
	}
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	result, err := PrepareBackupCopy(t.Context(), archive, destination, q)
	if err != nil {
		t.Fatalf("resume after worker death: %v", err)
	}
	if len(result.Disks) != 2 || result.Disks[0].Bytes != size {
		t.Fatalf("lost root/history: %+v", result.Disks)
	}
	root, err := os.Open(filepath.Join(destination, "root.raw"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, root); err != nil {
		t.Fatal(err)
	}
	if result.Disks[0].SHA256 != hex.EncodeToString(hash.Sum(nil)) {
		t.Fatal("resumed disk hash does not describe retained bytes")
	}
}
