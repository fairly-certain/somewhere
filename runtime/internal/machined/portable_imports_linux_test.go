package machined

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

// These are archive bytes, deliberately not trusted or executable boot bundles.
// This boundary must retain them without creating artifacts or machines.
func portableImportFixture(t *testing.T, schema int) (string, runtimebackup.Receipt, []byte) {
	t.Helper()
	stage := artifactRuntimeDirectory(t)
	for _, dir := range []string{"artifacts", "volumes"} {
		if err := os.Mkdir(filepath.Join(stage, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m := runtimebackup.Manifest{Schema: 1, ID: strings.Repeat("1", 32), CapturedAt: time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC), Machine: runtimebackup.Machine{SourceID: strings.Repeat("2", 32), Name: "import-source", CPUs: 2, MemoryMiB: 2048, Architecture: "amd64", GuestUser: "developer", GuestProtocol: 1, KernelRelease: "6.18.56-forge"}, Volumes: []runtimebackup.Volume{{ID: strings.Repeat("3", 32), Role: "root", SourceGUID: "123", Bytes: 8192}, {ID: strings.Repeat("4", 32), Role: "data", SourceGUID: "456", Bytes: 512}}}
	if schema == 2 {
		m.Schema = 2
		m.Volumes = append(m.Volumes, runtimebackup.Volume{ID: strings.Repeat("5", 32), Role: "data", SourceGUID: "789", Bytes: 512})
		m.Storage = &runtimebackup.StorageLayout{LayoutID: strings.Repeat("6", 32), GenerationID: strings.Repeat("7", 32), Attachments: []runtimebackup.Attachment{
			{VolumeID: m.Volumes[0].ID, CheckpointID: strings.Repeat("a", 32), SnapshotGUID: "1001"},
			{VolumeID: m.Volumes[2].ID, Key: "containers", CheckpointID: strings.Repeat("b", 32), SnapshotGUID: "1002"},
			{VolumeID: m.Volumes[1].ID, Key: "database", CheckpointID: strings.Repeat("c", 32), SnapshotGUID: "1003"},
		}}
	}
	for _, kind := range []string{"image", "kernel", "vmm"} {
		data := bytes.Repeat([]byte(kind), 1024)
		sum := sha256.Sum256(data)
		m.Artifacts = append(m.Artifacts, runtimebackup.Artifact{Kind: kind, ManifestSHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(data))})
		if err := os.WriteFile(filepath.Join(stage, "artifacts", kind+".tar"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, volume := range m.Volumes {
		if err := os.WriteFile(filepath.Join(stage, "volumes", volume.ID+".raw"), bytes.Repeat([]byte{0x73}, int(volume.Bytes)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "backup.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(artifactRuntimeDirectory(t), "backup.forge")
	receipt, err := runtimebackup.Export(t.Context(), stage, archive)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	return archive, receipt, data
}

func TestPortableImportResumesPartialAndLostAckThroughUnixWithoutCreatingMachine(t *testing.T) {
	t.Parallel()
	for _, schema := range []int{1, 2} {
		t.Run(fmt.Sprintf("schema%d", schema), func(t *testing.T) {
			t.Parallel()
			filename, receipt, data := portableImportFixture(t, schema)
			state := artifactRuntimeDirectory(t)
			r, err := OpenRegistry(t.Context(), state)
			if err != nil {
				t.Fatal(err)
			}
			r.exportFiles = &exportStorageDouble{space: 2 << 40}
			actor, request := uint32(os.Geteuid()), strings.Repeat("a", 32)
			item, err := r.ReservePortableImport(t.Context(), request, receipt, actor)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(state, "portable-imports")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("intent reservation created files", err)
			}
			if _, err := r.ReceivePortableImport(t.Context(), item.ID, bytes.NewReader(data[:len(data)/2]), actor); err == nil {
				t.Fatal("acknowledged short upload")
			}
			partial := filepath.Join(state, "portable-imports", item.ID, "backup.forge.partial")
			prefix, err := os.ReadFile(partial)
			if err != nil || !bytes.Equal(prefix, data[:len(data)/2]) {
				t.Fatal("partial bytes not retained", err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), state)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			r.exportFiles = &exportStorageDouble{space: 2 << 40}
			client := registryTestClient(t, r)
			if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_import_ack BEFORE UPDATE ON portable_imports WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'lost import acknowledgement'); END"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.ImportPortableBackup(t.Context(), filename, receipt.ArchiveSHA256, request); err == nil {
				t.Fatal("acknowledged failed durable update")
			}
			pending, err := r.portableImport(t.Context(), item.ID, actor)
			if err != nil || pending.Stage != "receiving" {
				t.Fatal("lost retained pending intent", err)
			}
			if _, err := runtimebackup.Verify(t.Context(), filepath.Join(state, "portable-imports", item.ID, "backup.forge"), receipt.ArchiveSHA256); err != nil {
				t.Fatal("lost published bytes", err)
			}
			if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_import_ack"); err != nil {
				t.Fatal(err)
			}
			completed, err := client.ImportPortableBackup(t.Context(), filename, receipt.ArchiveSHA256, request)
			if err != nil || completed.ID != item.ID || completed.Stage != "ready" || !reflect.DeepEqual(completed.Archive, receipt) {
				t.Fatal("retry changed selection or failed", err)
			}
			replay, err := client.ImportPortableBackup(t.Context(), filename, receipt.ArchiveSHA256, request)
			if err != nil || !reflect.DeepEqual(replay, completed) {
				t.Fatal("completed replay changed proof", err)
			}
			items, err := client.PortableImports(t.Context())
			if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], completed) {
				t.Fatal("observational list lost proof", err)
			}
			if items, err := r.PortableImports(t.Context(), actor+1); err != nil || len(items) != 0 {
				t.Fatal("foreign actor saw imports", err)
			}
			if _, err := r.ReceivePortableImport(t.Context(), item.ID, bytes.NewReader(data), actor+1); err == nil {
				t.Fatal("foreign actor wrote import")
			}
			changed := receipt
			changed.Manifest.Machine.Name = "changed-source"
			if _, err := r.ReservePortableImport(t.Context(), request, changed, actor); err == nil {
				t.Fatal("request accepted a changed receipt")
			}
			var count int
			if err := r.db.QueryRowContext(t.Context(), "SELECT (SELECT count(*) FROM machines)+(SELECT count(*) FROM artifacts)").Scan(&count); err != nil || count != 0 {
				t.Fatal("upload created machine or trusted artifacts", count, err)
			}
			archive := filepath.Join(state, "portable-imports", item.ID, "backup.forge")
			f, err := os.OpenFile(archive, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, writeErr := f.WriteAt([]byte{0}, 0)
			if err := errors.Join(writeErr, f.Close()); err != nil {
				t.Fatal(err)
			}
			if _, err := client.ImportPortableBackup(t.Context(), filename, receipt.ArchiveSHA256, request); err == nil {
				t.Fatal("ready replay trusted corrupt retained bytes")
			}
		})
	}
}

func TestPortableImportAdmissionPrecedesEffectsAndSharesExportBudget(t *testing.T) {
	t.Parallel()
	_, receipt, data := portableImportFixture(t, 1)
	r, _, source, _, space := exportRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_import_intent BEFORE INSERT ON portable_imports BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReservePortableImport(t.Context(), strings.Repeat("a", 32), receipt, 123); err == nil {
		t.Fatal("failed intent accepted")
	}
	if _, err := os.Stat(filepath.Join(r.directory, "portable-imports")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed intent touched files", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_import_intent"); err != nil {
		t.Fatal(err)
	}
	item, err := r.ReservePortableImport(t.Context(), strings.Repeat("a", 32), receipt, 123)
	if err != nil {
		t.Fatal(err)
	}
	review, err := r.ReviewCheckpointExport(t.Context(), source.ID)
	if err != nil {
		t.Fatal(err)
	}
	space.space = uint64(64<<30 + review.RequiredHostBytes + receipt.ArchiveBytes - 1)
	if _, err := r.reservePortableExport(t.Context(), PortableExport{Source: source}, strings.Repeat("b", 32), 123); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatal("export ignored pending import", err)
	}
	space.space++
	exported, err := r.reservePortableExport(t.Context(), PortableExport{Source: source}, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal("exact shared capacity control", err)
	}
	if _, err := r.ReservePortableImport(t.Context(), strings.Repeat("c", 32), receipt, 123); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatal("import ignored pending export", err)
	}
	// A short transfer leaves physical bytes. Set statfs availability to reflect
	// their allocation, then retry exactly within the shared remaining budget.
	if _, err := r.ReceivePortableImport(t.Context(), item.ID, bytes.NewReader(data[:len(data)/2]), 123); err == nil {
		t.Fatal("short upload acknowledged")
	}
	remaining, err := r.remainingImportBytes(item)
	if err != nil || remaining >= uint64(receipt.ArchiveBytes) {
		t.Fatal("physical allocation not credited", remaining, err)
	}
	space.space = uint64(64<<30+exported.RequiredHostBytes) + remaining
	if _, err := r.ReceivePortableImport(t.Context(), item.ID, bytes.NewReader(data), 123); err != nil {
		t.Fatal("retry charged retained bytes twice", err)
	}
	// Integrity failures retain the bytes and cannot create a ready receipt.
	space.space = 2 << 40
	bad, err := r.ReservePortableImport(t.Context(), strings.Repeat("d", 32), receipt, 123)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(data)
	changed[len(changed)/2] ^= 1
	if _, err := r.ReceivePortableImport(t.Context(), bad.ID, bytes.NewReader(changed), 123); err == nil {
		t.Fatal("accepted corrupt archive")
	}
	if _, err := r.ReceivePortableImport(t.Context(), bad.ID, bytes.NewReader(data), 123); err == nil {
		t.Fatal("overwrote conflicting prefix")
	}
	retained, err := r.portableImport(t.Context(), bad.ID, 123)
	if err != nil || retained.Stage != "receiving" {
		t.Fatal("corruption advanced journal", err)
	}
	if _, err := r.ReceivePortableImport(t.Context(), bad.ID, io.LimitReader(bytes.NewReader(data), 1), 123); err == nil {
		t.Fatal("changed short retry accepted")
	}
}
