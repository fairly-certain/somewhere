package machined

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

// Only native device/metadata effects are doubled. The owner, SQLite, Unix API,
// staging files, raw copy, archive encoder, download and extraction are real.
type generationExportHost struct {
	*diskHostDouble
	files                     map[string]string
	readers                   map[string]string
	creates, copies, removals []int
	failPrepare, failCopy     int
	offline, unclean          bool
	sourceChecks              int
	hook                      func(string, int, PortableExport) error
}

func (h *generationExportHost) PrepareExportSource(ctx context.Context, _ StoragePool, item PortableExport, i int) (checkpointReaderState, error) {
	if h.hook != nil {
		if err := h.hook("prepare", i, item); err != nil {
			return checkpointReaderState{}, err
		}
	}
	state := item.VolumeCopies[i]
	if h.readers[state.ReaderID] == "" {
		if state.ScratchGUID != "" {
			return checkpointReaderState{}, ErrStorageConflict
		}
		h.readers[state.ReaderID] = fmt.Sprint(91000 + len(h.creates))
		h.creates = append(h.creates, i)
	}
	if h.failPrepare == i {
		h.failPrepare = -1
		return checkpointReaderState{}, errors.New("native reader creation reply lost")
	}
	result := checkpointReaderState{GUID: h.readers[state.ReaderID]}
	if i == 0 {
		if h.unclean {
			return result, errUncleanRoot
		}
		result.Filesystem = CleanRoot{UUID: strings.Repeat("7", 32), Bytes: item.Storage.Volumes[i].Bytes, BlockSize: 4096, SuperblockSHA256: strings.Repeat("8", 64)}
	}
	return result, ctx.Err()
}
func (h *generationExportHost) CopyExportVolume(ctx context.Context, _ StoragePool, item PortableExport, i int, destination *os.File) (RootCopyEvidence, error) {
	if h.hook != nil {
		if err := h.hook("copy", i, item); err != nil {
			return RootCopyEvidence{}, err
		}
	}
	h.copies = append(h.copies, i)
	if h.failCopy == i {
		h.failCopy = -1
		_, err := destination.WriteAt([]byte("partial"), 0)
		return RootCopyEvidence{WrittenBytes: 7}, errors.Join(err, io.ErrUnexpectedEOF)
	}
	source, err := os.Open(h.files[item.Storage.Volumes[i].ID])
	if err != nil {
		return RootCopyEvidence{}, err
	}
	defer func() { _ = source.Close() }()
	return copyRootBytes(ctx, source, destination, item.Storage.Volumes[i].Bytes)
}
func (h *generationExportHost) CleanupExportSource(_ context.Context, _ StoragePool, item PortableExport, i int) error {
	if h.hook != nil {
		if err := h.hook("cleanup", i, item); err != nil {
			return err
		}
	}
	delete(h.readers, item.VolumeCopies[i].ReaderID)
	h.removals = append(h.removals, i)
	return nil
}
func (h *generationExportHost) InspectStorageSnapshot(ctx context.Context, store StoragePool, g DiskGeneration, i int) (string, error) {
	h.sourceChecks++
	if h.offline {
		return "", errors.New("source pool unavailable")
	}
	return h.diskHostDouble.InspectStorageSnapshot(ctx, store, g, i)
}
func generationExportFixture(t *testing.T) (*Registry, Machine, DiskGeneration, *generationExportHost, *exportStorageDouble, string) {
	t.Helper()
	r, existing, _, disks, directory := diskRegistry(t)
	spec := existing.Spec
	spec.Name = "complete-export-source"
	spec.DiskGiB = 8
	spec.CPUs = 2
	spec.MemoryMiB = 2048
	defined, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("8", 32), Spec: spec}, 123)
	if err != nil {
		t.Fatal(err)
	}
	machine := defined.Machine
	r.launcher = &launchHostDouble{}
	if _, err := r.PrepareRootDisk(t.Context(), machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i, key := range []string{"database", "containers"} {
		v, err := r.PrepareDataVolume(t.Context(), machine.ID, DataVolumeRequest{RequestID: strings.Repeat(fmt.Sprint(i+1), 32), Key: key, CapacityBytes: 32 << 20}, 123)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, v.ID)
	}
	if ids[0] < ids[1] {
		ids[0], ids[1] = ids[1], ids[0]
	}
	layout, err := r.PublishStorageLayout(t.Context(), machine.ID, StorageLayoutRequest{RequestID: strings.Repeat("3", 32), DataVolumeIDs: ids}, 123)
	if err != nil {
		t.Fatal(err)
	}
	q := DiskGenerationRequest{RequestID: strings.Repeat("4", 32), LayoutID: layout.ID}
	g, err := r.CheckpointStorage(t.Context(), machine.ID, q, 123)
	if err != nil {
		t.Fatal(err)
	}
	host := &generationExportHost{diskHostDouble: disks, files: map[string]string{}, readers: map[string]string{}, failPrepare: -1, failCopy: -1}
	for i, volume := range g.Layout.Storage.Volumes {
		name := filepath.Join(artifactRuntimeDirectory(t), "snapshot.raw")
		file, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(volume.Bytes); err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteAt([]byte(fmt.Sprintf("snapshot-%d-%s\x00\xff", i, volume.ID)), 512); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(file.Sync(), file.Close()); err != nil {
			t.Fatal(err)
		}
		host.files[volume.ID] = name
	}
	bundles := &exportStorageDouble{directory: directory, space: 2 << 40}
	r.diskHost, r.exportFiles = host, bundles
	return r, machine, g, host, bundles, directory
}

func TestPortableGenerationUnixRecoversEveryReaderCopyAndPublicationWithoutReopeningReadySource(t *testing.T) {
	t.Parallel()
	r, machine, g, host, bundles, directory := generationExportFixture(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	review, err := client.ReviewDiskGenerationExport(t.Context(), g.ID)
	if err != nil || review.Disks == nil || !reflect.DeepEqual(*review.Disks, g) || len(host.creates) != 0 || bundles.calls != 0 {
		t.Fatal("complete export review performed effects or changed its source", err)
	}
	host.hook = func(phase string, i int, p PortableExport) error {
		var members int
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM portable_export_volumes WHERE export_id=? AND generation_id=?", p.ID, g.ID).Scan(&members); err != nil || members != 3 {
			t.Error("native export preceded the complete durable member intent", members, err)
			return ErrPortableExport
		}
		if phase == "copy" && i > 0 {
			var acknowledged int
			if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM portable_export_volumes WHERE export_id=? AND position<? AND copy_sha256 IS NOT NULL", p.ID, i).Scan(&acknowledged); err != nil || acknowledged != i {
				t.Error("later copy preceded earlier member acknowledgement", acknowledged, i, err)
				return ErrPortableExport
			}
		}
		return nil
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_complete_export BEFORE INSERT ON portable_export_volumes BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	request := strings.Repeat("e", 32)
	if _, err := client.ExportDiskGeneration(t.Context(), g.ID, request); err == nil || len(host.creates) != 0 || bundles.calls != 0 {
		t.Fatal("complete intent failure followed native or file effects", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_complete_export"); err != nil {
		t.Fatal(err)
	}
	host.failPrepare = 1
	if _, err := client.ExportDiskGeneration(t.Context(), g.ID, request); err == nil || len(host.creates) != 2 || len(host.copies) != 0 {
		t.Fatal("unacknowledged reader did not stop the complete producer", err)
	}
	pending, err := client.PortableExports(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Stage != "preparing" || pending[0].VolumeCopies[0].ScratchGUID == "" || pending[0].VolumeCopies[1].ScratchGUID != "" {
		t.Fatal("reader acknowledgement boundaries were lost", pending, err)
	}
	if _, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("f", 32), 123); err == nil {
		t.Fatal("partial export released its source snapshots to destruction")
	}
	if _, err := client.ReviewGenerationRetirement(t.Context(), g.ID); err == nil {
		t.Fatal("partial export released its source snapshots to individual retirement")
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.diskHost, r.exportFiles = host, bundles
	client = registryTestClient(t, r)
	defer client.Close()
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_reader_ack BEFORE UPDATE ON portable_export_volumes WHEN NEW.position=1 AND NEW.reader_guid IS NOT NULL BEGIN SELECT RAISE(ABORT,'reader acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExportDiskGeneration(t.Context(), g.ID, request); err == nil || len(host.creates) != 2 || len(host.copies) != 0 {
		t.Fatal("failed reader acknowledgement allowed later physical work", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_reader_ack"); err != nil {
		t.Fatal(err)
	}
	host.failCopy = 1
	if _, err := client.ExportDiskGeneration(t.Context(), g.ID, request); err == nil || !reflect.DeepEqual(host.copies, []int{0, 1}) {
		t.Fatal("partial data copy did not stop after the acknowledged root", host.copies, err)
	}
	beforeFinalCopy := host.hook
	host.hook = func(phase string, i int, p PortableExport) error {
		if err := beforeFinalCopy(phase, i, p); err != nil {
			return err
		}
		if phase == "copy" && i == 2 {
			host.storageInspectionError = ErrPersistentStorage
		}
		return nil
	}
	if _, err := client.ExportDiskGeneration(t.Context(), g.ID, request); err == nil || !reflect.DeepEqual(host.copies, []int{0, 1, 1, 2}) {
		t.Fatal("source inspection failure did not retain every completed raw copy", host.copies, err)
	}
	if _, err := os.Stat(filepath.Join(directory, "exports", pending[0].ID, "backup.forge")); !os.IsNotExist(err) {
		t.Fatal("archive published before the final complete source recheck", err)
	}
	host.hook, host.storageInspectionError = beforeFinalCopy, nil
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_export_ready BEFORE UPDATE ON portable_exports WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'ready acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExportDiskGeneration(t.Context(), g.ID, request); err == nil || len(host.readers) != 0 || !reflect.DeepEqual(host.copies, []int{0, 1, 1, 2}) {
		t.Fatal("publication failure repeated a completed copy or omitted cleanup", host.copies, err)
	}
	host.offline = true
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_export_ready"); err != nil {
		t.Fatal(err)
	}
	transport := client.http.Transport
	client.http.Transport = runtimeResponseTransport{base: transport, change: func(q *http.Request, response *http.Response) error {
		if q.Method == http.MethodPost && strings.HasSuffix(q.URL.Path, "/portable-exports") && response.StatusCode == http.StatusOK {
			return io.ErrUnexpectedEOF
		}
		return nil
	}}
	if _, err := client.ExportDiskGeneration(t.Context(), g.ID, request); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("complete publication reply was not lost", err)
	}
	client.http.Transport = transport
	checks := host.sourceChecks
	ready, err := client.ExportDiskGeneration(t.Context(), g.ID, request)
	if err != nil || ready.Stage != "ready" || ready.Disks == nil || ready.Source != (RootCheckpoint{}) || ready.Archive == nil || len(ready.Archive.Members) != 6 || host.sourceChecks != checks {
		t.Fatal("ready replay reopened its source or lost a member", err)
	}
	if ready.Manifest.Storage.Attachments[1].VolumeID != g.Layout.Storage.Volumes[1].ID || ready.Manifest.Volumes[1].ID != g.Layout.Storage.Volumes[2].ID {
		t.Fatal("archive sorting replaced the captured attachment order")
	}
	// A new reference on an otherwise known owner is retained until that exact
	// column acquires its own independently reviewed release policy.
	if _, err := r.db.ExecContext(t.Context(), `ALTER TABLE portable_exports ADD COLUMN "future""source" TEXT REFERENCES disk_generations(id)`); err != nil {
		t.Fatal(err)
	}
	tx, err := r.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := installGenerationRetirementGuards(t.Context(), tx); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), `UPDATE portable_exports SET "future""source"=? WHERE id=?`, g.ID, ready.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReviewGenerationRetirement(t.Context(), g.ID); err == nil {
		t.Fatal("unknown reference on a completed owner was ignored")
	}
	if _, err := r.db.ExecContext(t.Context(), `UPDATE portable_exports SET "future""source"=NULL WHERE id=?`, ready.ID); err != nil {
		t.Fatal(err)
	}
	retirement, err := client.ReviewGenerationRetirement(t.Context(), g.ID)
	if err != nil {
		t.Fatal("a completed independent export retained its native source", err)
	}
	if _, err := client.RetireDiskGeneration(t.Context(), g.ID, GenerationRetirementRequest{RequestID: strings.Repeat("9", 32), ReviewSHA256: retirement.SHA256}); err != nil {
		t.Fatal("completed export source could not retire", err)
	}
	if len(host.storageSnapshots) != 0 {
		t.Fatal("complete source retirement left snapshots behind")
	}
	if _, err := r.db.ExecContext(t.Context(), `UPDATE portable_exports SET "future""source"=? WHERE id=?`, g.ID, ready.ID); err == nil {
		t.Fatal("retired generation acquired a future owner reference")
	}
	if replayed, err := client.ExportDiskGeneration(t.Context(), g.ID, request); err != nil || !reflect.DeepEqual(replayed, ready) {
		t.Fatal("retiring snapshots broke independent completed export replay", err)
	}
	var checkpoint sql.NullString
	var generation string
	var invented int
	if err := r.db.QueryRowContext(t.Context(), "SELECT checkpoint_id,disk_generation_id,(SELECT count(*) FROM root_checkpoints) FROM portable_exports WHERE id=?", ready.ID).Scan(&checkpoint, &generation, &invented); err != nil || checkpoint.Valid || generation != g.ID || invented != 0 {
		t.Fatal("complete export invented a root-only checkpoint", checkpoint, generation, invented, err)
	}
	archive := filepath.Join(artifactRuntimeDirectory(t), "download.forge")
	receipt, err := client.DownloadPortableExport(t.Context(), ready.ID, archive)
	if err != nil || !reflect.DeepEqual(receipt, *ready.Archive) || host.sourceChecks != checks {
		t.Fatal("independent download touched its native source", err)
	}
	extracted := filepath.Join(artifactRuntimeDirectory(t), "extracted")
	if _, err := runtimebackup.Extract(t.Context(), archive, receipt.ArchiveSHA256, extracted); err != nil {
		t.Fatal(err)
	}
	for _, volume := range g.Layout.Storage.Volumes {
		source, err := os.Open(host.files[volume.ID])
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.New()
		_, readErr := io.Copy(hash, source)
		if err := errors.Join(readErr, source.Close()); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, member := range receipt.Members {
			if member.Name == "volumes/"+volume.ID+".raw" {
				found = member.Bytes == volume.Bytes && member.SHA256 == hex.EncodeToString(hash.Sum(nil))
			}
		}
		if !found {
			t.Fatal("complete archive omitted or changed source bytes", volume.ID)
		}
	}
	if len(host.creates) != 3 || len(host.removals) != 3 || bundles.calls != 3 {
		t.Fatal("retry repeated producers or omitted cleanup", host.creates, host.removals, bundles.calls)
	}
}
