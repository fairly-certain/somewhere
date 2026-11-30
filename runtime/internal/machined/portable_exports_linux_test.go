package machined

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// Host capacity and physical artifact reads are doubled, as launch executable checks are in
// existing registry tests. This source writes bytes, never journal state or
// expected copy hashes. Native catalog/ELF trust remains a separate boundary.
type exportStorageDouble struct {
	directory string
	calls     int
	space     uint64
	hook      func()
}

func (h *exportStorageDouble) WriteArtifact(ctx context.Context, d runtimeimage.Description, w io.Writer) error {
	bundle, _, err := loadExportBundle(h.directory, d)
	if err != nil {
		return err
	}
	h.calls++
	if h.hook != nil {
		h.hook()
	}
	marker := []byte(string(d.Kind) + " controlled physical artifact source\n")
	if _, err := w.Write(marker); err != nil {
		return err
	}
	zero := make([]byte, 1<<20)
	for remaining := bundle.ArchiveSize() - int64(len(marker)); remaining > 0; {
		if err := ctx.Err(); err != nil {
			return err
		}
		size := int(min(int64(len(zero)), remaining))
		n, err := w.Write(zero[:size])
		if err != nil {
			return err
		}
		if n != size {
			return io.ErrShortWrite
		}
		remaining -= int64(n)
	}
	return nil
}

type fileExportHost struct {
	*diskHostDouble
	source                  string
	registry                *Registry
	reads, copies, cleanups int
	offline                 bool
	hook                    func(PortableExport)
	sources                 map[string]string
}

func (h *fileExportHost) PrepareExportSource(ctx context.Context, _ StoragePool, item PortableExport, _ int) (checkpointReaderState, error) {
	if h.hook != nil {
		h.hook(item)
	}
	h.reads++
	if h.sources == nil {
		h.sources = map[string]string{}
	}
	if h.sources[item.ID] == "" {
		h.sources[item.ID] = "90001"
	}
	return checkpointReaderState{GUID: h.sources[item.ID], Filesystem: CleanRoot{UUID: strings.Repeat("7", 32), Bytes: item.Source.Root.CapacityBytes, BlockSize: 4096, SuperblockSHA256: strings.Repeat("8", 64)}}, ctx.Err()
}
func (h *fileExportHost) CopyExportVolume(ctx context.Context, _ StoragePool, item PortableExport, _ int, destination *os.File) (RootCopyEvidence, error) {
	if h.hook != nil {
		h.hook(item)
	}
	h.copies++
	source, err := os.Open(h.source)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	defer func() { _ = source.Close() }()
	return copyRootBytes(ctx, source, destination, item.Source.Root.CapacityBytes)
}
func (h *fileExportHost) CleanupExportSource(_ context.Context, _ StoragePool, item PortableExport, _ int) error {
	if h.hook != nil {
		h.hook(item)
	}
	h.cleanups++
	delete(h.sources, item.ID)
	return nil
}
func (h *fileExportHost) InspectCheckpoint(ctx context.Context, store StoragePool, source RootCheckpoint) (string, error) {
	if h.offline {
		return "", errors.New("source pool unavailable")
	}
	return h.diskHostDouble.InspectCheckpoint(ctx, store, source)
}
func exportRegistry(t *testing.T) (*Registry, Machine, RootCheckpoint, *fileExportHost, *exportStorageDouble) {
	t.Helper()
	r, existing, _, disks, _ := diskRegistry(t)
	spec := existing.Spec
	spec.Name = "portable-source"
	spec.DiskGiB = 8
	spec.CPUs = 2
	spec.MemoryMiB = 2048
	defined, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("7", 32), Spec: spec}, 123)
	if err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	r.launcher = &launchHostDouble{}
	if _, err := r.PrepareRootDisk(t.Context(), defined.Machine.ID, 123); err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	source, err := r.CheckpointRoot(t.Context(), defined.Machine.ID, strings.Repeat("6", 32), 123)
	if err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	sourceFile := filepath.Join(t.TempDir(), "physical-checkpoint.raw")
	file, err := os.OpenFile(sourceFile, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	if err := file.Truncate(source.Root.CapacityBytes); err != nil {
		_ = file.Close()
		_ = r.Close()
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("retained private source bytes\x00\xff"), 4<<20+37); err != nil {
		_ = file.Close()
		_ = r.Close()
		t.Fatal(err)
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	host := &fileExportHost{diskHostDouble: disks, source: sourceFile, registry: r}
	bundles := &exportStorageDouble{directory: r.directory, space: 2 << 40}
	r.diskHost = host
	r.exportFiles = bundles
	return r, defined.Machine, source, host, bundles
}

func TestPortableExportJournalAndUnixDownloadSurviveLostArchiveAck(t *testing.T) {
	t.Parallel()
	r, machine, source, host, bundles := exportRegistry(t)
	client := registryTestClient(t, r)
	request := strings.Repeat("b", 32)
	review, err := client.ReviewCheckpointExport(t.Context(), source.ID)
	if err != nil || review.Source.ID != source.ID || host.reads != 0 || bundles.calls != 0 {
		t.Fatal("review performed effects", review, err)
	}
	for _, body := range []string{`{"request_id":"` + request + `","path":"/dev/foreign"}`, `{} {}`, strings.Repeat(" ", 4097)} {
		q, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/checkpoints/"+source.ID+"/portable-exports", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		q.Header.Set(protocolHeader, "1")
		response, err := client.http.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusBadRequest || host.reads != 0 {
			t.Fatal("unsafe request reached native export", response.StatusCode)
		}
	}
	bundles.hook = func() {
		items, err := host.registry.PortableExports(t.Context())
		if err != nil || len(items) != 1 || items[0].Stage != "preparing" {
			t.Error("artifact read preceded durable intent", items, err)
		}
	}
	host.hook = func(item PortableExport) {
		saved, err := host.registry.portableExport(t.Context(), item.ID)
		if err != nil || saved.Stage != item.Stage || saved.Source.ID != source.ID {
			t.Error("effect preceded durable intent", saved.Stage, item.Stage, err)
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_archive_ack BEFORE UPDATE ON portable_exports WHEN NEW.stage='cleanup' BEGIN SELECT RAISE(ABORT,'lost archive acknowledgement'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExportCheckpoint(t.Context(), source.ID, request); err == nil {
		t.Fatal("acknowledged failed publication")
	}
	pending, err := r.PortableExports(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Stage != "packing" || pending[0].Archive != nil || host.copies != 1 || host.cleanups != 0 {
		t.Fatal("lost publication state", pending, err)
	}
	archive := filepath.Join(r.directory, "exports", pending[0].ID, "backup.forge")
	info, err := os.Stat(archive)
	if err != nil || info.Size() == 0 {
		t.Fatal("published archive missing", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_archive_ack"); err != nil {
		t.Fatal(err)
	}
	state := r.directory
	storage, launcher := r.storage, r.launcher
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.storage = storage
	r.launcher = launcher
	r.diskHost = host
	r.exportFiles = bundles
	host.registry = r
	if err := r.RecoverDiskPreparations(t.Context()); err != nil {
		t.Fatal(err)
	}
	recovered, err := r.PortableExports(t.Context())
	if err != nil || recovered[0].ErrorCode != "portable-export-interrupted" || host.copies != 1 {
		t.Fatal("startup lost or resumed export effects", recovered, err)
	}
	client = registryTestClient(t, r)
	defer client.Close()
	completed, err := client.ExportCheckpoint(t.Context(), source.ID, request)
	if err != nil || completed.Stage != "ready" || completed.ActorUID != uint32(os.Geteuid()) || completed.Source.Machine.Spec != machine.Spec || host.copies != 1 || host.cleanups != 1 || bundles.calls != 3 {
		t.Fatal("retry rebuilt immutable selection or source", completed.Stage, err)
	}
	if _, err := os.Lstat(filepath.Join(state, "exports", completed.ID, "source")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("completed export retained raw staging", err)
	}
	// The independent archive remains useful after native source storage goes
	// away. Both request replay and download must avoid source-pool reads.
	host.offline = true
	if err := os.Rename(filepath.Join(state, "artifacts"), filepath.Join(state, "offline-artifacts")); err != nil {
		t.Fatal(err)
	}
	replay, err := client.ExportCheckpoint(t.Context(), source.ID, request)
	if err != nil || !reflect.DeepEqual(replay, completed) || host.copies != 1 {
		t.Fatal("ready replay depended on source pool", err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(directory, "portable.forge")
	receipt, err := client.DownloadPortableExport(t.Context(), completed.ID, filename)
	if err != nil || !reflect.DeepEqual(receipt, *completed.Archive) {
		t.Fatal("download changed receipt", err)
	}
	if _, err := runtimebackup.Verify(t.Context(), filename, receipt.ArchiveSHA256); err != nil {
		t.Fatal(err)
	}
	// Root bytes came through the real copy/readback and archive implementation,
	// rather than a fake receipt. The native source was opened read-only.
	f, err := os.Open(host.source)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	probe := make([]byte, len("retained private source bytes\x00\xff"))
	if _, err := f.ReadAt(probe, 4<<20+37); err != nil || !bytes.Equal(probe, []byte("retained private source bytes\x00\xff")) {
		t.Fatal("source bytes changed", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM portable_export_artifacts WHERE export_id=? AND kind='kernel'", completed.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PortableExport(t.Context(), completed.ID); err == nil {
		t.Fatal("accepted missing retained artifact relation")
	}
}

func (h *exportStorageDouble) AvailableBytes(ctx context.Context) (uint64, error) {
	return h.space, ctx.Err()
}
