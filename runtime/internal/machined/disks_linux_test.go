package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// Only physical volume effects are doubled. The owner writes and reopens real
// SQLite records. Native ZFS and guest filesystem qualification remain separate.
type diskHostDouble struct {
	cleanData                                       map[string]CleanRoot
	cleanDataError                                  error
	cleanDataHook                                   func(DataVolume)
	savedVolumeChanges                              map[string]bool
	storageVerifications                            int
	storageSnapshots                                map[string]string
	storageSnapshotCreates                          int
	storageSnapshotHook                             func(DiskGeneration, int)
	storageInspectionError                          error
	storageInspectionHook                           func()
	storageInspectionLast                           storageInspection
	storageInspections                              int
	cleanRoot                                       CleanRoot
	cleanError                                      error
	cleanHook                                       func()
	mu                                              sync.Mutex
	fail                                            string
	hook                                            func(string, ImageTemplate, RootDisk)
	templates                                       map[string]diskVolume
	roots                                           map[string]diskVolume
	data                                            map[string]diskVolume
	checkpoints                                     map[string]string
	checkpointCreates                               int
	checkpointHook                                  func(RootCheckpoint)
	calls                                           []string
	creates, copies, seals, clones, grows           int
	restoreSources                                  map[string]string
	restoreHook                                     func(string, RootRestore)
	restorePrepares, restoreCopies, restoreCleanups int
}

func (h *diskHostDouble) PrepareRestoreSource(_ context.Context, _ StoragePool, _ diskOrigin, item RootRestore) (checkpointReaderState, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.restorePrepares++
	if h.restoreSources == nil {
		h.restoreSources = make(map[string]string)
	}
	if h.restoreSources[item.ID] == "" {
		h.restoreSources[item.ID] = fmt.Sprint(8000 + h.restorePrepares)
	}
	return checkpointReaderState{GUID: h.restoreSources[item.ID], Filesystem: h.cleanRoot}, h.interrupt("restore-prepare")
}

func (h *diskHostDouble) CopyRestoredRoot(_ context.Context, _ StoragePool, _ diskOrigin, item RootRestore) (RootCopyEvidence, error) {
	if h.restoreHook != nil {
		h.restoreHook("copy", item)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.restoreCopies++
	if err := h.interrupt("restore-copy"); err != nil {
		return RootCopyEvidence{}, err
	}
	return RootCopyEvidence{Bytes: item.Root.CapacityBytes, WrittenBytes: item.Root.CapacityBytes, SHA256: strings.Repeat("c", 64)}, nil
}

func (h *diskHostDouble) CleanupRestoreSource(_ context.Context, _ StoragePool, item RootRestore) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.restoreCleanups++
	delete(h.restoreSources, item.ID)
	return h.interrupt("restore-cleanup")
}

func (h *diskHostDouble) enter(action string, template ImageTemplate, root RootDisk) {
	h.calls = append(h.calls, action)
	if h.hook != nil {
		h.hook(action, template, root)
	}
}
func (h *diskHostDouble) interrupt(action string) error {
	if h.fail == action {
		h.fail = ""
		return errors.New("interrupted after host effect")
	}
	return nil
}
func (h *diskHostDouble) CreateTemplate(_ context.Context, _ StoragePool, t ImageTemplate) (diskVolume, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enter("create", t, RootDisk{})
	if h.templates == nil {
		h.templates = make(map[string]diskVolume)
	}
	if _, ok := h.templates[t.ID]; !ok {
		h.creates++
		h.templates[t.ID] = diskVolume{GUID: fmt.Sprint(200 + h.creates), Bytes: t.CapacityBytes}
	}
	return h.templates[t.ID], h.interrupt("create")
}
func (h *diskHostDouble) PopulateTemplate(_ context.Context, _ StoragePool, t ImageTemplate, _ diskSource) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enter("copy", t, RootDisk{})
	physical := h.templates[t.ID]
	if physical.Readonly || physical.SnapshotGUID != "" {
		return errors.New("cannot overwrite immutable host template")
	}
	h.copies++
	return h.interrupt("copy")
}
func (h *diskHostDouble) SealTemplate(_ context.Context, _ StoragePool, t ImageTemplate) (diskVolume, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enter("seal", t, RootDisk{})
	physical := h.templates[t.ID]
	if physical.SnapshotGUID == "" {
		h.seals++
		physical.Readonly = true
		physical.SnapshotGUID = fmt.Sprint(300 + h.seals)
		h.templates[t.ID] = physical
	}
	return physical, h.interrupt("seal")
}
func (h *diskHostDouble) InspectTemplate(_ context.Context, _ StoragePool, t ImageTemplate) (diskVolume, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enter("inspect-template", t, RootDisk{})
	return h.templates[t.ID], nil
}
func (h *diskHostDouble) CloneRoot(_ context.Context, _ StoragePool, t diskOrigin, r RootDisk) (diskVolume, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enter("clone", t.ImageTemplate, r)
	if h.roots == nil {
		h.roots = make(map[string]diskVolume)
	}
	if _, ok := h.roots[r.ID]; !ok {
		h.clones++
		h.roots[r.ID] = diskVolume{GUID: fmt.Sprint(1000 + h.clones), Bytes: t.capacityBytes(), OriginGUID: t.snapshotGUID()}
	}
	return h.roots[r.ID], h.interrupt("clone")
}
func (h *diskHostDouble) GrowRoot(_ context.Context, _ StoragePool, t diskOrigin, r RootDisk) (diskVolume, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enter("grow", t.ImageTemplate, r)
	physical := h.roots[r.ID]
	if physical.Bytes < r.CapacityBytes {
		h.grows++
		physical.Bytes = r.CapacityBytes
		h.roots[r.ID] = physical
	}
	return physical, h.interrupt("grow")
}
func (h *diskHostDouble) InspectRoot(_ context.Context, _ StoragePool, t diskOrigin, r RootDisk) (diskVolume, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enter("inspect-root", t.ImageTemplate, r)
	return h.roots[r.ID], nil
}

func (h *diskHostDouble) CreateCheckpoint(_ context.Context, _ StoragePool, _ diskOrigin, item RootCheckpoint) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.checkpointHook != nil {
		h.checkpointHook(item)
	}
	if h.checkpoints == nil {
		h.checkpoints = make(map[string]string)
	}
	if h.checkpoints[item.ID] == "" {
		h.checkpointCreates++
		h.checkpoints[item.ID] = fmt.Sprint(5000 + h.checkpointCreates)
	}
	return h.checkpoints[item.ID], h.interrupt("checkpoint")
}

func (h *diskHostDouble) InspectCheckpoint(_ context.Context, _ StoragePool, item RootCheckpoint) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	guid := h.checkpoints[item.ID]
	if guid == "" {
		return "", errors.New("retained snapshot is missing")
	}
	return guid, nil
}

func diskRegistry(t *testing.T) (*Registry, Machine, *storageHostDouble, *diskHostDouble, string) {
	t.Helper()
	directory := artifactRuntimeDirectory(t)
	spec := definitionInputs(t, directory, runtime.GOARCH)
	state := filepath.Join(directory, "state")
	registry, err := OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	host := &storageHostDouble{}
	disks := &diskHostDouble{}
	registry.storage, registry.diskHost = host, disks
	if _, err := registry.InitialiseStorage(t.Context(), StorageRequest{CapacityGiB: 64, StateQuotaGiB: 32}, 123); err != nil {
		_ = registry.Close()
		t.Fatal(err)
	}
	receipt, err := registry.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("a", 32), Spec: spec}, 123)
	if err != nil {
		_ = registry.Close()
		t.Fatal(err)
	}
	return registry, receipt.Machine, host, disks, state
}

func TestRootDiskPreparationRecoversRecordedPhases(t *testing.T) {
	t.Parallel()
	for _, interruption := range []string{"create", "copy", "seal", "clone", "grow"} {
		t.Run(interruption, func(t *testing.T) {
			t.Parallel()
			registry, machine, host, disks, state := diskRegistry(t)
			disks.fail = interruption
			bind := func() {
				disks.hook = func(action string, template ImageTemplate, root RootDisk) {
					recorded, err := registry.imageTemplate(t.Context(), template.StoreID, template.ImageSHA256)
					if err != nil || recorded == nil || recorded.ID != template.ID {
						t.Fatalf("native image effect without its recorded intent: %+v %v", recorded, err)
					}
					switch action {
					case "create":
						if recorded.Stage != "planned" {
							t.Fatalf("create stage: %s", recorded.Stage)
						}
					case "copy":
						if recorded.Stage != "created" || recorded.GUID == "" {
							t.Fatalf("copy before GUID publication: %+v", recorded)
						}
					case "seal":
						if recorded.Stage != "copied" {
							t.Fatalf("seal before checked-copy publication: %+v", recorded)
						}
					case "clone", "grow":
						disk, err := registry.rootDisk(t.Context(), machine.ID)
						if err != nil || disk == nil || disk.ID != root.ID || recorded.Stage != "ready" {
							t.Fatalf("root effect lacks immutable origin or intent: %+v %+v %v", recorded, disk, err)
						}
						if action == "grow" && (disk.Stage != "cloned" || disk.GUID == "") {
							t.Fatalf("grow before clone identity publication: %+v", disk)
						}
					}
				}
			}
			bind()
			if _, err := registry.PrepareRootDisk(t.Context(), machine.ID, 123); err == nil {
				t.Fatal("interrupted disk preparation reported success")
			}
			before, err := registry.DiskInventory(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(before.Templates) != 1 {
				t.Fatalf("missing template intent: %+v", before)
			}
			if err := registry.Close(); err != nil {
				t.Fatal(err)
			}
			registry, err = OpenRegistry(t.Context(), state)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = registry.Close() }()
			registry.storage, registry.diskHost = host, disks
			bind()
			calls := len(disks.calls)
			if err := registry.RecoverDiskPreparations(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(disks.calls) != calls {
				t.Fatal("startup recovery rewrote a disk")
			}
			prepared, err := registry.PrepareRootDisk(t.Context(), machine.ID, 999)
			if err != nil || prepared.Stage != "ready" || prepared.CapacityBytes != 50<<30 {
				t.Fatalf("resume: %+v %v", prepared, err)
			}
			after, err := registry.DiskInventory(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(after.Templates) != 1 || after.Templates[0].ID != before.Templates[0].ID || after.Templates[0].ActorUID != 123 || len(after.Roots) != 1 {
				t.Fatalf("retry replaced creation identity: %+v", after)
			}
			if len(before.Roots) != 0 && prepared.ID != before.Roots[0].ID {
				t.Fatal("retry allocated a replacement root disk")
			}
			if disks.creates != 1 || disks.seals != 1 || disks.clones != 1 || disks.grows != 1 {
				t.Fatalf("recovery recreated host resources: %+v", disks)
			}
			observed, err := registry.Machine(t.Context(), machine.ID)
			if err != nil || !reflect.DeepEqual(machine, observed) {
				t.Fatalf("preparation changed resource limits or machine identity: %+v %v", observed, err)
			}
		})
	}
}

func TestReadyRootsAreObservedAndImageIsSharedAcrossIndependentIdentities(t *testing.T) {
	t.Parallel()
	registry, machine, host, disks, _ := diskRegistry(t)
	defer func() { _ = registry.Close() }()
	first, err := registry.PrepareRootDisk(t.Context(), machine.ID, 123)
	if err != nil {
		t.Fatal(err)
	}
	calls := len(disks.calls)
	poolCalls := len(host.calls)
	var clients sync.WaitGroup
	for range 4 {
		clients.Go(func() {
			same, err := registry.PrepareRootDisk(t.Context(), machine.ID, 999)
			if err != nil || !reflect.DeepEqual(first, same) {
				t.Errorf("ready retry changed disk: %+v %v", same, err)
			}
		})
	}
	clients.Wait()
	for _, action := range disks.calls[calls:] {
		if action != "inspect-template" && action != "inspect-root" {
			t.Fatalf("ready retry mutated storage: %s", action)
		}
	}
	if len(host.calls) != poolCalls {
		t.Fatal("ready retry reinitialised or imported the pool")
	}
	spec := machine.Spec
	spec.Name = "second"
	receipt, err := registry.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("b", 32), Spec: spec}, 123)
	if err != nil {
		t.Fatal(err)
	}
	second, err := registry.PrepareRootDisk(t.Context(), receipt.Machine.ID, 123)
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == first.ID || second.GUID == first.GUID || second.OriginGUID != first.OriginGUID || second.TemplateID != first.TemplateID {
		t.Fatalf("incorrect clone identities: %+v %+v", first, second)
	}
	if disks.creates != 1 || disks.copies != 1 || disks.seals != 1 || disks.clones != 2 {
		t.Fatalf("image was recopied or root identity shared: %+v", disks)
	}
	// A lost or replaced host root is never repaired by creating a new disk.
	physical := disks.roots[first.ID]
	physical.GUID = "9999"
	disks.roots[first.ID] = physical
	calls = len(disks.calls)
	if _, err := registry.PrepareRootDisk(t.Context(), machine.ID, 123); err == nil {
		t.Fatal("replaced root GUID was accepted")
	}
	for _, action := range disks.calls[calls:] {
		if action != "inspect-template" && action != "inspect-root" {
			t.Fatalf("replaced ready root was overwritten: %s", action)
		}
	}
	if _, err := registry.db.ExecContext(t.Context(), "DELETE FROM artifacts WHERE kind='image'"); err == nil {
		t.Fatal("referenced image artifact could be deleted")
	}
	if _, err := registry.db.ExecContext(t.Context(), "DELETE FROM image_templates"); err == nil {
		t.Fatal("referenced template could be deleted")
	}
}

func TestRootDiskJournalFailureStopsBeforeCopyAndRecoversSameVolume(t *testing.T) {
	t.Parallel()
	registry, machine, host, disks, state := diskRegistry(t)
	if _, err := registry.db.ExecContext(t.Context(), `CREATE TRIGGER interrupt_template BEFORE UPDATE ON image_templates
 WHEN json_extract(NEW.record,'$.stage')='created' BEGIN SELECT RAISE(ABORT,'interrupted GUID publication'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.PrepareRootDisk(t.Context(), machine.ID, 123); err == nil {
		t.Fatal("failed GUID publication reported success")
	}
	if disks.creates != 1 || disks.copies != 0 {
		t.Fatalf("copy continued past failed journal publication: %+v", disks)
	}
	before, err := registry.DiskInventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.db.ExecContext(t.Context(), "DROP TRIGGER interrupt_template"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Close(); err != nil {
		t.Fatal(err)
	}
	registry, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = registry.Close() }()
	registry.storage, registry.diskHost = host, disks
	root, err := registry.PrepareRootDisk(t.Context(), machine.ID, 123)
	if err != nil || root.Stage != "ready" {
		t.Fatalf("publication recovery: %+v %v", root, err)
	}
	after, err := registry.DiskInventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if before.Templates[0].ID != after.Templates[0].ID || disks.creates != 1 {
		t.Fatal("unpublished host volume was replaced")
	}
}

func TestDiskInventoryRejectsRecordsOutsideTheirForeignKeyIdentity(t *testing.T) {
	t.Parallel()
	for _, damage := range []struct {
		name, query string
	}{
		{"template-id", "UPDATE image_templates SET record=json_set(record,'$.id',?)"},
		{"root-id", "UPDATE root_disks SET record=json_set(record,'$.id',?)"},
		{"root-template", "UPDATE root_disks SET record=json_set(record,'$.template_id',?)"},
	} {
		t.Run(damage.name, func(t *testing.T) {
			t.Parallel()
			r, machine, _, disks, _ := diskRegistry(t)
			defer func() { _ = r.Close() }()
			if _, err := r.PrepareRootDisk(t.Context(), machine.ID, 123); err != nil {
				t.Fatal(err)
			}
			before := len(disks.calls)
			if _, err := r.db.ExecContext(t.Context(), damage.query, strings.Repeat("f", 32)); err != nil {
				t.Fatal(err)
			}
			if _, err := r.DiskInventory(t.Context()); err == nil {
				t.Fatal("inventory returned a resource outside its retained SQL identity")
			}
			if len(disks.calls) != before {
				t.Fatal("inventory attempted to repair a damaged resource")
			}
		})
	}
}

func TestImageCopyChecksBytesPaddingAndSourceFailures(t *testing.T) {
	t.Parallel()
	data := bytes.Repeat([]byte{0, 1, 2, 3, 255}, 100003)
	hash := sha256.Sum256(data)
	source := runtimeimage.File{Path: "rootfs.ext4", SHA256: hex.EncodeToString(hash[:]), Bytes: int64(len(data))}
	for _, scenario := range []string{"intact", "wrong-hash", "short", "extra", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			file, err := os.OpenFile(filepath.Join(t.TempDir(), "volume"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			if err := file.Truncate(524288); err != nil {
				t.Fatal(err)
			}
			if _, err := file.WriteAt(bytes.Repeat([]byte{127}, 524288), 0); err != nil {
				t.Fatal(err)
			}
			input := data
			expected := source
			ctx := t.Context()
			switch scenario {
			case "wrong-hash":
				expected.SHA256 = strings.Repeat("0", 64)
			case "short":
				input = data[:len(data)-1]
			case "extra":
				input = append(bytes.Clone(data), 1)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			err = copyImageVolume(ctx, bytes.NewReader(input), file, expected, 524288)
			if scenario != "intact" {
				if err == nil {
					t.Fatal("changed image source reported a checked copy")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			copied := make([]byte, 524288)
			if _, err := file.ReadAt(copied, 0); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(copied[:len(data)], data) || !bytes.Equal(copied[len(data):], make([]byte, 524288-len(data))) {
				t.Fatal("copied bytes or cleared device padding differ")
			}
		})
	}
}

func TestDiskClientPreparesAndReadsWithoutRewriting(t *testing.T) {
	t.Parallel()
	registry, machine, _, disks, _ := diskRegistry(t)
	t.Cleanup(func() { _ = registry.Close() })
	client := registryTestClient(t, registry)
	root, err := client.PrepareRootDisk(t.Context(), machine.ID)
	if err != nil || root.ActorUID != uint32(os.Getuid()) || root.Stage != "ready" {
		t.Fatalf("disk acknowledgement: %+v %v", root, err)
	}
	calls := len(disks.calls)
	inventory, err := client.DiskInventory(t.Context())
	if err != nil || len(inventory.Roots) != 1 || len(inventory.Templates) != 1 || !reflect.DeepEqual(inventory.Roots[0], root) {
		t.Fatalf("disk inventory differs from acknowledgement: %+v %v", inventory, err)
	}
	if len(disks.calls) != calls {
		t.Fatal("inventory reached native disk operations")
	}
	for _, payload := range []string{`{"device":"/unrelated"}`, `{"capacity_bytes":1}`} {
		call, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/machines/"+machine.ID+"/root-disk", strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		call.Header.Set(protocolHeader, "1")
		response, err := client.http.Do(call)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("caller supplied disk geometry or path: HTTP %d", response.StatusCode)
		}
	}
	if len(disks.calls) != calls {
		t.Fatal("invalid disk request reached native effects")
	}
}

type imageReadbackFault struct {
	*bytes.Reader
	output *os.File
}

func (r imageReadbackFault) Read(data []byte) (int, error) {
	count, err := r.Reader.Read(data)
	if errors.Is(err, io.EOF) {
		_, fault := r.output.WriteAt([]byte{42}, 0)
		if fault != nil {
			return count, fault
		}
	}
	return count, err
}
func TestImageCopyRejectsCorruptedDestinationReadback(t *testing.T) {
	t.Parallel()
	data := bytes.Repeat([]byte{1}, 4096)
	hash := sha256.Sum256(data)
	file, err := os.OpenFile(filepath.Join(t.TempDir(), "volume"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err := file.Truncate(16384); err != nil {
		t.Fatal(err)
	}
	source := runtimeimage.File{Path: "rootfs.ext4", SHA256: hex.EncodeToString(hash[:]), Bytes: int64(len(data))}
	err = copyImageVolume(t.Context(), imageReadbackFault{Reader: bytes.NewReader(data), output: file}, file, source, 16384)
	if err == nil || !strings.Contains(err.Error(), "readback SHA-256") {
		t.Fatalf("destination corruption was not caught independently: %v", err)
	}
}

func (h *diskHostDouble) InspectCleanRoot(context.Context, StoragePool, diskOrigin, RootDisk) (CleanRoot, error) {
	if h.cleanHook != nil {
		h.cleanHook()
	}
	if h.cleanRoot.UUID == "" {
		return CleanRoot{}, errUncleanRoot
	}
	return h.cleanRoot, h.cleanError
}

func (h *diskHostDouble) InspectStorageLayout(_ context.Context, _ StoragePool, inspection storageInspection) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.storageInspections++
	h.storageInspectionLast = inspection
	if h.storageInspectionHook != nil {
		h.storageInspectionHook()
	}
	return h.storageInspectionError
}

func (*diskHostDouble) PrepareExportSource(context.Context, StoragePool, PortableExport, int) (checkpointReaderState, error) {
	return checkpointReaderState{}, errors.New("use the file-backed export host for export tests")
}
func (*diskHostDouble) CopyExportVolume(context.Context, StoragePool, PortableExport, int, *os.File) (RootCopyEvidence, error) {
	return RootCopyEvidence{}, errors.New("use the file-backed export host for export tests")
}
func (*diskHostDouble) CleanupExportSource(context.Context, StoragePool, PortableExport, int) error {
	return errors.New("use the file-backed export host for export tests")
}

func (h *diskHostDouble) CopyPortableRoot(context.Context, StoragePool, diskOrigin, RootDisk, *os.File, string) (RootCopyEvidence, error) {
	return RootCopyEvidence{}, errors.New("portable root source not configured")
}
func (h *diskHostDouble) PortableRootAllocated(context.Context, StoragePool, diskOrigin, RootDisk) (uint64, error) {
	return 0, nil
}

func (h *diskHostDouble) ReviewStorageCleanup(_ context.Context, p StorageCleanupPlan) ([]StorageCleanupObject, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	objects := []StorageCleanupObject{}
	if p.Root != nil {
		if root, ok := h.roots[p.Root.ID]; ok {
			name, err := rootVolumeName("", *p.Root)
			if err != nil {
				return nil, err
			}
			if p.Root.GUID != "" && root.GUID != p.Root.GUID {
				return nil, ErrStorageConflict
			}
			objects = append(objects, StorageCleanupObject{ID: p.Root.ID, Name: name, Role: "root", GUID: root.GUID, Bytes: root.Bytes})
		}
	}
	for _, cp := range p.Checkpoints {
		if guid := h.checkpoints[cp.ID]; guid != "" {
			name, err := checkpointName("", cp)
			if err != nil {
				return nil, err
			}
			if guid != cp.SnapshotGUID {
				return nil, ErrStorageConflict
			}
			objects = append(objects, StorageCleanupObject{ID: cp.ID, Name: name, Role: "checkpoint", GUID: guid, Bytes: cp.Root.CapacityBytes})
		}
	}
	for _, v := range p.DataVolumes {
		if actual, ok := h.data[v.ID]; ok {
			name, err := dataVolumeName("", v)
			if err != nil || v.GUID != "" && actual.GUID != v.GUID || actual.Bytes != v.CapacityBytes || actual.Readonly || actual.OriginGUID != v.CloneSource.originGUID() {
				return nil, ErrStorageConflict
			}
			objects = append(objects, StorageCleanupObject{ID: v.ID, Name: name, Role: "data", GUID: actual.GUID, Bytes: actual.Bytes})
		}
	}
	for _, g := range p.DiskGenerations {
		for i, cp := range g.Snapshots {
			if guid := h.storageSnapshots[cp.ID]; guid != "" {
				if cp.GUID != "" && cp.GUID != guid {
					return nil, ErrDiskGeneration
				}
				name, err := storageSnapshotName("", g, i)
				if err != nil {
					return nil, err
				}
				objects = append(objects, StorageCleanupObject{ID: cp.ID, Name: name, Role: "volume-checkpoint", GUID: guid, Bytes: g.Layout.Storage.Volumes[i].Bytes})
			}
		}
	}
	slices.SortFunc(objects, func(a, b StorageCleanupObject) int { return strings.Compare(a.Name, b.Name) })
	return objects, nil
}
func (h *diskHostDouble) RemoveStorageCleanup(ctx context.Context, p StorageCleanupPlan, objects []StorageCleanupObject) error {
	current, err := h.ReviewStorageCleanup(ctx, p)
	if err != nil {
		return err
	}
	if err := requireCleanupStorageRemainder(current, objects); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if p.Root != nil {
		h.enter("remove-storage", *p.Template, *p.Root)
		delete(h.roots, p.Root.ID)
	}
	for _, cp := range p.Checkpoints {
		delete(h.checkpoints, cp.ID)
	}
	for _, v := range p.DataVolumes {
		delete(h.data, v.ID)
	}
	for _, g := range p.DiskGenerations {
		for _, cp := range g.Snapshots {
			delete(h.storageSnapshots, cp.ID)
		}
	}
	return h.interrupt("remove-storage")
}
func (h *diskHostDouble) InspectStorageCleanupAbsent(ctx context.Context, p StorageCleanupPlan) error {
	current, err := h.ReviewStorageCleanup(ctx, p)
	if err != nil {
		return err
	}
	if len(current) != 0 {
		return ErrStorageConflict
	}
	return nil
}

func (h *diskHostDouble) VerifyCheckpointRoot(_ context.Context, _ StoragePool, item RootCheckpoint) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.checkpoints[item.ID] != item.SnapshotGUID || item.SnapshotGUID == "" {
		return ErrResume
	}
	return h.interrupt("saved-root")
}

func (h *diskHostDouble) VerifyStorageGeneration(_ context.Context, _ StoragePool, g DiskGeneration) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.storageVerifications++
	if g.Stage != "ready" {
		return ErrResume
	}
	for i, s := range g.Snapshots {
		v := g.Layout.Storage.Volumes[i]
		actual := h.roots[v.ID]
		if i > 0 {
			actual = h.data[v.ID]
		}
		if actual.GUID != v.GUID || actual.Bytes != v.Bytes || s.GUID == "" || h.storageSnapshots[s.ID] != s.GUID || h.savedVolumeChanges[v.ID] {
			return ErrResume
		}
	}
	return h.interrupt("saved-disks")
}

func (h *diskHostDouble) CopyPortableData(_ context.Context, _ StoragePool, _ DataVolume, _ *os.File, _ string) (RootCopyEvidence, error) {
	return RootCopyEvidence{}, errors.New("portable data copying is not configured in this fixture")
}
func (h *diskHostDouble) PortableDataAllocated(_ context.Context, _ StoragePool, _ DataVolume) (uint64, error) {
	return 0, nil
}

func (h *diskHostDouble) InspectCleanData(_ context.Context, _ StoragePool, v DataVolume) (CleanRoot, error) {
	if h.cleanDataHook != nil {
		h.cleanDataHook(v)
	}
	fs, ok := h.cleanData[v.ID]
	if !ok {
		return CleanRoot{}, errUncleanRoot
	}
	return fs, h.cleanDataError
}
