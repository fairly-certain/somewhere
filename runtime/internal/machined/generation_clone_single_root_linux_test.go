package machined

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

func TestSingleRootGenerationUnixClonesWithoutInventingDataVolumes(t *testing.T) {
	t.Parallel()
	r, m, physical, _, _, _, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	disks := r.diskHost.(*diskHostDouble)
	disks.cleanRoot = CleanRoot{UUID: strings.Repeat("7", 32), Bytes: int64(m.Spec.DiskGiB) << 30, BlockSize: 4096, SuperblockSHA256: strings.Repeat("a", 64)}
	failedMount := false
	contacts := 0
	r.launcher = copiedIdentityGuestHost(t, completeRestoreLaunch{physical}, directory, &failedMount, &contacts, 1)
	client := registryTestClient(t, r)
	defer client.Close()
	transport := client.http.Transport
	client.http.Transport = withoutRuntimeCapability(transport, singleRootLayoutCapability)
	if _, err := client.PublishStorageLayout(t.Context(), m.ID, StorageLayoutRequest{RequestID: strings.Repeat("a", 32)}); err == nil {
		t.Fatal("old service capability accepted single-root layout")
	}
	if head, err := r.StorageHead(t.Context(), m.ID); err != nil || head.Layout != nil {
		t.Fatal("single-root capability refusal followed publication", err)
	}
	client.http.Transport = transport

	layout, err := client.PublishStorageLayout(t.Context(), m.ID, StorageLayoutRequest{RequestID: strings.Repeat("a", 32)})
	if err != nil || len(layout.Storage.Volumes) != 1 || layout.Storage.Layout != 2 {
		t.Fatal("single root lacks an explicit complete layout", layout, err)
	}
	g, err := client.CheckpointStorage(t.Context(), m.ID, DiskGenerationRequest{RequestID: strings.Repeat("b", 32), LayoutID: layout.ID})
	if err != nil || len(g.Snapshots) != 1 {
		t.Fatal("single-root generation failed", err)
	}
	clone, err := client.CloneDiskGeneration(t.Context(), GenerationCloneRequest{RequestID: strings.Repeat("c", 32), GenerationID: g.ID, Name: "single-root-clone", CPUs: 2, MemoryMiB: 512})
	if err != nil || len(clone.VolumeIDs) != 1 || len(clone.Data) != 0 || len(clone.Layout.Storage.Volumes) != 1 || len(disks.data) != 0 {
		t.Fatal("single-root clone invented or omitted storage", err)
	}
	started, err := client.StartMachine(t.Context(), clone.Machine.ID, strings.Repeat("d", 32))
	if err != nil || started.Plan.StorageLayout == nil || len(started.Plan.StorageLayout.Storage.Volumes) != 1 {
		t.Fatal("single-root clone could not start normally", err)
	}
	if _, err := client.DestroyMachine(t.Context(), clone.Machine.ID, strings.Repeat("e", 32), true); err != nil {
		t.Fatal("single-root clone cleanup failed", err)
	}
	retireGeneration(t, client, g.ID, strings.Repeat("9", 32))
	if _, err := client.DestroyMachine(t.Context(), m.ID, strings.Repeat("f", 32), true); err != nil {
		t.Fatal("single-root clone retained its retired dependency", err)
	}
}

// Admission starts after independent archive/catalog checks. It supplies no
// destination effect, copy acknowledgement or guest proof.
func TestSingleRootPortableLayoutReservesOneExplicitDestinationBeforeEffects(t *testing.T) {
	t.Parallel()
	r, m, _, disks, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	actor := uint32(os.Geteuid())
	source := admittedRestoreMetadata(t, r, m, actor)
	source.Archive.Manifest.Schema = 2
	source.Archive.Manifest.Storage = &runtimebackup.StorageLayout{LayoutID: strings.Repeat("6", 32), GenerationID: strings.Repeat("9", 32), Attachments: []runtimebackup.Attachment{{VolumeID: source.Archive.Manifest.Volumes[0].ID, CheckpointID: strings.Repeat("a", 32), SnapshotGUID: "91001"}}}
	if err := source.Archive.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_imports SET record=? WHERE id=?", raw, source.ID); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.ReviewPortableRestore(t.Context(), source.ID); err != nil {
		t.Fatal("single-root complete archive was refused", err)
	}
	if _, err := r.reservePortableRestore(t.Context(), PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("b", 32), Name: "single-root-restore"}, actor); !errors.Is(err, ErrPortableRestore) {
		t.Fatal("single-root layout entered restoration without explicit source selection", err)
	}

	p, err := r.reservePortableRestore(t.Context(), PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("b", 32), Name: "single-root-restore", StorageLayoutID: source.Archive.Manifest.Storage.LayoutID}, actor)
	if err != nil {
		t.Fatal(err)
	}
	p.Stage = "defining"
	if err := r.savePortableRestore(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	p, err = r.definePortableMachine(t.Context(), p)
	if err != nil || len(p.Volumes) != 1 || p.LayoutID == "" || p.Volumes[0].SourceID == p.Volumes[0].DestinationID || disks.clones != 0 || len(disks.data) != 0 {
		t.Fatal("single-root recovery lost explicit mapping or performed early effects", err)
	}
	if _, err := r.portableRestore(t.Context(), p.ID, actor); err != nil {
		t.Fatal("single-root destination mapping cannot be read", err)
	}
}
