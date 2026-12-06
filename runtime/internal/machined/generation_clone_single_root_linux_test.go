package machined

import (
	"strings"
	"testing"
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
