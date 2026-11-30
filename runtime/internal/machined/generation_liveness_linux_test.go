package machined

import (
	"strings"
	"testing"
)

// Today's symptom: configured generations whose snapshots no longer exist
// looked healthy. Liveness names each recorded object the pool lacks.
func TestGenerationLivenessNamesLostStorageAndUnknownConfiguredIDs(t *testing.T) {
	t.Parallel()
	r, machine, disks, _, q := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	transport := client.http.Transport
	client.http.Transport = withoutRuntimeCapability(transport, generationLivenessCapability)
	if _, err := client.GenerationLiveness(t.Context()); err == nil {
		t.Fatal("an older runtime was asked for liveness")
	}
	client.http.Transport = transport
	g, err := client.CheckpointStorage(t.Context(), machine.ID, q)
	if err != nil {
		t.Fatal(err)
	}
	items, err := client.GenerationLiveness(t.Context())
	if err != nil || len(items) != 1 || !items[0].Live || items[0].GenerationID != g.ID || items[0].MachineID != machine.ID || items[0].Problem() != "" {
		t.Fatal("a complete generation was not live", items, err)
	}

	disks.mu.Lock()
	delete(disks.storageSnapshots, g.Snapshots[2].ID)
	disks.mu.Unlock()
	items, err = client.GenerationLiveness(t.Context())
	if err != nil || len(items) != 1 || items[0].Live || len(items[0].Missing) != 1 {
		t.Fatal("lost snapshot was not reported", items, err)
	}
	if missing := items[0].Missing[0]; missing != (GenerationObject{Role: "snapshot", ID: g.Snapshots[2].ID, GUID: g.Snapshots[2].GUID}) {
		t.Fatal("wrong lost object", missing)
	}
	if problem := items[0].Problem(); !strings.Contains(problem, "has lost its storage") || !strings.Contains(problem, g.Snapshots[2].ID) {
		t.Fatal("problem does not name the lost snapshot", problem)
	}

	unknown := strings.Repeat("9", 32)
	selected := SelectedGenerations(items, []string{g.ID, unknown})
	if len(selected) != 2 || selected[0].GenerationID != g.ID || selected[1].Stage != "unknown" || !strings.Contains(selected[1].Problem(), "unknown to the runtime") {
		t.Fatal("configured generations were not all reported", selected)
	}
}
