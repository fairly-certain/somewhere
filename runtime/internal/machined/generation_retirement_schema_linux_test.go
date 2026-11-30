package machined

import (
	"strings"
	"testing"
)

func TestGenerationRetirementResumesAfterRegistryReopen(t *testing.T) {
	t.Parallel()
	r, m, h, directory, q := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	g, err := r.CheckpointStorage(t.Context(), m.ID, q, 123)
	if err != nil {
		t.Fatal(err)
	}
	c := registryTestClient(t, r)
	review, err := c.ReviewGenerationRetirement(t.Context(), g.ID)
	if err != nil {
		t.Fatal(err)
	}
	request := GenerationRetirementRequest{RequestID: strings.Repeat("a", 32), ReviewSHA256: review.SHA256}
	h.fail = "generation-remove"
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, request); err == nil {
		t.Fatal("lost deletion reply acknowledged")
	}
	c.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.diskHost = h
	c = registryTestClient(t, r)
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, request); err != nil || len(h.storageSnapshots) != 0 {
		t.Fatal("reopen lost retirement ownership or deletion progress", err)
	}
}
