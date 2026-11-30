package machined

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestGenerationCloneUnixRefusesOldCapabilityCallerPathsAndUnknownRetainedFields(t *testing.T) {
	t.Parallel()
	r, m, disks, _, sourceRequest := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	source, err := r.CheckpointStorage(t.Context(), m.ID, sourceRequest, 123)
	if err != nil {
		t.Fatal(err)
	}
	q := GenerationCloneRequest{RequestID: strings.Repeat("a", 32), GenerationID: source.ID, Name: "guarded-clone", CPUs: 2, MemoryMiB: 512}
	client := registryTestClient(t, r)
	defer client.Close()
	transport := client.http.Transport
	var count int
	for _, capability := range []string{generationCloneCapability, storageDeviceIdentityCapability} {
		client.http.Transport = withoutRuntimeCapability(transport, capability)
		if _, err := client.CloneDiskGeneration(t.Context(), q); err == nil {
			t.Fatal("old capability accepted clone request", capability)
		}
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM generation_clones").Scan(&count); err != nil || count != 0 {
			t.Fatal("old capability created a clone intent", count, err, capability)
		}
	}
	client.http.Transport = transport
	if err := client.request(t.Context(), http.MethodPost, "/v1/generation-clones", map[string]any{"request_id": q.RequestID, "generation_id": q.GenerationID, "name": q.Name, "cpus": q.CPUs, "memory_mib": q.MemoryMiB, "source_path": "/"}, nil); err == nil {
		t.Fatal("caller path accepted")
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM generation_clones").Scan(&count); err != nil || count != 0 {
		t.Fatal("caller path crossed clone intent", count, err)
	}
	c, err := r.reserveGenerationClone(t.Context(), q, uint32(os.Geteuid()), cloneSourceBinding{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE generation_clone_members SET source_snapshot_id=? WHERE clone_id=? AND position=1", source.Snapshots[0].ID, c.ID); err == nil {
		t.Fatal("retained origin mapping changed")
	}
	before := disks.clones
	var rootBefore []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM root_disks WHERE machine_id=?", m.ID).Scan(&rootBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE root_disks SET record=json_set(record,'$.unknown_future_storage',true) WHERE machine_id=?", m.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CloneDiskGeneration(t.Context(), q); err == nil || disks.clones != before {
		t.Fatal("unknown source root reached native work", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE root_disks SET record=? WHERE machine_id=?", rootBefore, m.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := r.db.ExecContext(t.Context(), "UPDATE generation_clones SET record=json_set(record,'$.unknown',true) WHERE id=?", c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GenerationClones(t.Context()); err == nil {
		t.Fatal("unknown retained clone field was ignored")
	}
	if _, err := client.CloneDiskGeneration(t.Context(), q); err == nil || disks.clones != before {
		t.Fatal("unknown retained clone reached native work", err)
	}
}

func withoutRuntimeCapability(transport http.RoundTripper, capability string) runtimeResponseTransport {
	return runtimeResponseTransport{base: transport, change: func(q *http.Request, response *http.Response) error {
		if q.URL.Path != "/v1/status" {
			return nil
		}
		var status Status
		if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
			return err
		}
		if err := response.Body.Close(); err != nil {
			return err
		}
		status.Capabilities = slices.DeleteFunc(status.Capabilities, func(s string) bool { return s == capability })
		raw, err := json.Marshal(status)
		if err != nil {
			return err
		}
		response.Body = io.NopCloser(bytes.NewReader(raw))
		response.ContentLength = int64(len(raw))
		return nil
	}}
}
