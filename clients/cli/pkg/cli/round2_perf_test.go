package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

func TestShouldSkipRegistryMountForMachineShorthand(t *testing.T) {
	t.Parallel()
	root := NewRootCommand(Dependencies{
		Out:         &bytes.Buffer{},
		ErrOut:      &bytes.Buffer{},
		StartupArgs: []string{"8920", "dev"},
	})
	if !shouldSkipRegistryMount(root, Dependencies{StartupArgs: []string{"8920", "dev"}}) {
		t.Fatal("expected machine shorthand '8920 dev' to skip mountRegistryCommands")
	}
}

func TestSchemaCacheReusesAcrossClientsAndInvalidatesOnEpochChange(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fsc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	intents := filepath.Join(dir, "intents")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	schemaObj := map[string]any{
		"type":       "object",
		"properties": map[string]any{"machine": map[string]any{"type": "string"}},
		"required":   []any{"machine"},
	}
	digest, err := kernel.DigestOf(schemaObj)
	if err != nil {
		t.Fatal(err)
	}

	var epoch atomic.Int64
	epoch.Store(1)
	var regCalls, schemaCalls atomic.Int64
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		ep := epoch.Load()
		switch {
		case r.URL.Path == "/v1/daemon":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor":    "dmn_test:" + string(rune('0'+ep)) + ":5",
				"arguments": map[string]string{"daemon": "dmn_test"},
				"rows": []map[string]any{
					{"current": map[string]any{"daemon": "dmn_test", "epoch": ep}},
				},
			})
		case r.URL.Path == "/v1/views/registry":
			regCalls.Add(1)
			capName := r.URL.Query().Get("capability")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor": "dmn_test:" + string(rune('0'+ep)) + ":5",
				"rows": []map[string]any{
					{"capability": capName, "schema_in": string(digest)},
				},
				"omissions": map[string]any{"rows": 0},
			})
		case r.URL.Path == "/v1/schemas/"+string(digest):
			schemaCalls.Add(1)
			_ = json.NewEncoder(w).Encode(contract.SchemaDocument{
				Digest: string(digest),
				Schema: schemaObj,
			})
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	// First fresh client populates the on-disk schema cache.
	a1 := newDaemonAccess(socket, intents, &bytes.Buffer{})
	if _, err := a1.client.authority(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := a1.negotiate(t.Context(), "machine.exec.v1", map[string]any{"machine": "m1"}); err != nil || got != string(digest) {
		t.Fatalf("first negotiate: got=%q err=%v", got, err)
	}
	if regCalls.Load() != 1 || schemaCalls.Load() != 1 {
		t.Fatalf("expected 1 registry + 1 schema fetch, got reg=%d schema=%d", regCalls.Load(), schemaCalls.Load())
	}

	// Second fresh client on same (authority, epoch) makes 0 registry and 0 schema calls.
	a2 := newDaemonAccess(socket, intents, &bytes.Buffer{})
	if _, err := a2.client.authority(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := a2.negotiate(t.Context(), "machine.exec.v1", map[string]any{"machine": "m1"}); err != nil || got != string(digest) {
		t.Fatalf("warm negotiate: got=%q err=%v", got, err)
	}
	if regCalls.Load() != 1 || schemaCalls.Load() != 1 {
		t.Fatalf("expected cached negotiate to skip registry+schema RPCs, got reg=%d schema=%d", regCalls.Load(), schemaCalls.Load())
	}

	// Daemon restart (epoch increment) invalidates capability digest cache automatically;
	// content-addressed schema document stays cached.
	epoch.Store(2)
	a3 := newDaemonAccess(socket, intents, &bytes.Buffer{})
	if _, err := a3.client.authority(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := a3.negotiate(t.Context(), "machine.exec.v1", map[string]any{"machine": "m1"}); err != nil || got != string(digest) {
		t.Fatalf("post-restart negotiate: got=%q err=%v", got, err)
	}
	if regCalls.Load() != 2 || schemaCalls.Load() != 1 {
		t.Fatalf("expected epoch change to re-fetch registry only, got reg=%d schema=%d", regCalls.Load(), schemaCalls.Load())
	}
}

func TestMachinesWithOptionsFetchesConcurrently(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fmw-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var inFlight, maxInFlight atomic.Int64
	overlap := make(chan struct{})
	var overlapClosed atomic.Bool
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur >= 2 && overlapClosed.CompareAndSwap(false, true) {
			close(overlap)
		}
		select {
		case <-overlap:
		case <-r.Context().Done():
		}
		inFlight.Add(-1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor":    "dmn_test:1:1",
			"coverage":  []any{},
			"rows":      []any{},
			"omissions": map[string]any{"rows": 0},
		})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	access := newDaemonAccess(socket, filepath.Join(dir, "intents"), &bytes.Buffer{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := access.machinesWithOptions(ctx, fleetReadOptions{}); err != nil {
		t.Fatal(err)
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected machinesWithOptions view fetches to run concurrently, max in-flight was %d", maxInFlight.Load())
	}
}

func TestMachinesWithOptionsOrdersRefreshBeforeSupplementaryViews(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fmr-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var machinesDone atomic.Bool
	var earlySupplementary atomic.Bool
	machinesRelease := make(chan struct{})
	var releaseOnce sync.Once
	var suppInFlight, suppMaxInFlight atomic.Int64
	suppOverlap := make(chan struct{})
	var suppOverlapClosed atomic.Bool
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/views/machines" {
			timer := time.NewTimer(40 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-machinesRelease:
			case <-timer.C:
			case <-r.Context().Done():
			}
			machinesDone.Store(true)
		} else {
			if !machinesDone.Load() {
				earlySupplementary.Store(true)
				releaseOnce.Do(func() { close(machinesRelease) })
			}
			cur := suppInFlight.Add(1)
			for {
				prev := suppMaxInFlight.Load()
				if cur <= prev || suppMaxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur >= 2 && suppOverlapClosed.CompareAndSwap(false, true) {
				close(suppOverlap)
			}
			select {
			case <-suppOverlap:
			case <-r.Context().Done():
			}
			suppInFlight.Add(-1)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor":    "dmn_test:1:1",
			"coverage":  []any{},
			"rows":      []any{},
			"omissions": map[string]any{"rows": 0},
		})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	access := newDaemonAccess(socket, filepath.Join(dir, "intents"), &bytes.Buffer{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	zero := 0
	wait := 15
	if _, err := access.machinesWithOptions(ctx, fleetReadOptions{MaxAge: &zero, Wait: &wait}); err != nil {
		t.Fatal(err)
	}
	if earlySupplementary.Load() {
		t.Fatal("supplementary view started before explicit machines refresh completed")
	}
	if suppMaxInFlight.Load() < 2 {
		t.Fatalf("expected supplementary views to run concurrently after refresh, max in-flight was %d", suppMaxInFlight.Load())
	}
}

func TestConcurrentSchemaCacheUpdatesPreserveAllCapabilities(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "d.sock")
	intents := filepath.Join(dir, "intents")

	const workers = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			access := newDaemonAccess(socket, intents, &bytes.Buffer{})
			access.client.syncSchemaCache("dmn_test", 1)
			<-start
			capName := fmt.Sprintf("acme.cap_%d.v1", i)
			digest := fmt.Sprintf("sha256:%064x", i+1)
			access.client.recordCapabilityDigest(capName, digest)
		}(i)
	}
	close(start)
	wg.Wait()

	cachePath := clientSchemaCachePath(filepath.Dir(intents), socket, "")
	data, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read schema cache: %v", err)
	}
	var got clientSchemaCacheFile
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal schema cache: %v", err)
	}
	for i := range workers {
		capName := fmt.Sprintf("acme.cap_%d.v1", i)
		wantDigest := fmt.Sprintf("sha256:%064x", i+1)
		if got.Digests[capName] != wantDigest {
			t.Fatalf("missing or wrong digest for %s: got %q, want %q (total keys=%d)", capName, got.Digests[capName], wantDigest, len(got.Digests))
		}
	}
}
