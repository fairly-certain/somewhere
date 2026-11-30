package machined

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// The host double models physical effects only. Real SQLite owns all intent,
// stages, identities and failures. These tests do not certify native ZFS.
type storageHostDouble struct {
	pool     string
	mu       sync.Mutex
	fail     string
	hook     func(string, StoragePool)
	calls    []string
	id       string
	backing  BackingIdentity
	guid     string
	datasets map[string]string
}

func (h *storageHostDouble) Plan(_ context.Context, spec StorageRequest) (StoragePlan, error) {
	pool := h.pool
	if pool == "" {
		pool = "forge"
	}
	return StoragePlan{Request: spec, Pool: pool, HostAvailableBytes: 2 << 40, HostReserveBytes: 64 << 30}, nil
}
func (h *storageHostDouble) enter(action string, store StoragePool) error {
	h.calls = append(h.calls, action)
	if h.hook != nil {
		h.hook(action, store)
	}
	if h.id != "" && h.id != store.ID {
		return errors.New("another store already owns these resources")
	}
	return nil
}
func (h *storageHostDouble) interrupt(action string) error {
	if h.fail == action {
		h.fail = ""
		return errors.New("host operation interrupted after its effect")
	}
	return nil
}
func (h *storageHostDouble) Backing(_ context.Context, store StoragePool) (BackingIdentity, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.enter("backing", store); err != nil {
		return BackingIdentity{}, err
	}
	if h.id == "" {
		h.id = store.ID
		h.backing = BackingIdentity{Device: 1, Inode: 7, Bytes: uint64(store.Request.CapacityGiB) << 30}
	}
	return h.backing, h.interrupt("backing")
}
func (h *storageHostDouble) EnsurePool(_ context.Context, store StoragePool) (PoolObservation, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.enter("pool", store); err != nil {
		return PoolObservation{}, err
	}
	if h.guid == "" {
		h.guid = "101"
	}
	return PoolObservation{GUID: h.guid, Health: "ONLINE"}, h.interrupt("pool")
}
func (h *storageHostDouble) EnsureDatasets(_ context.Context, store StoragePool) (map[string]string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.enter("datasets", store); err != nil {
		return nil, err
	}
	if h.datasets == nil {
		h.datasets = map[string]string{"images": "102", "machines": "103", "states": "104"}
	}
	return maps.Clone(h.datasets), h.interrupt("datasets")
}
func (h *storageHostDouble) Observe(_ context.Context, store StoragePool) (PoolObservation, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, "observe")
	if store.GUID != h.guid {
		return PoolObservation{}, errPoolNotImported
	}
	return PoolObservation{GUID: h.guid, Health: "ONLINE"}, nil
}

func TestStorageSetupJournalsIntentRecoversAndSerialisesRetries(t *testing.T) {
	t.Parallel()
	for _, interruption := range []string{"backing", "pool", "datasets"} {
		t.Run(interruption, func(t *testing.T) {
			t.Parallel()
			directory := artifactRuntimeDirectory(t)
			registry, err := OpenRegistry(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			host := &storageHostDouble{fail: interruption}
			registry.storage = host
			bind := func() {
				host.hook = func(action string, store StoragePool) {
					recorded, err := registry.storageRecord(t.Context())
					if err != nil || recorded == nil {
						t.Fatalf("host mutation before durable intent: %+v, %v", recorded, err)
					}
					want := map[string]string{"backing": "planned", "pool": "backing-ready", "datasets": "pool-ready"}[action]
					rank := map[string]int{"planned": 0, "backing-ready": 1, "pool-ready": 2, "ready": 3}
					if recorded.ID != store.ID || rank[recorded.Stage] < rank[want] {
						t.Fatalf("host effect preceded its journal phase: %s %+v", action, recorded)
					}
				}
			}
			bind()
			request := StorageRequest{CapacityGiB: 64, StateQuotaGiB: 32}
			failed, err := registry.InitialiseStorage(t.Context(), request, 123)
			if !errors.Is(err, ErrStorageUnavailable) || failed.ErrorCode != "storage-setup-failed" {
				t.Fatalf("missing failure record: %+v, %v", failed, err)
			}
			originalID := failed.ID
			if err := registry.Close(); err != nil {
				t.Fatal(err)
			}
			registry, err = OpenRegistry(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = registry.Close() }()
			plan, err := registry.StoragePlan(t.Context(), request)
			if err != nil || plan.Pool != "forge" {
				t.Fatalf("older storage record reopened in the wrong pool: %+v, %v", plan, err)
			}
			registry.storage = host
			bind()
			if err := registry.RecoverStorage(t.Context()); err != nil {
				t.Fatal(err)
			}
			recovered, err := registry.storageRecord(t.Context())
			if err != nil || recovered.Stage != "ready" || recovered.ID != originalID || recovered.ActorUID != 123 || recovered.GUID != "101" || recovered.Backing != host.backing || recovered.ErrorCode != "" {
				t.Fatalf("recovery lost identity or progress: %+v, %v", recovered, err)
			}
			var clients sync.WaitGroup
			for range 4 {
				clients.Go(func() {
					retry, err := registry.InitialiseStorage(t.Context(), request, 999)
					if err != nil || retry.ID != originalID || retry.ActorUID != 123 || !reflect.DeepEqual(retry.Datasets, recovered.Datasets) {
						t.Errorf("retry changed store: %+v, %v", retry, err)
					}
				})
			}
			clients.Wait()
			different := request
			different.CapacityGiB = 128
			if _, err := registry.InitialiseStorage(t.Context(), different, 123); !errors.Is(err, ErrStorageConflict) {
				t.Fatalf("reconfigured a retained backing file: %v", err)
			}
			host.mu.Lock()
			before := len(host.calls)
			host.mu.Unlock()
			status, err := registry.StorageStatus(t.Context())
			host.mu.Lock()
			newCalls := append([]string(nil), host.calls[before:]...)
			host.mu.Unlock()
			if err != nil || status.Observation == nil || !reflect.DeepEqual(newCalls, []string{"observe"}) {
				t.Fatalf("status mutated storage: %+v, %v, %v", status, err, newCalls)
			}
		})
	}
}

func TestStorageJournalWriteFailureRetainsIntentAndRejectsIdentityReplacement(t *testing.T) {
	t.Parallel()
	directory := artifactRuntimeDirectory(t)
	registry, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	host := &storageHostDouble{}
	registry.storage = host
	if _, err := registry.db.ExecContext(t.Context(), `CREATE TRIGGER interrupt_storage
 BEFORE UPDATE ON storage_pool WHEN json_extract(NEW.record,'$.stage')='backing-ready'
 BEGIN SELECT RAISE(ABORT,'interrupted stage publication'); END`); err != nil {
		t.Fatal(err)
	}
	request := StorageRequest{CapacityGiB: 64, StateQuotaGiB: 32}
	if _, err := registry.InitialiseStorage(t.Context(), request, 123); err == nil {
		t.Fatal("journal publication failure reported success")
	}
	before, err := registry.storageRecord(t.Context())
	if err != nil || before.Stage != "planned" {
		t.Fatalf("lost initial intent: %+v, %v", before, err)
	}
	if len(host.calls) != 1 || host.calls[0] != "backing" {
		t.Fatalf("host effect continued past failed journal publication: %v", host.calls)
	}
	if _, err := registry.db.ExecContext(t.Context(), "DROP TRIGGER interrupt_storage"); err != nil {
		t.Fatal(err)
	}
	if err := registry.Close(); err != nil {
		t.Fatal(err)
	}
	registry, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = registry.Close() }()
	registry.storage = host
	if err := registry.RecoverStorage(t.Context()); err != nil {
		t.Fatal(err)
	}
	ready, err := registry.storageRecord(t.Context())
	if err != nil || ready.Stage != "ready" || ready.ID != before.ID {
		t.Fatalf("failed to recover retained setup: %+v, %v", ready, err)
	}
	host.guid = "999"
	if _, err := registry.InitialiseStorage(t.Context(), request, 123); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("different pool identity accepted: %v", err)
	}
	host.guid = "101"
	host.datasets["states"] = "999"
	if _, err := registry.InitialiseStorage(t.Context(), request, 123); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("different dataset identity accepted: %v", err)
	}
	after, err := registry.storageRecord(t.Context())
	if err != nil || after.GUID != ready.GUID || after.Datasets["states"] != ready.Datasets["states"] {
		t.Fatalf("replacement identity overwrote original: %+v, %v", after, err)
	}
}

func TestStorageProtocolRejectsCallerPathsAndReviewCreatesNoIntent(t *testing.T) {
	t.Parallel()
	directory := artifactRuntimeDirectory(t)
	registry, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = registry.Close() }()
	host := &storageHostDouble{}
	registry.storage = host
	for _, payload := range []string{
		`{"capacity_gib":64,"state_quota_gib":32,"path":"/unrelated"}`,
		`{"capacity_gib":64,"state_quota_gib":32} {}`,
		`{"capacity_gib":64,"state_quota_gib":64}`,
		`{"capacity_gib":0,"state_quota_gib":1}`,
		strings.Repeat(" ", 4097) + `{}`,
	} {
		call := httptest.NewRequest(http.MethodPost, "http://forge/v1/storage/initialise", strings.NewReader(payload))
		call = call.WithContext(context.WithValue(call.Context(), peerKey{}, uint32(os.Getuid())))
		call.Header.Set(protocolHeader, "1")
		response := httptest.NewRecorder()
		runtimeHandler(registry).ServeHTTP(response, call)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "invalid-storage-request") {
			t.Fatalf("invalid request crossed host boundary: %d %s", response.Code, response.Body.String())
		}
	}
	if len(host.calls) != 0 {
		t.Fatalf("invalid request reached native operations: %v", host.calls)
	}
	if _, err := registry.InitialiseStorage(t.Context(), StorageRequest{CapacityGiB: 65536, StateQuotaGiB: 32768}, 123); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("oversized setup crossed the space budget: %v", err)
	}
	if record, err := registry.storageRecord(t.Context()); err != nil || record != nil {
		t.Fatalf("invalid request changed journal: %+v, %v", record, err)
	}
	// The real Unix service uses native read-only filesystem planning here. No
	// pool record exists, so status cannot execute a native ZFS operation.
	childDirectory := artifactRuntimeDirectory(t)
	client, _ := startRuntimeProcess(t, childDirectory)
	plan, err := client.StoragePlan(t.Context(), StorageRequest{CapacityGiB: 64, StateQuotaGiB: 32})
	if err != nil || plan.Configured || plan.Directory != filepath.Join(childDirectory, "state/storage") {
		t.Fatalf("review failed: %+v, %v", plan, err)
	}
	status, err := client.StorageStatus(t.Context())
	if err != nil || status.Store != nil {
		t.Fatalf("review created durable intent: %+v, %v", status, err)
	}
}

func TestStorageClientSetup(t *testing.T) {
	t.Parallel()
	directory := artifactRuntimeDirectory(t)
	registry, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	registry.storage = &storageHostDouble{}
	client := registryTestClient(t, registry)
	request := StorageRequest{CapacityGiB: 64, StateQuotaGiB: 32}
	store, err := client.InitialiseStorage(t.Context(), request)
	if err != nil || store.Stage != "ready" || store.ActorUID != uint32(os.Getuid()) || store.GUID != "101" {
		t.Fatalf("setup acknowledgement through Unix transport: %+v, %v", store, err)
	}
	status, err := client.StorageStatus(t.Context())
	if err != nil || status.Store.ID != store.ID || status.Observation.GUID != store.GUID {
		t.Fatalf("stored setup differs from acknowledgement: %+v, %v", status, err)
	}
}

func TestFreshRegistryPlansSeparateSomewherePool(t *testing.T) {
	t.Parallel()
	directory := artifactRuntimeDirectory(t)
	registry, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	request := StorageRequest{CapacityGiB: 16, StateQuotaGiB: 8}
	plan, err := registry.StoragePlan(t.Context(), request)
	if err != nil || plan.Pool != "somewhere" || plan.Configured {
		t.Fatalf("fresh registry should plan a separate somewhere pool: %+v, %v", plan, err)
	}
	registry.storage = &storageHostDouble{pool: plan.Pool}
	if _, err := registry.InitialiseStorage(t.Context(), request, 123); err != nil {
		t.Fatal(err)
	}
	if err := registry.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	plan, err = reopened.StoragePlan(t.Context(), request)
	if err != nil || plan.Pool != "somewhere" || !plan.Configured {
		t.Fatalf("reopened registry lost the somewhere pool: %+v, %v", plan, err)
	}
}
