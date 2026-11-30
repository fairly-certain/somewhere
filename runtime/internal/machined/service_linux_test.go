package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/conversion"
)

// The child exercises the actual daemon owner, Unix transport and SQLite WAL.
// The parent kills it after a committed response, without graceful shutdown.
func TestRuntimeProcess(t *testing.T) {
	if os.Getenv("SOMEWHERE_RUNTIME_TEST_PROCESS") != "1" {
		t.Skip("runtime process helper")
	}
	directory := os.Getenv("SOMEWHERE_RUNTIME_TEST_DIRECTORY")
	if err := Serve(t.Context(), Options{StateDir: filepath.Join(directory, "state"), Socket: filepath.Join(directory, "run", "api.sock"), GroupID: os.Getgid()}); err != nil {
		t.Fatal(err)
	}
}

func startRuntimeProcess(t *testing.T, directory string) (*Client, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRuntimeProcess$")
	command.Env = append(os.Environ(), "SOMEWHERE_RUNTIME_TEST_PROCESS=1", "SOMEWHERE_RUNTIME_TEST_DIRECTORY="+directory)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	var processErr error
	go func() {
		processErr = command.Wait()
		close(done)
	}()
	var kill sync.Once
	stop := func() {
		kill.Do(func() {
			_ = command.Process.Kill()
			<-done
			cancel()
		})
	}
	t.Cleanup(stop)
	client := NewClient(filepath.Join(directory, "run", "api.sock"))
	t.Cleanup(client.Close)
	readyCtx, readyCancel := context.WithTimeout(ctx, 15*time.Second)
	defer readyCancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := client.Status(readyCtx); err == nil {
			return client, stop
		}
		select {
		case <-done:
			t.Fatalf("runtime exited before readiness: %v, %s", processErr, stderr.String())
		case <-readyCtx.Done():
			t.Fatalf("runtime did not become ready: %v", readyCtx.Err())
		case <-ticker.C:
		}
	}
}

func sourceInventory() conversion.Inventory {
	return conversion.Inventory{Schema: 1, Source: "incus-local", CapturedAt: time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC),
		Server: conversion.Server{Name: "local-host"}, Projects: []conversion.Project{
			{Name: "default", Machines: []conversion.Machine{{Name: "int-1000", UUID: "uuid-ticket", State: "stopped", CPU: "8", Memory: "12GiB"}}},
			{Name: "other", Machines: []conversion.Machine{{Name: "unrelated", UUID: "uuid-other", State: "running"}}},
		}}
}

func TestRuntimeLedgerSurvivesCrashAndConcurrentRetries(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	client, kill := startRuntimeProcess(t, directory)
	if duplicate, err := OpenRegistry(t.Context(), filepath.Join(directory, "state")); err == nil {
		_ = duplicate.Close()
		t.Fatal("a second registry writer acquired live runtime state")
	}
	inventory := sourceInventory()
	inventory.Schema = conversion.InventorySchema
	inventory.Projects[0].Volumes = []conversion.Volume{{Pool: "data", Name: "extra", Type: "custom", ContentType: "filesystem", Snapshots: []conversion.VolumeSnapshot{{Name: "extra/keep", Size: "5GiB", CreatedAt: inventory.CapturedAt}}}}
	receipt, err := client.RecordInventory(t.Context(), inventory)
	if err != nil {
		t.Fatal(err)
	}
	var callers sync.WaitGroup
	for range 8 {
		callers.Go(func() {
			retry, err := client.RecordInventory(t.Context(), inventory)
			if err != nil || !reflect.DeepEqual(retry, receipt) {
				t.Errorf("concurrent retry changed receipt: %+v, %v", retry, err)
			}
		})
	}
	callers.Wait()
	items, err := client.Migrations(t.Context())
	if err != nil || len(items) != 2 || items[0].Stage != "discovered" || items[0].Source.Memory != "12GiB" || items[1].Project != "other" {
		t.Fatalf("source ledger lost identity, resources or unrelated project: %+v, %v", items, err)
	}
	kill()
	client.Close()
	restarted, stop := startRuntimeProcess(t, directory)
	after, err := restarted.Migrations(t.Context())
	if err != nil || !reflect.DeepEqual(items, after) {
		t.Fatalf("committed ledger did not survive process death: %+v, %v", after, err)
	}
	retry, err := restarted.RecordInventory(t.Context(), inventory)
	if err != nil || !reflect.DeepEqual(retry, receipt) {
		t.Fatalf("retry after crash changed identity: %+v, %v", retry, err)
	}
	stop()
	registry, err := OpenRegistry(t.Context(), filepath.Join(directory, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = registry.Close() }()
	var count int
	if err := registry.db.QueryRowContext(t.Context(), "SELECT count(*) FROM migration_events").Scan(&count); err != nil || count != 2 {
		t.Fatalf("retries duplicated audit events: %d, %v", count, err)
	}
	var payload []byte
	if err := registry.db.QueryRowContext(t.Context(), "SELECT payload FROM inventories WHERE id=?", receipt.InventoryID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var retained conversion.Inventory
	if err := json.Unmarshal(payload, &retained); err != nil || !reflect.DeepEqual(inventory, retained) {
		t.Fatalf("Unix registration or crash recovery lost volume snapshot evidence: %+v, %v", retained, err)
	}
	var actor int
	if err := registry.db.QueryRowContext(t.Context(), "SELECT actor_uid FROM inventories").Scan(&actor); err != nil || actor != os.Getuid() {
		t.Fatalf("audit did not use Unix peer credentials: %d, %v", actor, err)
	}
	for _, filename := range []string{"runtime.db", "runtime.lock"} {
		info, err := os.Stat(filepath.Join(directory, "state", filename))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private runtime file %s: %v, %v", filename, info, err)
		}
	}
}

func TestRuntimeRejectsBadRequestsWithoutPartialDiscovery(t *testing.T) {
	t.Parallel()
	client, _ := startRuntimeProcess(t, t.TempDir())
	inventory := sourceInventory()
	inventory.Projects[1].Machines[0].UUID = ""
	if _, err := client.RecordInventory(t.Context(), inventory); err == nil {
		t.Fatal("invalid source identity was accepted")
	}
	for _, test := range []struct {
		name, protocol, origin, body string
		status                       int
	}{
		{name: "protocol", protocol: "999", body: `{}`, status: http.StatusUpgradeRequired},
		{name: "browser-origin", protocol: "1", origin: "https://example.org", body: `{}`, status: http.StatusForbidden},
		{name: "unknown-fields", protocol: "1", body: `{"stage":"retired"}`, status: http.StatusBadRequest},
		{name: "oversized", protocol: "1", body: `{"source":"` + strings.Repeat("x", maxMessageSize) + `"}`, status: http.StatusBadRequest},
	} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/conversion/inventories", strings.NewReader(test.body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set(protocolHeader, test.protocol)
		request.Header.Set("Origin", test.origin)
		response, err := client.http.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != test.status {
			t.Fatalf("%s got %d, want %d: %s", test.name, response.StatusCode, test.status, data)
		}
	}
	items, err := client.Migrations(t.Context())
	if err != nil || len(items) != 0 {
		t.Fatalf("rejected inventory partially updated the ledger: %+v, %v", items, err)
	}
	// A future accidental TCP listener must not authenticate a request merely
	// because the caller knows the protocol header.
	request := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	request.Header.Set(protocolHeader, "1")
	recorder := httptest.NewRecorder()
	runtimeHandler(nil).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("request without Unix peer credentials got %d", recorder.Code)
	}
}

func TestRegistryRefusesUnsafePathsAndNewerSchemas(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"public-directory", "directory-symlink", "database-symlink", "future-schema"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			directory := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "public-directory":
				if err := os.Chmod(directory, 0o755); err != nil {
					t.Fatal(err)
				}
			case "directory-symlink":
				link := directory + "-link"
				if err := os.Symlink(directory, link); err != nil {
					t.Fatal(err)
				}
				directory = link
			case "database-symlink":
				if err := os.Symlink(filepath.Join(t.TempDir(), "unrelated"), filepath.Join(directory, "runtime.db")); err != nil {
					t.Fatal(err)
				}
			case "future-schema":
				registry, err := OpenRegistry(t.Context(), directory)
				if err != nil {
					t.Fatal(err)
				}
				_, err = registry.db.ExecContext(t.Context(), "PRAGMA user_version=999")
				if closeErr := registry.Close(); errors.Join(err, closeErr) != nil {
					t.Fatal(errors.Join(err, closeErr))
				}
			}
			registry, err := OpenRegistry(t.Context(), directory)
			if err == nil {
				_ = registry.Close()
				t.Fatal("runtime accepted unsafe or incompatible state")
			}
		})
	}
}

func TestRegistryKeepsPriorSourceCaptures(t *testing.T) {
	t.Parallel()
	registry, err := OpenRegistry(t.Context(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = registry.Close() }()
	before := sourceInventory()
	before.Projects[0].Volumes = []conversion.Volume{{Pool: "data", Name: "extra", Type: "custom", ContentType: "filesystem"}}
	first, err := registry.RecordInventory(t.Context(), before, 123)
	if err != nil {
		t.Fatal(err)
	}
	after := sourceInventory()
	after.Schema = conversion.InventorySchema
	after.Projects[0].Volumes = []conversion.Volume{{Pool: "data", Name: "extra", Type: "custom", ContentType: "filesystem", Snapshots: []conversion.VolumeSnapshot{{Name: "extra/keep", Size: "5GiB", CreatedAt: before.CapturedAt}}}}
	after.CapturedAt = after.CapturedAt.Add(time.Hour)
	after.Projects[0].Machines[0].Memory = "16GiB"
	second, err := registry.RecordInventory(t.Context(), after, 456)
	if err != nil {
		t.Fatal(err)
	}
	if first.InventoryID == second.InventoryID || !reflect.DeepEqual(first.MigrationIDs, second.MigrationIDs) {
		t.Fatalf("recapture lost immutable evidence or source identity: %+v, %+v", first, second)
	}
	var raw []byte
	if err := registry.db.QueryRowContext(t.Context(), "SELECT payload FROM inventories WHERE id=?", first.InventoryID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var retained conversion.Inventory
	if err := json.Unmarshal(raw, &retained); err != nil || !reflect.DeepEqual(before, retained) {
		t.Fatalf("source recapture overwrote previous evidence: %+v, %v", retained, err)
	}
	var legacy struct {
		Projects []struct {
			Volumes []map[string]json.RawMessage `json:"volumes"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	if _, added := legacy.Projects[0].Volumes[0]["snapshots"]; added {
		t.Fatalf("legacy capture gained a new volume snapshot field: %s", raw)
	}
	replay, err := registry.RecordInventory(t.Context(), before, 789)
	if err != nil || !reflect.DeepEqual(first, replay) {
		t.Fatalf("legacy replay after richer capture changed its receipt: %+v, %v", replay, err)
	}
	mislabeled := after
	mislabeled.Schema = 1
	if _, err := registry.RecordInventory(t.Context(), mislabeled, 789); err == nil {
		t.Fatal("snapshot history accepted under an inventory format that cannot promise it")
	}
	unsupported := after
	unsupported.Schema = conversion.InventorySchema + 1
	if _, err := registry.RecordInventory(t.Context(), unsupported, 789); err == nil {
		t.Fatal("unsupported inventory format accepted")
	}
	var count int
	if err := registry.db.QueryRowContext(t.Context(), "SELECT count(*) FROM inventories").Scan(&count); err != nil || count != 2 {
		t.Fatalf("rejected or replayed capture added an inventory: %d, %v", count, err)
	}
}

// The real Unix/HTTP protocol with a supplied registry keeps host effects
// separate from acknowledgement, peer identity and deadline handling.
func registryTestClient(t *testing.T, registry *Registry) *Client {
	t.Helper()
	client, _ := registryTestServer(t, registry)
	return client
}

func registryTestServer(t *testing.T, registry *Registry) (*Client, func()) {
	t.Helper()
	directory, err := os.MkdirTemp("", "forge-test-api-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "api.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: runtimeHandler(registry), ReadHeaderTimeout: time.Second,
		ConnContext: func(ctx context.Context, connection net.Conn) context.Context {
			uid, err := peerUID(connection)
			if err != nil {
				return ctx
			}
			return context.WithValue(ctx, peerKey{}, uid)
		}}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = server.Close()
			if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("test Unix server: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	client := NewClient(socket)
	t.Cleanup(client.Close)
	return client, stop
}
