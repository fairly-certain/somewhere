package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

func TestReconcileSkipsLiveInFlightLockedIntentAndReconcilesOrphanedIntent(t *testing.T) {
	f := newFakeForged(t)
	authority := f.authority

	writerReport := &bytes.Buffer{}
	writer := newDaemonAccess(f.socket, f.intents, writerReport)

	liveIntent := contract.Intent{
		ContractVersion: contract.ContractVersionV9,
		Key:             "cli-LIVE1234567890",
		Capability:      "claims.assert.v1",
		Authority:       authority,
		Schema:          f.schema,
		PayloadDigest:   "sha256:0000",
	}
	orphanedIntent := contract.Intent{
		ContractVersion: contract.ContractVersionV9,
		Key:             "cli-ORPHAN12345678",
		Capability:      "claims.assert.v1",
		Authority:       authority,
		Schema:          f.schema,
		PayloadDigest:   "sha256:1111",
	}

	// Simulate an active writer holding the advisory flock on liveIntent while persisting it.
	unlockLive, err := writer.lockIntent(liveIntent.Key)
	if err != nil {
		t.Fatalf("lock live intent: %v", err)
	}
	defer unlockLive()
	if err := writer.persist(liveIntent); err != nil {
		t.Fatalf("persist live intent: %v", err)
	}

	// Simulate a previously crashed writer: persisted .json with no active flock.
	if err := writer.persist(orphanedIntent); err != nil {
		t.Fatalf("persist orphaned intent: %v", err)
	}

	// Concurrent read-only CLI opens the daemon and calls reconcile().
	readerReport := &bytes.Buffer{}
	reader := newDaemonAccess(f.socket, f.intents, readerReport)
	if err := reader.reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	// Live intent must NOT be reported as lost and its file must survive intact.
	if strings.Contains(readerReport.String(), liveIntent.Key) {
		t.Fatalf("reconcile falsely reported live in-flight intent:\n%s", readerReport.String())
	}
	if _, err := os.Stat(writer.intentPath(liveIntent.Key)); err != nil {
		t.Fatalf("reconcile deleted live in-flight intent file: %v", err)
	}

	// Orphaned intent MUST have been reconciled and removed.
	if !strings.Contains(readerReport.String(), orphanedIntent.Key) {
		t.Fatalf("reconcile missed orphaned intent:\n%s", readerReport.String())
	}
	if _, err := os.Stat(writer.intentPath(orphanedIntent.Key)); !os.IsNotExist(err) {
		t.Fatalf("orphaned intent file should be removed, stat err=%v", err)
	}

	// Once the writer unlocks without forgetting (e.g. crashed), a subsequent reconcile settles it.
	unlockLive()
	readerReport.Reset()
	if err := reader.reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile after release: %v", err)
	}
	if !strings.Contains(readerReport.String(), liveIntent.Key) {
		t.Fatalf("reconcile did not settle released intent:\n%s", readerReport.String())
	}
	if _, err := os.Stat(writer.intentPath(liveIntent.Key)); !os.IsNotExist(err) {
		t.Fatalf("released intent file should be removed, stat err=%v", err)
	}
}

func TestNegotiateClassifiesMissingRequiredArgAsArgumentsInvalid(t *testing.T) {
	f := newFakeForged(t)
	f.document = map[string]any{
		"type": "object",
		"properties": map[string]any{
			"memory_mib": map[string]any{"type": "integer"},
			"region":     map[string]any{"type": "string"},
		},
		"required": []any{"memory_mib"},
	}
	sum, err := kernel.DigestOf(f.document)
	if err != nil {
		t.Fatal(err)
	}
	f.schema = string(sum)
	f.capabilities = []string{"placement.plan.v1"}

	access := newDaemonAccess(f.socket, f.intents, &bytes.Buffer{})

	// Missing required argument must be SW_ARGUMENTS_INVALID, not SW_SCHEMA_MISMATCH version skew.
	_, err = access.negotiate(context.Background(), "placement.plan.v1", map[string]any{})
	if errorCode(err) != "SW_ARGUMENTS_INVALID" {
		t.Fatalf("missing required argument returned code %q (%v), want SW_ARGUMENTS_INVALID", errorCode(err), err)
	}
	if !strings.Contains(err.Error(), "memory_mib") {
		t.Fatalf("expected missing field name in error, got: %v", err)
	}
	var typed *clierror.Error
	if !errors.As(err, &typed) || !strings.Contains(typed.Hint, "--memory-mib") {
		t.Fatalf("expected --memory-mib hint, got: %+v", typed)
	}

	// Undeclared property must still be classified as SW_SCHEMA_MISMATCH.
	_, err = access.negotiate(context.Background(), "placement.plan.v1", map[string]any{"memory_mib": 2048, "unknown_field": true})
	if errorCode(err) != "SW_SCHEMA_MISMATCH" {
		t.Fatalf("undeclared property returned code %q (%v), want SW_SCHEMA_MISMATCH", errorCode(err), err)
	}
}

func TestTransportErrorContainingSchemaDoesNotRetryOrDiscardIntent(t *testing.T) {
	t.Parallel()
	// Structured classification rejects non-refusal errors and non-schema subjects even
	// when their message mentions "schema".
	if isSchemaMismatchRefusal(clierror.New("SW_DAEMON_UNAVAILABLE", "schema transport failed")) {
		t.Fatal("classified SW_DAEMON_UNAVAILABLE containing 'schema' as schema mismatch refusal")
	}
	if isSchemaMismatchRefusal(clierror.New("SW_SCHEMA_LOCAL", "local schema error")) {
		t.Fatal("classified non-daemon clierror as schema mismatch refusal")
	}
	reason := "SW_PRECONDITION_GENERATION"
	resourceRefusal := &daemonRefusal{detail: contract.ErrorDetail{
		Code:    contract.ErrorCodeStaleGeneration,
		Reason:  &reason,
		Message: "resource changed while checking schema",
		Generation: &struct {
			Current  interface{} `json:"current"`
			Expected interface{} `json:"expected"`
			ID       *string     `json:"id,omitempty"`
			Subject  string      `json:"subject"`
		}{Subject: string(kernel.SubjectResource)},
	}}
	if isSchemaMismatchRefusal(resourceRefusal.asCLIError()) {
		t.Fatal("classified resource generation mismatch mentioning 'schema' as schema mismatch refusal")
	}
	schemaRefusal := &daemonRefusal{detail: contract.ErrorDetail{
		Code:    contract.ErrorCodeStaleGeneration,
		Reason:  &reason,
		Message: "input schema changed",
		Generation: &struct {
			Current  interface{} `json:"current"`
			Expected interface{} `json:"expected"`
			ID       *string     `json:"id,omitempty"`
			Subject  string      `json:"subject"`
		}{Subject: string(kernel.SubjectSchemaIn)},
	}}
	if !isSchemaMismatchRefusal(schemaRefusal.asCLIError()) {
		t.Fatal("did not classify structured schema_in stale-generation refusal")
	}

	// End-to-end submitRoot: a transport failure whose message contains "schema" must not
	// retry, must not invalidate the cached schema mapping, and must keep the Intent file.
	dir, err := os.MkdirTemp("/tmp", "fsi-*")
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

	doc := map[string]any{"type": "object", "properties": map[string]any{"machine": map[string]any{"type": "string"}}}
	digest, err := kernel.DigestOf(doc)
	if err != nil {
		t.Fatal(err)
	}
	var regCalls, postCalls atomic.Int64
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/daemon":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor":    "dmn_test:1:1",
				"arguments": map[string]string{"daemon": "dmn_test"},
				"rows":      []map[string]any{{"current": map[string]any{"daemon": "dmn_test", "epoch": 1}}},
			})
		case "/v1/views/registry":
			regCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor": "dmn_test:1:1",
				"rows":   []map[string]any{{"capability": "machine.wake.v1", "schema_in": string(digest)}},
			})
		case "/v1/schemas/" + string(digest):
			_ = json.NewEncoder(w).Encode(contract.SchemaDocument{Digest: string(digest), Schema: doc})
		case "/v1/intents":
			postCalls.Add(1)
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
			}
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	access := newDaemonAccess(socket, intents, &bytes.Buffer{})
	access.client.retry = 0
	const key = "cli-SCHEMATRANSPORT1"
	_, _, err = func() (contract.Operation, bool, error) {
		op, accepted, _, err := access.submitRoot(t.Context(), "machine.wake.v1", key, false, map[string]any{"machine": "m1"})
		return op, accepted, err
	}()
	if err == nil {
		t.Fatal("expected transport error from closed connection")
	}
	if postCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 submit attempt (no schema retry), got %d", postCalls.Load())
	}
	if regCalls.Load() != 1 {
		t.Fatalf("expected no cache invalidation/re-negotiation, got %d registry calls", regCalls.Load())
	}
	if _, statErr := os.Stat(access.intentPath(key)); statErr != nil {
		t.Fatalf("expected unresolved Intent %s to remain persisted after transport error, stat err=%v", key, statErr)
	}
}

func TestNegotiateRefreshesStaleCachedSchemaOnMissingRequiredArg(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("/tmp", "fsn-*")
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

	oldDoc := map[string]any{
		"type":       "object",
		"properties": map[string]any{"name": map[string]any{"type": "string"}, "obsolete": map[string]any{"type": "string"}},
		"required":   []any{"name", "obsolete"},
	}
	oldDigest, err := kernel.DigestOf(oldDoc)
	if err != nil {
		t.Fatal(err)
	}
	newDoc := map[string]any{
		"type":       "object",
		"properties": map[string]any{"name": map[string]any{"type": "string"}},
		"required":   []any{"name"},
	}
	newDigest, err := kernel.DigestOf(newDoc)
	if err != nil {
		t.Fatal(err)
	}

	var serveNew atomic.Bool
	var regCalls atomic.Int64
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/daemon":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor":    "dmn_test:1:1",
				"arguments": map[string]string{"daemon": "dmn_test"},
				"rows":      []map[string]any{{"current": map[string]any{"daemon": "dmn_test", "epoch": 1}}},
			})
		case "/v1/views/registry":
			regCalls.Add(1)
			d := oldDigest
			if serveNew.Load() {
				d = newDigest
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor": "dmn_test:1:1",
				"rows":   []map[string]any{{"capability": "placement.plan.v1", "schema_in": string(d)}},
			})
		case "/v1/schemas/" + string(oldDigest):
			_ = json.NewEncoder(w).Encode(contract.SchemaDocument{Digest: string(oldDigest), Schema: oldDoc})
		case "/v1/schemas/" + string(newDigest):
			_ = json.NewEncoder(w).Encode(contract.SchemaDocument{Digest: string(newDigest), Schema: newDoc})
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	// Warm the cache with the old schema requiring "obsolete".
	a1 := newDaemonAccess(socket, intents, &bytes.Buffer{})
	if _, err := a1.client.authority(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := a1.negotiate(t.Context(), "placement.plan.v1", map[string]any{"name": "vm-1", "obsolete": "x"}); err != nil {
		t.Fatalf("warm negotiate failed: %v", err)
	}

	// Daemon now serves a new schema that dropped "obsolete".
	serveNew.Store(true)
	a2 := newDaemonAccess(socket, intents, &bytes.Buffer{})
	if _, err := a2.client.authority(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := a2.negotiate(t.Context(), "placement.plan.v1", map[string]any{"name": "vm-1"})
	if err != nil {
		t.Fatalf("expected stale cached schema to refresh and accept call, got err=%v", err)
	}
	if got != string(newDigest) {
		t.Fatalf("got digest %q, want refreshed %q", got, newDigest)
	}
	if regCalls.Load() != 2 {
		t.Fatalf("expected 1 initial + 1 refresh registry call, got %d", regCalls.Load())
	}
}
