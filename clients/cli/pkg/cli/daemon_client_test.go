package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// fakeForged answers the kernel paths the CLI uses on a Unix socket, in the wire shapes
// forged serves: the daemon View, the registry, hosts and machines Views in pages, schema
// documents, root Intents, lookups by key, Operation records and their event streams. It
// checks what the client must do: the API header, the input schema the registry names on
// the first send, a persisted Intent before each send, and the payload digest.
type fakeForged struct {
	t         *testing.T
	socket    string
	intents   string
	authority string
	schema    string
	document  map[string]any
	pageSize  int
	// capabilities are the registry View's capabilities, all sharing one input schema.
	capabilities []string
	rows         []viewMachine
	coverage     []contract.CoverageEntry
	// peers are the peers View's rows.
	peers []map[string]any
	// ownership are the ownership View's rows.
	ownership []map[string]any
	// notifications are the notifications View's rows; noNotificationsView simulates an older daemon without it.
	notifications       []contract.NotificationRow
	noNotificationsView bool

	mu              sync.Mutex
	machinesQueries []url.Values
	accepted        int
	sends           int
	keys            map[string]string
	ops             map[string]*contract.Operation
	// sent is every Intent the client sent, in order, and sentTo the Operation each
	// Operation Intent was sent to.
	sent   []contract.Intent
	sentTo []string
	// lifecycle is the composed result a lifecycle Operation settles with; failure, when
	// set, fails it with that error instead.
	lifecycle cliLifecycleResult
	failure   *contract.ErrorDetail
	// lifecycleFailure, when set, picks the error one lifecycle Operation fails with, or nil.
	lifecycleFailure func(op *contract.Operation) *contract.ErrorDetail
	// dropStream closes the first event stream after its effect_begun entry, as a killed
	// daemon does, and the next stream at an older cursor is answered with resnapshot.
	dropStream bool
	dropped    bool
	// settleAs is the state an Operation's stream settles it in, succeeded when unset.
	settleAs map[string]contract.OperationState
	// asking makes the peer's Decision ask for an Operation this daemon carried there: it
	// waits on attempt-1 until an answer comes to this daemon, which relays it; answered
	// holds each reply by Operation.
	asking       bool
	answered     map[string]string
	extraHandler func(http.ResponseWriter, *http.Request) bool
	flatResult   func(*contract.Operation) (map[string]any, bool)
}

// operationIntent answers an Operation Intent: an undo of op_refused is refused
// no-compensation with a hint, an undo of anything else accepts a machine.delete.v1, and
// an abandon answers the Operation as it was before the abandon, waiting, which its
// stream then settles failed.
func (f *fakeForged) operationIntent(w http.ResponseWriter, r *http.Request) {
	var in contract.Intent
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		f.t.Errorf("an Operation Intent the fake cannot read: %v", err)
		return
	}
	target := r.PathValue("id")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, in)
	f.sentTo = append(f.sentTo, target)
	switch {
	case in.Capability == kernel.CapabilityAnswer && f.asking:
		op := f.ops[target]
		if f.answered == nil {
			f.answered = map[string]string{}
		}
		f.answered[target], _ = in.Arguments["reply"].(string)
		op.State = contract.OperationStateRunning
		f.write(w, http.StatusAccepted, op)
	case in.Capability == kernel.CapabilityUndo && target == "op_refused":
		body := map[string]any{"contract_version": 8, "error": map[string]any{
			"code": contract.ErrorCodeNoCompensation, "reason": "SW_UNDO_NO_COMPENSATION",
			"message": "op_refused cannot be undone by Forge: machine.stage.companion.v1 declares no compensation.",
			"hint":    "Its effect remains: The companion stage of int-m2a is done.",
		}}
		f.write(w, http.StatusConflict, body)
	case in.Capability == kernel.CapabilityUndo:
		id := "op_01JBQ8M7A4C6E8G0J274N6Q8UN"
		op := &contract.Operation{
			ID: id, Capability: "machine.delete.v1", State: contract.OperationStateAccepted, Effect: contract.EffectClassReconcilableWrite,
			Authority: contract.Authority{Daemon: f.authority, Epoch: 1}, Intent: contract.IntentRef{Key: in.Key},
			AcceptedAt: time.Date(2026, 11, 3, 6, 2, 0, 0, time.UTC), Cursor: f.authority + ":1:11", RestartLimit: 5,
		}
		f.ops[id] = op
		f.write(w, http.StatusAccepted, op)
	default:
		op := &contract.Operation{
			ID: target, Capability: "aws.login.v1", State: contract.OperationStateWaiting, Effect: contract.EffectClassReconcilableWrite,
			Authority: contract.Authority{Daemon: f.authority, Epoch: 1}, Intent: contract.IntentRef{Key: "app-login"},
			AcceptedAt: time.Date(2026, 11, 3, 6, 2, 0, 0, time.UTC), Cursor: f.authority + ":1:12", RestartLimit: 5,
		}
		if f.settleAs == nil {
			f.settleAs = map[string]contract.OperationState{}
		}
		f.ops[target], f.settleAs[target] = op, contract.OperationStateFailed
		f.write(w, http.StatusAccepted, op)
	}
}

func newFakeForged(t *testing.T) *fakeForged {
	t.Helper()
	dir, err := os.MkdirTemp("", "fc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	document := map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "sw:machine.start.v1/in", "type": "object",
		"properties": map[string]any{"machine": map[string]any{"type": "string"}, "instance": map[string]any{"type": "string"}, "resource_generation": map[string]any{"type": "integer"}},
		"required":   []any{"machine"},
	}
	// The lifecycle capabilities' members share the one schema the fake serves.
	for _, name := range []string{"branch", "from", "seed", "resource_profile", "lease_until", "reap_action", "ttl_mode"} {
		document["properties"].(map[string]any)[name] = map[string]any{"type": "string"}
	}
	document["properties"].(map[string]any)["memory_mib"] = map[string]any{"type": "integer"}
	document["properties"].(map[string]any)["ttl_seconds"] = map[string]any{"type": "integer"}
	document["properties"].(map[string]any)["metadata"] = map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}}
	// The facts read's selection.
	document["properties"].(map[string]any)["repo"] = map[string]any{"type": "string"}
	document["properties"].(map[string]any)["fields"] = map[string]any{"type": "array"}
	for _, name := range []string{"dry_run", "offline", "resume", "refresh_db", "no_credentials", "no_agent_credentials"} {
		document["properties"].(map[string]any)[name] = map[string]any{"type": "boolean"}
	}
	digest, err := kernel.DigestOf(document)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeForged{
		t: t, socket: filepath.Join(dir, "sw-api.sock"), intents: filepath.Join(dir, "intents"),
		authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9", schema: string(digest), document: document, pageSize: 2,
		capabilities: []string{"inventory.observe.v1", "machine.start.v1", "machine.stop.v1", "machine.create.v1", "machine.provision.v1", "machine.refresh.v1",
			kernel.CapabilityUndo, kernel.CapabilityAbandon, kernel.CapabilityCancel, kernel.CapabilityGrant, kernel.CapabilitySteer, kernel.CapabilityQueue, "facts.observe.v1", "diagnosis.network.v1"},
		keys: map[string]string{}, ops: map[string]*contract.Operation{},
	}
	observed := time.Date(2026, 11, 3, 6, 0, 0, 0, time.UTC)
	detail := "ssh: connect to host maybe port 22: No route to host"
	// maybe is an enrolled authority whose machines the catalogue replicates: its
	// source is origin/instance, and the authority has a coverage entry of its own.
	unheard := "No heartbeat for 300 s; showing last known rows."
	f.coverage = []contract.CoverageEntry{
		{Source: peerDaemon + "/local", Status: contract.CoverageEntryStatusUnavailable, Freshness: contract.CoverageEntryFreshnessStale, Detail: &detail, ObservedAt: &observed},
		{Source: peerDaemon, Status: contract.CoverageEntryStatusUnavailable, Freshness: contract.CoverageEntryFreshnessStale, Detail: &unheard, ObservedAt: &observed},
		{Source: "local", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent, Complete: true, ObservedAt: &observed},
	}
	row := func(host, instance, provider, name, state string, generation int64) viewMachine {
		var r viewMachine
		r.Host, r.Machine, r.ProviderInstance, r.Observed = host, provider+"/"+name, instance, state
		r.Resource.ID, r.Resource.Generation = "res_"+provider+"_"+name, generation
		r.ExternalID, r.Platform = "ext-"+name, "linux-arm64"
		r.Fleet = dashboard.FleetMachine{Name: name, Provider: provider, State: state, Title: strings.ToUpper(name), SwVersion: "v0.31.0", Idle: "4m0s"}
		return r
	}
	f.rows = []viewMachine{
		row("mac", "local", "apple", "base", "stopped", 1),
		row("mac", "local", "apple", "int-9313", "stopped", 14),
		row("mac", "local", "apple", "int-9299", "running", 3),
		row("maybe", "local", "firecracker", "int-7536", "stopped", 2),
	}
	f.rows[3].Source, f.rows[3].Owner = peerDaemon+"/local", peerDaemon
	server := &http.Server{Handler: f.handler(), ReadHeaderTimeout: time.Second}
	listener, err := net.Listen("unix", f.socket)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return f
}

// peerDaemon is the enrolled authority on maybe whose machines the fake's catalogue
// replicates.
const peerDaemon = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R8"

func (f *fakeForged) refuse(w http.ResponseWriter, status int, code contract.ErrorCode, reason, message string, generation any) {
	body := map[string]any{"contract_version": 8, "error": map[string]any{"code": code, "reason": reason, "message": message}}
	if generation != nil {
		body["error"].(map[string]any)["generation"] = generation
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeForged) write(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeForged) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		f.write(w, http.StatusOK, map[string]any{"view": "daemon", "cursor": f.authority + ":1:9", "arguments": map[string]string{"daemon": f.authority}, "rows": []any{}})
	})
	mux.HandleFunc("GET /v1/views/machines", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.machinesQueries = append(f.machinesQueries, r.URL.Query())
		f.mu.Unlock()
		offset := 0
		if cursor := r.URL.Query().Get("cursor"); cursor != "" {
			_, after, _ := strings.Cut(cursor, "+")
			offset, _ = strconv.Atoi(after)
		}
		end := min(offset+f.pageSize, len(f.rows))
		var rows []map[string]any
		for _, row := range f.rows[offset:end] {
			rows = append(rows, map[string]any{"key": row.Resource.ID, "current": row, "freshness": "current", "source": cmpOr(row.Source, row.ProviderInstance), "owner": cmpOr(row.Owner, f.authority)})
		}
		omissions := map[string]any{"rows": len(f.rows) - end}
		if end < len(f.rows) {
			omissions["continuation"] = f.authority + ":1:9+" + strconv.Itoa(end)
		}
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "machines", "cursor": f.authority + ":1:9", "coverage": f.coverage, "rows": rows, "omissions": omissions})
	})
	mux.HandleFunc("GET /v1/views/notifications", func(w http.ResponseWriter, _ *http.Request) {
		if f.noNotificationsView {
			f.refuse(w, http.StatusNotFound, contract.ErrorCodeFailed, "SW_VIEW_UNKNOWN", "no notifications view", nil)
			return
		}
		rows := f.notifications
		if rows == nil {
			rows = []contract.NotificationRow{}
		}
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "notifications", "cursor": f.authority + ":1:9", "coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0}})
	})
	mux.HandleFunc("GET /v1/views/ownership", func(w http.ResponseWriter, _ *http.Request) {
		rows := f.ownership
		if rows == nil {
			rows = []map[string]any{}
		}
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "ownership", "cursor": f.authority + ":1:9", "coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0}})
	})
	mux.HandleFunc("GET /v1/views/peers", func(w http.ResponseWriter, _ *http.Request) {
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "peers", "cursor": f.authority + ":1:9", "coverage": []any{}, "rows": f.peers, "omissions": map[string]any{"rows": 0}})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
		var rows []map[string]any
		for _, id := range f.capabilities {
			schema := f.schema
			if id == kernel.CapabilityGrant {
				// The kernel's own schema for a grant, as forged registers it.
				digest, _ := kernel.KernelSchema(id)
				schema = string(digest)
			}
			rows = append(rows, map[string]any{"capability": id, "summary": id, "bundle": "builtin@0.32.0", "instance": "local", "visibility": "shared",
				"generation": map[string]any{"registry": 9}, "host": "compiled", "effect": "reconcilable_write", "schema_in": schema, "schema_out": schema,
				"max_result_bytes": 4096, "selection": map[string]any{}, "prerequisites": []any{}, "availability": map[string]any{"supported": true, "available": true}})
		}
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "registry", "cursor": f.authority + ":1:9", "coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0}})
	})
	mux.HandleFunc("GET /v1/views/hosts", func(w http.ResponseWriter, _ *http.Request) {
		rows := []map[string]any{
			{"key": "local", "current": map[string]any{"instance": "local", "host": map[string]any{"name": "mac", "backend": "apple", "sw_version": "v0.32.0", "gateway": "direct", "machines": nil}}},
			{"key": "local", "source": peerDaemon + "/local", "current": map[string]any{"instance": "local", "host": map[string]any{"name": "maybe", "backend": "firecracker", "sw_version": "v0.31.9", "machines": nil}}},
		}
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "hosts", "cursor": f.authority + ":1:9", "coverage": f.coverage, "rows": rows, "omissions": map[string]any{"rows": 0}})
	})
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, r *http.Request) {
		if grant, document := kernel.KernelSchema(kernel.CapabilityGrant); r.PathValue("digest") == string(grant) {
			var schema map[string]any
			_ = json.Unmarshal(document, &schema)
			f.write(w, http.StatusOK, map[string]any{"digest": grant, "dialect": "https://json-schema.org/draft/2020-12/schema", "schema": schema,
				"limits": map[string]any{"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false}})
			return
		}
		if r.PathValue("digest") != f.schema {
			f.refuse(w, http.StatusNotFound, contract.ErrorCodeUnknownCapability, "SW_SCHEMA_UNKNOWN", "no such schema", nil)
			return
		}
		f.write(w, http.StatusOK, map[string]any{"digest": f.schema, "dialect": "https://json-schema.org/draft/2020-12/schema", "schema": f.document,
			"limits": map[string]any{"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false}})
	})
	mux.HandleFunc("POST /v1/intents", f.submit)
	mux.HandleFunc("GET /v1/intents/{key}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		id, ok := f.keys[r.PathValue("key")]
		if !ok {
			f.refuse(w, http.StatusNotFound, contract.ErrorCodeFailed, "SW_INTENT_UNKNOWN", "no Operation for key", nil)
			return
		}
		f.write(w, http.StatusOK, f.ops[id])
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		op, ok := f.ops[r.PathValue("id")]
		if !ok {
			f.refuse(w, http.StatusNotFound, contract.ErrorCodeFailed, "SW_OPERATION_UNKNOWN", "no Operation", nil)
			return
		}
		f.write(w, http.StatusOK, op)
	})
	mux.HandleFunc("GET /v1/views/resume", func(w http.ResponseWriter, r *http.Request) {
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "resume", "cursor": f.authority + ":1:9", "coverage": []any{},
			"rows": []any{map[string]any{"operation": r.URL.Query().Get("operation"), "objective": map[string]any{"intent_key": "cli-9e2a"}}}, "omissions": map[string]any{"rows": 0}})
	})
	mux.HandleFunc("GET /v1/views/export", func(w http.ResponseWriter, r *http.Request) {
		document := map[string]any{"schema_version": "ATIF-v1.7", "session_id": r.URL.Query().Get("operation")}
		if r.URL.Query().Get("format") != "atif" || r.URL.Query().Get("bytes") != "1048576" {
			f.refuse(w, http.StatusBadRequest, contract.ErrorCodeFailed, "SW_EXPORT_FORMAT", "not atif", nil)
			return
		}
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "export", "cursor": f.authority + ":1:9", "coverage": []any{},
			"rows": []any{map[string]any{"format": "atif", "revision": "atif@2026-11-04", "document": document}}, "omissions": map[string]any{"rows": 0}})
	})
	mux.HandleFunc("GET /v1/views/facts", func(w http.ResponseWriter, r *http.Request) {
		// Two pages: the machine's state, then a checkout fact, with the start offered.
		machine := r.URL.Query().Get("machine")
		state := map[string]any{"field": "machine.state", "group": "identity", "meaning": "observed", "source": "guest:" + machine, "value": "running", "status": "checked", "freshness": "current"}
		branch := map[string]any{"field": "checkout.branch", "group": "checkout", "meaning": "observed", "source": "guest:" + machine, "value": "INT-9313", "status": "checked", "freshness": "current"}
		page := map[string]any{"contract_version": 8, "view": "facts", "cursor": f.authority + ":1:9", "arguments": map[string]any{"machine": machine, "repo": r.URL.Query().Get("repo")},
			"coverage": []any{map[string]any{"source": "guest:" + machine + "/checkout", "status": "checked", "freshness": "current", "complete": true}},
			"rows":     []any{state}, "omissions": map[string]any{"rows": 1, "continuation": f.authority + ":1:9+1"}}
		if r.URL.Query().Get("cursor") != "" {
			page["rows"], page["omissions"] = []any{branch}, map[string]any{"rows": 0}
		}
		f.write(w, http.StatusOK, page)
	})
	mux.HandleFunc("GET /v1/views/diagnosis", func(w http.ResponseWriter, r *http.Request) {
		// A learner diagnosis that found the photo profile missing, with the sync offered.
		machine := r.URL.Query().Get("machine")
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "diagnosis", "cursor": f.authority + ":1:9",
			"arguments": map[string]any{"profile": r.URL.Query().Get("profile"), "machine": machine, "verdict": "fault_found"},
			"coverage":  []any{map[string]any{"source": "guest:" + machine, "status": "checked", "freshness": "current", "complete": true}},
			"rows": []any{map[string]any{"field": "finding.photo_credentials_missing", "meaning": "inferred", "source": "diagnosis:learner", "value": "photo_credentials_missing",
				"status": "checked", "interpretation": true, "detail": "The guest has no example-dev-mfa profile.", "freshness": "current"}},
			"actions":   []any{map[string]any{"kind": "operation", "title": "Copy the AWS session", "capability": "aws.sync.v1", "effect": "idempotent_write", "target": machine}},
			"omissions": map[string]any{"rows": 0}})
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", f.events)
	mux.HandleFunc("POST /v1/operations/{id}/intents", f.operationIntent)
	// The decisions View lists each Operation the peer decided with an ask that this
	// daemon has not relayed an answer for, offering always with the pattern the peer
	// would save for the person's login.
	mux.HandleFunc("GET /v1/views/decisions", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		rows := []any{}
		for id, op := range f.ops {
			if _, answered := f.answered[id]; f.asking && op.Authority.Daemon == peerDaemon && !answered {
				rows = append(rows, map[string]any{
					"operation": id, "tree_root": id, "action": op.Capability, "summary": "wake", "answer_key": "attempt-1",
					"replies": []string{"once", "always", "reject"}, "save_pattern": op.Capability + " for login:example@github on apple/int-7536 at " + peerDaemon,
					"authority": peerDaemon,
				})
			}
		}
		f.mu.Unlock()
		f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": "decisions", "cursor": f.authority + ":1:9",
			"coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0}})
	})
	for _, view := range []string{"generations", "readiness"} {
		mux.HandleFunc("GET /v1/views/"+view, func(w http.ResponseWriter, _ *http.Request) {
			f.write(w, http.StatusOK, map[string]any{"contract_version": 8, "view": view, "cursor": f.authority + ":1:9", "current": map[string]any{"registry": 9},
				"coverage": []any{}, "rows": []any{}, "omissions": map[string]any{"rows": 0}})
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(contract.APIHeader) != "1" {
			f.t.Errorf("%s %s without the API header", r.Method, r.URL.Path)
		}
		if f.extraHandler != nil && f.extraHandler(w, r) {
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (f *fakeForged) submit(w http.ResponseWriter, r *http.Request) {
	var in contract.Intent
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		f.t.Errorf("an Intent the fake cannot read: %v", err)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends++
	f.sent = append(f.sent, in)
	data, err := os.ReadFile(filepath.Join(f.intents, in.Key+".json"))
	var persisted pendingIntent
	if err != nil || json.Unmarshal(data, &persisted) != nil || persisted.Intent.Key != in.Key || persisted.Intent.Schema != in.Schema || persisted.Intent.PayloadDigest != in.PayloadDigest {
		f.t.Errorf("the Intent %s was sent before it was persisted as sent: %s %v", in.Key, data, err)
	}
	raw, _ := json.Marshal(in.Arguments)
	if digest, _ := kernel.DigestOf(json.RawMessage(raw)); string(digest) != in.PayloadDigest {
		f.t.Errorf("payload digest %s, the arguments' %s", in.PayloadDigest, digest)
	}
	switch {
	case in.Authority != f.authority:
		f.refuse(w, http.StatusBadRequest, contract.ErrorCodeFailed, "SW_INTENT_OTHER_AUTHORITY", "sent to another authority", nil)
		return
	case in.Capability == kernel.CapabilityGrant:
	case in.Schema != f.schema:
		f.t.Errorf("the Intent %s was sent with the schema %q, not the registry's %s", in.Key, in.Schema, f.schema)
		f.refuse(w, http.StatusConflict, contract.ErrorCodeStaleGeneration, "SW_PRECONDITION_GENERATION", "the input schema is no longer "+in.Schema,
			map[string]any{"subject": "schema_in", "id": in.Capability, "expected": in.Schema, "current": f.schema})
		return
	}
	if id, ok := f.keys[in.Key]; ok {
		f.write(w, http.StatusOK, f.ops[id])
		return
	}
	f.accepted++
	id := fmt.Sprintf("op_01JBQ8M7A4C6E8G0J274N6Q8S%d", f.accepted)
	arguments := in.Arguments
	// A machine the peer owns is carried there; its Operation is the peer's.
	owner := f.authority
	if strings.Contains(fmt.Sprint(arguments["machine"]), "int-7536") {
		owner = peerDaemon
	}
	op := &contract.Operation{
		ID: id, Capability: in.Capability, State: contract.OperationStateRunning, Effect: contract.EffectClassReconcilableWrite,
		Authority: contract.Authority{Daemon: owner, Epoch: 1}, Intent: contract.IntentRef{Key: in.Key}, Arguments: &arguments,
		AcceptedAt: time.Date(2026, 11, 3, 6, 1, 0, 0, time.UTC), Cursor: f.authority + ":1:10", RestartLimit: 5,
	}
	if f.asking && owner == peerDaemon {
		on := contract.WaitingOnInput
		op.State, op.Waiting = contract.OperationStateWaiting, &contract.Waiting{On: &on, Policy: contract.WaitingPolicyAny}
	}
	if in.Capability == kernel.CapabilityGrant {
		// A grant the person allowed holds its delegation, waiting on the clock.
		principal, on, decisions := "example@mac", contract.WaitingOnTime, []contract.DecisionID{"dec_01JBQA0Z9Y8X7W6V584T3S2R1Q"}
		op.State, op.Effect, op.Intent.Principal, op.Decisions = contract.OperationStateWaiting, contract.EffectClassIdempotentWrite, &principal, &decisions
		op.Waiting = &contract.Waiting{On: &on, Policy: contract.WaitingPolicyAny}
	}
	f.keys[in.Key], f.ops[id] = id, op
	f.write(w, http.StatusAccepted, op)
}

// events streams the Operation's journal and settles it: accepted, intent, effect_begun,
// then result and settled. With dropStream the first stream ends after effect_begun.
func (f *fakeForged) events(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	op, ok := f.ops[r.PathValue("id")]
	drop := f.dropStream && !f.dropped
	if drop {
		f.dropped = true
	}
	f.mu.Unlock()
	if !ok {
		f.refuse(w, http.StatusNotFound, contract.ErrorCodeFailed, "SW_OPERATION_UNKNOWN", "no Operation", nil)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	if f.flatResult == nil && strings.HasPrefix(op.Capability, "machine.") && !slices.Contains([]string{"machine.start.v1", "machine.stop.v1", "machine.delete.v1"}, op.Capability) {
		f.lifecycleEvents(w, op)
		return
	}
	frame := func(seq int, kind string) {
		data, _ := json.Marshal(map[string]any{"operation": op.ID, "seq": seq, "kind": kind, "at": "2026-11-03T06:01:00Z"})
		_, _ = fmt.Fprintf(w, "id: %s:1:%d\nevent: %s\ndata: %s\n\n", f.authority, seq, kind, data)
	}
	settle := func() {
		f.mu.Lock()
		op.State = contract.OperationStateSucceeded
		if state, ok := f.settleAs[op.ID]; ok {
			op.State = state
		}
		result := map[string]any{"state": "succeeded", "machine": map[string]any{"changed": true, "state": "running"}, "summary": "int-9313 is running."}
		if f.flatResult != nil {
			if custom, ok := f.flatResult(op); ok {
				result = custom
			}
		}
		if f.failure != nil {
			op.State = contract.OperationStateFailed
			result = map[string]any{"state": "failed", "error": f.failure}
		}
		op.Result = &result
		f.mu.Unlock()
	}
	if after := r.URL.Query().Get("after"); after != "" {
		// A restarted daemon answers a cursor of its earlier epoch with a resnapshot.
		settle()
		_, _ = fmt.Fprintf(w, "id: %s:2:3\nevent: resnapshot\ndata: {\"cursor\":\"%s:2:3\",\"view\":\"operation\",\"budget\":{\"bytes\":16384}}\n\n", f.authority, f.authority)
		return
	}
	_, _ = fmt.Fprint(w, ": keep-alive\n\n")
	if f.asking && op.Authority.Daemon == peerDaemon {
		f.askEvents(w, op, settle)
		return
	}
	for seq, kind := range []string{"accepted", "intent", "effect_begun"} {
		frame(seq+1, kind)
	}
	if drop {
		return
	}
	settle()
	frame(4, "result")
	frame(5, "settled")
}

// askEvents streams an Operation the peer decided with an ask: accepted, intent and the
// wait on attempt-1, where it stops until this daemon was answered; then the answer, the
// effect, the result and settled.
func (f *fakeForged) askEvents(w http.ResponseWriter, op *contract.Operation, settle func()) {
	frame := func(seq int, kind string, members map[string]any) {
		data := map[string]any{"operation": op.ID, "seq": seq, "kind": kind, "at": "2026-11-03T06:01:00Z"}
		maps.Copy(data, members)
		encoded, _ := json.Marshal(data)
		_, _ = fmt.Fprintf(w, "id: %s:1:%d\nevent: %s\ndata: %s\n\n", peerDaemon, seq, kind, encoded)
	}
	frame(1, "accepted", nil)
	frame(2, "intent", nil)
	frame(3, "admitted", map[string]any{"intent": "wait", "policy": "any", "subjects": []any{
		map[string]any{"subject": "attempt:" + op.ID + "/attempt-1"}, map[string]any{"subject": "time:2026-11-03T07:01:00Z", "purpose": "ask deadline"},
	}})
	f.mu.Lock()
	reply, answered := f.answered[op.ID]
	f.mu.Unlock()
	if !answered {
		return
	}
	frame(4, "admitted", map[string]any{"intent": "answer", "key": "attempt-1", "subject": "attempt:" + op.ID + "/attempt-1", "reply": reply})
	frame(5, "effect_begun", nil)
	settle()
	frame(6, "result", nil)
	frame(7, "settled", nil)
}

// lifecycleEvents streams a lifecycle parent's journal: accepted, intent, a progress
// entry per stage of a two-stage plan and the last one, then the result composing the
// fake's lifecycle result, or its failure, and settled.
func (f *fakeForged) lifecycleEvents(w http.ResponseWriter, op *contract.Operation) {
	frame := func(seq int, kind string, members map[string]any) {
		data := map[string]any{"operation": op.ID, "seq": seq, "kind": kind, "at": "2026-11-03T06:01:00Z"}
		maps.Copy(data, members)
		encoded, _ := json.Marshal(data)
		_, _ = fmt.Fprintf(w, "id: %s:1:%d\nevent: %s\ndata: %s\n\n", f.authority, seq, kind, encoded)
	}
	f.mu.Lock()
	arguments := *op.Arguments
	result := f.lifecycle
	if result.Machine == "" {
		result.Machine, _ = arguments["machine"].(string)
		result.Branch, _ = arguments["branch"].(string)
		result.Action = map[string]string{"machine.create.v1": "created", "machine.provision.v1": "provisioned", "machine.refresh.v1": "refreshed"}[op.Capability]
		result.DryRun, _ = arguments["dry_run"].(bool)
	}
	settled := map[string]any{"state": "succeeded", "machine": map[string]any{"result": result, "stages": []any{}}, "summary": result.Action + " " + result.Machine + "."}
	asking := f.asking && op.Authority.Daemon == peerDaemon
	f.mu.Unlock()
	settle := func() {
		f.mu.Lock()
		op.State = contract.OperationStateSucceeded
		failure := f.failure
		if f.lifecycleFailure != nil {
			failure = f.lifecycleFailure(op)
		}
		if failure != nil {
			settled = map[string]any{"state": "failed", "machine": map[string]any{"result": result, "stages": []any{}}, "error": failure}
			op.State = contract.OperationStateFailed
		}
		op.Result = &settled
		f.mu.Unlock()
	}
	if asking {
		f.askEvents(w, op, settle)
		return
	}
	settle()
	frame(1, "accepted", nil)
	frame(2, "intent", map[string]any{"effect": "idempotent_write", "arguments": arguments})
	for i, stage := range []string{"credentials", "companion", "done"} {
		frame(3+i, "admitted", map[string]any{"intent": "progress", "stage": stage, "completed": i, "total": 2})
	}
	frame(6, "result", settled)
	frame(7, "settled", map[string]any{"leases_released": []any{}})
}

// run executes forge against the fake.
func (f *fakeForged) run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cfg := config.Config{Fleet: config.Fleet{LocalName: "mac"}}
	command := NewRootCommand(Dependencies{
		Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: f.intents,
		LoadConfig: func(config.Options) (config.Config, error) { return cfg, nil },
	})
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), stderr.String(), err
}

func errorCode(err error) string {
	var typed *clierror.Error
	if errors.As(err, &typed) {
		return typed.Code
	}
	return ""
}

// forge fleet reads the machines View whole, every page, groups its rows into hosts with
// each host's status from its coverage, and renders the fleet table and Fleet document. A
// replicated authority's own coverage entry is no host, and this host is the daemon's own
// source, never another host whose name matches.
func TestFleetReadsTheDaemonsMachinesView(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "fleet", "--no-color")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mac (this host): apple, sw v0.32.0, gateway direct, 1 running, 2 stopped", "int-9313", "INT-9313", "maybe: firecracker, sw v0.31.9, 0 running, 1 stopped",
		"error: the daemon's read of this host is unavailable: ssh: connect to host maybe port 22"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in\n%s", want, stdout)
		}
	}
	if strings.Index(stdout, "mac (this host)") > strings.Index(stdout, "maybe:") {
		t.Fatalf("this host is not first:\n%s", stdout)
	}
	stdout, _, err = f.run(t, "fleet", "-o", "json")
	var out contract.Fleet
	if err != nil || json.Unmarshal([]byte(stdout), &out) != nil || len(out.Hosts) != 2 {
		t.Fatalf("fleet -o json: %v\n%s", err, stdout)
	}
	mac, maybe := out.Hosts[0], out.Hosts[1]
	if mac.Name != "mac" || !mac.Local || mac.Status != contract.HostStatusOk || len(mac.Machines) != 3 || mac.Backend == nil || *mac.Backend != "apple" {
		t.Fatalf("this host: %+v", mac)
	}
	if maybe.Name != "maybe" || maybe.Local || maybe.Status != contract.HostStatusUnreachable || maybe.Error == nil || len(maybe.Machines) != 1 ||
		maybe.Warning == nil || !strings.Contains(*maybe.Warning, peerDaemon) {
		t.Fatalf("the fleet host: %+v", maybe)
	}
	if _, _, err := f.run(t, "fleet", "--host", "lab"); err == nil {
		t.Fatal("forge fleet --host was accepted")
	}
}

// forge fleet's OWNER column names the daemon in each row's owner label: "this daemon" only
// for this daemon's own rows, an enrolled peer by its display name's first label, and an
// owner it has no name for by its ID's last six characters. A replicated host that shares
// this host's name keeps its own owner.
func TestFleetOwnerColumnNamesEachRowsOwner(t *testing.T) {
	f := newFakeForged(t)
	const stranger = "dmn_01JBQ8K3N2Z5X7Y9W1V3DYMW00"
	seen := time.Now().Add(-5 * time.Second)
	f.peers = []map[string]any{
		{"daemon": f.authority, "self": true, "display_name": "host-node-3.example.ts.net", "roles": []string{"authority"}},
		{"daemon": peerDaemon, "display_name": "host-node-4.example.ts.net", "roles": []string{"authority"}},
	}
	f.coverage[0] = contract.CoverageEntry{Source: peerDaemon + "/local", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent, Complete: true}
	twin := f.rows[0]
	twin.Machine, twin.Fleet.Name, twin.Resource.ID = "apple/twin", "twin", "res_apple_twin"
	twin.Source, twin.Owner, twin.LastSeen = stranger+"/local", stranger, &seen
	f.rows = append(f.rows, twin)
	stdout, _, err := f.run(t, "fleet", "--no-color")
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string]string{}
	for _, line := range strings.Split(stdout, "\n") {
		fields := strings.Fields(line)
		for _, name := range []string{"base", "int-7536", "twin"} {
			if len(fields) > 0 && fields[0] == name {
				owners[name] = line
			}
		}
	}
	for name, want := range map[string]string{"base": "this daemon", "int-7536": "host-node-4", "twin": "dymw00"} {
		if !strings.Contains(owners[name], want) {
			t.Fatalf("%s's owner is not %q:\n%s", name, want, stdout)
		}
	}
	if strings.Contains(owners["int-7536"], "this daemon") || strings.Contains(owners["twin"], "this daemon") || strings.Contains(owners["int-7536"], "tailnet-example") {
		t.Fatalf("a replicated row is labelled with another owner:\n%s", stdout)
	}
}

// forge machine list is this host's rows of the View.
func TestMachineListGoldenTable(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "machine", "list", "--no-color")
	if err != nil {
		t.Fatal(err)
	}
	assertGolden(t, "machine-list.txt", stdout)
	stdout, _, err = f.run(t, "machine", "list", "-o", "json")
	var machines []struct {
		Name     string `json:"name"`
		ID       string `json:"id"`
		Arch     string `json:"arch"`
		Provider string `json:"provider"`
	}
	if err != nil || json.Unmarshal([]byte(stdout), &machines) != nil || len(machines) != 3 || machines[1].Name != "int-9313" ||
		machines[1].ID != "ext-int-9313" || machines[1].Arch != "arm64" || machines[1].Provider != "apple" {
		t.Fatalf("machine list -o json: %v\n%s", err, stdout)
	}
}

// A wake is a machine.start.v1 Intent with the View row's resource Generation and the
// input schema the registry View names, checked against its document, sent once; it is
// persisted before it is sent and removed once answered, and the CLI prints the Operation
// at once and follows its journal to the result. The same command with the same --key follows the same Operation and
// sends nothing.
func TestFleetWakeIsAnIntentFollowedToItsResult(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "fleet", "wake", "9313", "--key", "retry-me", "--no-color")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "Accepted op_01JBQ8M7A4C6E8G0J274N6Q8S1: wake apple/int-9313 on mac (machine.start.v1, key retry-me)") ||
		!strings.Contains(stdout, "wake int-9313 on mac: done") {
		t.Fatalf("wake:\n%s", stdout)
	}
	op := f.ops["op_01JBQ8M7A4C6E8G0J274N6Q8S1"]
	if f.sends != 1 || f.accepted != 1 || (*op.Arguments)["resource_generation"] != json.Number("14") && (*op.Arguments)["resource_generation"] != float64(14) {
		t.Fatalf("%d sends, %d accepted, arguments %v", f.sends, f.accepted, *op.Arguments)
	}
	if left, _ := filepath.Glob(filepath.Join(f.intents, "*.json")); len(left) != 0 {
		t.Fatalf("persisted Intents left after the answer: %v", left)
	}
	stdout, stderr, err := f.run(t, "fleet", "wake", "int-9313", "--key", "retry-me", "-o", "json")
	var settled contract.Operation
	if err != nil || json.Unmarshal([]byte(stdout), &settled) != nil || settled.ID != op.ID || settled.State != contract.OperationStateSucceeded ||
		!strings.Contains(stderr, "Following "+op.ID) || f.sends != 1 || f.accepted != 1 {
		t.Fatalf("the retry: %v, %d sends\n%s\n%s", err, f.sends, stdout, stderr)
	}
	if _, _, err := f.run(t, "fleet", "sleep", "int-9313", "--key", "retry-me"); errorCode(err) != "SW_INTENT_KEY_USED" {
		t.Fatalf("a key reused for another Intent: %v", err)
	}
	stdout, _, err = f.run(t, "fleet", "wake", "int-9299", "-o", "jsonl")
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if err != nil || len(lines) != 5 || !strings.Contains(lines[0], `"kind":"accepted"`) || !strings.Contains(lines[4], `"kind":"settled"`) {
		t.Fatalf("-o jsonl: %v\n%s", err, stdout)
	}
	// A machine another daemon owns is submitted to this daemon, which carries it to the
	// owner; the Operation is the owner's.
	sends := f.sends
	stdout, _, err = f.run(t, "fleet", "wake", "int-7536", "--no-wait", "-o", "json")
	var relayed contract.Operation
	if err != nil || json.Unmarshal([]byte(stdout), &relayed) != nil || relayed.Authority.Daemon != peerDaemon || f.sends != sends+1 ||
		f.sent[len(f.sent)-1].Authority != f.authority {
		t.Fatalf("a wake of a machine another daemon owns: %v\n%s", err, stdout)
	}
	stdout, _, err = f.run(t, "fleet", "sleep", "int-9299", "--no-wait", "-o", "json")
	var accepted contract.Operation
	if err != nil || json.Unmarshal([]byte(stdout), &accepted) != nil || accepted.State != contract.OperationStateRunning || (*accepted.Arguments)["instance"] != "local" {
		t.Fatalf("--no-wait: %v\n%s", err, stdout)
	}
	if _, _, err := f.run(t, "fleet", "wake", "int-9313", "--host", "elsewhere"); errorCode(err) != "SW_FLEET_HOST_INVALID" {
		t.Fatalf("an unknown host: %v", err)
	}
	if _, _, err := f.run(t, "fleet", "wake", "int-0000"); errorCode(err) != "SW_RESOURCE_UNKNOWN" {
		t.Fatalf("an unknown machine: %v", err)
	}
}

// A wake another daemon owns and decided with an ask waits on it there; the CLI follows
// the Operation through this daemon, asks in the terminal exactly as for a local ask, and
// sends the answer to this daemon, which relays it. With no terminal the ask stays
// pending and the command says where to answer it.
func TestARelayedWakeAsksInTheTerminalAndAnswersThroughThisDaemon(t *testing.T) {
	shortenAskPendingGraceForTest(t)
	f := newFakeForged(t)
	f.asking = true
	f.capabilities = append(f.capabilities, kernel.CapabilityAnswer)
	restore := openTerminal
	t.Cleanup(func() { openTerminal = restore })
	openTerminal = func() (io.ReadCloser, bool) { return io.NopCloser(strings.NewReader("y\n")), true }

	stdout, stderr, err := f.run(t, "fleet", "wake", "int-7536", "--key", "wake-7536", "--no-color")
	if err != nil {
		t.Fatalf("wake: %v\n%s\n%s", err, stdout, stderr)
	}
	answer := f.sent[len(f.sent)-1]
	if !strings.Contains(stdout, peerDaemon+" owns it and decided it") || !strings.Contains(stderr, "Allow it once, or always? [y/a/N]") ||
		!strings.Contains(stdout, "wake int-7536 on") || !strings.Contains(stdout, ": done") ||
		answer.Capability != kernel.CapabilityAnswer || answer.Key != "attempt-1" || answer.Authority != f.authority || answer.Arguments["reply"] != "once" {
		t.Fatalf("the relayed ask: %+v\n%s\n%s", answer, stdout, stderr)
	}

	openTerminal = func() (io.ReadCloser, bool) { return nil, false }
	_, _, err = f.run(t, "fleet", "wake", "int-7536", "--key", "wake-7536-again")
	if errorCode(err) != "SW_APPROVAL_REQUIRED" || !strings.Contains(err.Error(), "sw operation answer") || !strings.Contains(err.Error(), "attempt-1") {
		t.Fatalf("with no terminal: %v", err)
	}
	// --non-interactive fails fast even when openTerminal would have succeeded.
	openTerminal = func() (io.ReadCloser, bool) { return io.NopCloser(strings.NewReader("y\n")), true }
	_, _, err = f.run(t, "--non-interactive", "fleet", "wake", "int-7536", "--key", "wake-7536-noninteractive")
	if errorCode(err) != "SW_APPROVAL_REQUIRED" {
		t.Fatalf("with --non-interactive: %v", err)
	}
}

// Where the ask offers always, the terminal prompt says which approval always saves, as
// the decisions row names it, and a reply of a sends always and says it is saving it;
// where the row offers none, the prompt stays [y/N] and a is no reply of its own.
func TestTheTerminalPromptOffersAlwaysWithTheApprovalItSaves(t *testing.T) {
	f := newFakeForged(t)
	f.asking = true
	f.capabilities = append(f.capabilities, kernel.CapabilityAnswer)
	restore := openTerminal
	t.Cleanup(func() { openTerminal = restore })
	openTerminal = func() (io.ReadCloser, bool) { return io.NopCloser(strings.NewReader("a\n")), true }

	_, stderr, err := f.run(t, "fleet", "wake", "int-7536", "--key", "wake-7536-always", "--no-color")
	if err != nil {
		t.Fatalf("wake: %v\n%s", err, stderr)
	}
	saves := "machine.start.v1 for login:example@github on apple/int-7536 at " + peerDaemon
	answer := f.sent[len(f.sent)-1]
	if answer.Capability != kernel.CapabilityAnswer || answer.Arguments["reply"] != "always" ||
		!strings.Contains(stderr, "always saves the approval "+saves+".") || !strings.Contains(stderr, "[y/a/N]") ||
		!strings.Contains(stderr, "saving the approval "+saves) {
		t.Fatalf("the always reply: %+v\n%s", answer, stderr)
	}
}

// A stream the daemon closes before the settled entry is resumed after its last cursor
// once the daemon answers; the restarted daemon's resnapshot sends the client to the
// Operation record, which has settled.
func TestAFollowSurvivesTheDaemonClosingTheStream(t *testing.T) {
	// The fake answers again at once; reopen the stream without the production 200ms wait.
	wait := followReconnectWait
	followReconnectWait = 5 * time.Millisecond
	t.Cleanup(func() { followReconnectWait = wait })
	f := newFakeForged(t)
	f.dropStream = true
	stdout, _, err := f.run(t, "fleet", "wake", "int-9313", "--no-color")
	if err != nil || !strings.Contains(stdout, "wake int-9313 on mac: done") || !f.dropped || f.accepted != 1 {
		t.Fatalf("wake: %v dropped=%v\n%s", err, f.dropped, stdout)
	}
}

// A persisted Intent whose answer was lost is reconciled by key at its recorded authority
// when the next command opens the daemon: one the daemon holds names its Operation, one it
// does not was never accepted, and both files go; one recorded at another daemon is
// reconciliation_required and stays. None is sent again.
func TestPendingIntentsAreReconciledAtTheirAuthorityOnly(t *testing.T) {
	f := newFakeForged(t)
	if _, _, err := f.run(t, "fleet", "wake", "int-9313", "--key", "held", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	access := newDaemonAccess(f.socket, f.intents, &bytes.Buffer{})
	for key, authority := range map[string]string{"held": f.authority, "lost": f.authority, "elsewhere": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R0"} {
		if err := access.persist(contract.Intent{ContractVersion: contract.ContractVersionV9, Key: key, Capability: "machine.start.v1", Authority: authority, Arguments: map[string]any{"machine": "apple/int-9313"}}); err != nil {
			t.Fatal(err)
		}
	}
	sends := f.sends
	_, stderr, err := f.run(t, "fleet")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"held (machine.start.v1) whose answer was lost names op_01JBQ8M7A4C6E8G0J274N6Q8S1", "lost (machine.start.v1) was never accepted", "reconciliation_required: the Intent elsewhere belongs to dmn_01JBQ8K3N2Z5X7Y9W1V385T7R0"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("missing %q in\n%s", want, stderr)
		}
	}
	left, _ := filepath.Glob(filepath.Join(f.intents, "*.json"))
	if len(left) != 1 || filepath.Base(left[0]) != "elsewhere.json" || f.sends != sends {
		t.Fatalf("left %v, %d sends after %d", left, f.sends, sends)
	}
}

// Without the socket forged is not installed; nothing else is tried.
func TestTheDaemonCommandsNeedTheDaemonInstalled(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{{"fleet"}, {"machine", "list"}, {"fleet", "wake", "int-9313"}} {
		var stdout bytes.Buffer
		command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, DaemonSocket: filepath.Join(dir, "absent.sock"), IntentDir: filepath.Join(dir, "intents"),
			LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil }})
		command.SetArgs(args)
		if err := command.Execute(); errorCode(err) != "SW_DAEMON_NOT_INSTALLED" || !strings.Contains(err.Error(), "sw daemon install") {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "intents")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an Intent was persisted for a daemon that is not there: %v", err)
	}
}

// A capability the registry View does not list is unknown-capability before anything is
// persisted or sent.
func TestACapabilityTheRegistryDoesNotListIsUnknown(t *testing.T) {
	f := newFakeForged(t)
	f.capabilities = []string{"inventory.observe.v1", "machine.start.v1"}
	if _, _, err := f.run(t, "fleet", "sleep", "int-9299"); errorCode(err) != "SW_CAPABILITY_UNKNOWN" || !strings.Contains(err.Error(), "unknown-capability") {
		t.Fatalf("a sleep the registry does not list: %v", err)
	}
	if _, err := os.Stat(f.intents); f.sends != 0 || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%d sends, intents %v", f.sends, err)
	}
}

// checkSchema refuses a document that is not the one its digest names, one that does not
// declare an argument, and one whose required member is missing.
func TestTheAdoptedSchemaIsChecked(t *testing.T) {
	f := newFakeForged(t)
	document := contract.SchemaDocument{Digest: f.schema, Schema: f.document}
	arguments := map[string]any{"machine": "apple/int-9313", "instance": "local"}
	if err := checkSchema(document, f.schema, arguments); err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func() error{
		"another digest":     func() error { return checkSchema(document, "sha256:00", arguments) },
		"an undeclared name": func() error { return checkSchema(document, f.schema, map[string]any{"machine": "x", "force": true}) },
		"a missing member":   func() error { return checkSchema(document, f.schema, map[string]any{"instance": "local"}) },
	} {
		if check() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Multi-page evidence View reads advance the daemon cursor on every page because forged
// records an audit Decision per read; daemonClient must reassemble every page without
// failing SW_VIEW_MOVING.
func TestReadEvidenceStringReassemblesMultiPageWithAdvancingCursor(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fev-*")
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

	calls := 0
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		cursor := fmt.Sprintf("dmn_test:1:%d", 100+calls)
		if r.URL.Query().Get("cursor") == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor": cursor,
				"rows": []map[string]any{
					{"selector": "/stdout", "offset": 0, "text": "hello "},
				},
				"omissions": map[string]any{"continuation": "page-2"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor": cursor,
			"rows": []map[string]any{
				{"selector": "/stdout", "offset": 6, "text": "world"},
			},
			"omissions": map[string]any{},
		})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(socket)
	got, err := client.readEvidenceString(context.Background(), "ev_test123", "/stdout")
	if err != nil {
		t.Fatalf("readEvidenceString failed: %v", err)
	}
	if got != "hello world" {
		t.Fatalf("got %q, want %q", got, "hello world")
	}
	if calls != 2 {
		t.Fatalf("expected 2 paged reads without retry, got %d", calls)
	}
}

// schemaIn must filter the registry View by ?capability=<name> (1 page instead of 18)
// and cache the looked-up schema digest across subsequent calls on the same client.
func TestSchemaInFiltersRegistryByCapabilityAndCaches(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fsch-*")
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

	var queries []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		capName := r.URL.Query().Get("capability")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor": "dmn_test:1:6",
			"rows": []map[string]any{
				{"capability": capName, "schema_in": "sha256:deadbeef"},
			},
			"omissions": map[string]any{"rows": 0},
		})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(socket)
	d1, err := client.schemaIn(context.Background(), "machine.exec.v1")
	if err != nil || d1 != "sha256:deadbeef" {
		t.Fatalf("first schemaIn: digest=%q err=%v", d1, err)
	}
	d2, err := client.schemaIn(context.Background(), "machine.exec.v1")
	if err != nil || d2 != "sha256:deadbeef" {
		t.Fatalf("cached schemaIn: digest=%q err=%v", d2, err)
	}
	if len(queries) != 1 || !strings.Contains(queries[0], "capability=machine.exec.v1") {
		t.Fatalf("expected 1 filtered registry call, got %v", queries)
	}
}

func TestOperationHydrateMaxBytesAndFallback(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fhyd-*")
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

	var (
		mu             sync.Mutex
		opQueries      []string
		submitQueries  []string
		lookupQueries  []string
		evidenceReads  int
		oversizeOutput bool
	)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
			mu.Lock()
			submitQueries = append(submitQueries, r.URL.RawQuery)
			mu.Unlock()
			result := map[string]any{"summary": "done", "stdout": "from-submit"}
			_ = json.NewEncoder(w).Encode(contract.Operation{
				ID:         "op_hyd_1",
				Capability: "machine.exec.v1",
				State:      contract.OperationStateSucceeded,
				Result:     &result,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/intents/key_hyd_1":
			mu.Lock()
			lookupQueries = append(lookupQueries, r.URL.RawQuery)
			mu.Unlock()
			result := map[string]any{"summary": "done", "stdout": "from-lookup"}
			_ = json.NewEncoder(w).Encode(contract.Operation{
				ID:         "op_hyd_1",
				Capability: "machine.exec.v1",
				State:      contract.OperationStateSucceeded,
				Result:     &result,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op_hyd_1":
			mu.Lock()
			opQueries = append(opQueries, r.URL.RawQuery)
			oversize := oversizeOutput
			mu.Unlock()

			hydLimit := r.URL.Query().Get("hydrate_max_bytes")
			var result map[string]any
			if hydLimit != "" && !oversize {
				// Server hydrated inline within budget (clears output_artifact).
				result = map[string]any{
					"summary": "done",
					"stdout":  "inline-from-server",
					"status":  0,
				}
			} else {
				// Raw request or payload > hydrate_max_bytes: leave output_artifact pointer.
				result = map[string]any{
					"summary":         "done",
					"output_artifact": "ev_oversize_1",
					"artifacts":       []any{map[string]any{"reference": "ev_oversize_1"}},
				}
			}
			_ = json.NewEncoder(w).Encode(contract.Operation{
				ID:         "op_hyd_1",
				Capability: "machine.exec.v1",
				State:      contract.OperationStateSucceeded,
				Result:     &result,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/views/evidence":
			mu.Lock()
			evidenceReads++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor":   "dmn_test:1:10",
				"coverage": []any{map[string]any{"source": "evidence", "status": "checked", "freshness": "current", "complete": true}},
				"rows": []map[string]any{
					{"selector": "/stdout", "value": "fallback-from-evidence"},
					{"selector": "/status", "value": 0},
				},
				"omissions": map[string]any{"rows": 0},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(socket)

	// (a) Normal !rawResults fetch appends hydrate_max_bytes=4194304 and makes 0 evidence reads.
	op, err := client.operation(context.Background(), "op_hyd_1")
	if err != nil {
		t.Fatalf("operation() failed: %v", err)
	}
	op = client.settled(context.Background(), op)
	if got := (*op.Result)["stdout"]; got != "inline-from-server" {
		t.Fatalf("inline hydrated stdout = %v, want inline-from-server", got)
	}
	if _, hasPtr := (*op.Result)["output_artifact"]; hasPtr {
		t.Fatalf("expected output_artifact absent after server hydration, got %v", *op.Result)
	}
	mu.Lock()
	if len(opQueries) != 1 || opQueries[0] != "hydrate_max_bytes=4194304" {
		t.Fatalf("expected hydrate_max_bytes=4194304 query, got %v", opQueries)
	}
	if evidenceReads != 0 {
		t.Fatalf("expected 0 evidence reads when server hydrated inline, got %d", evidenceReads)
	}
	mu.Unlock()

	// (b) withRawResults() omits hydrate_max_bytes and preserves output_artifact without evidence reads.
	rawOp, err := client.withRawResults().operation(context.Background(), "op_hyd_1")
	if err != nil {
		t.Fatalf("withRawResults().operation() failed: %v", err)
	}
	rawOp = client.withRawResults().settled(context.Background(), rawOp)
	if got := (*rawOp.Result)["output_artifact"]; got != "ev_oversize_1" {
		t.Fatalf("withRawResults() output_artifact = %v, want ev_oversize_1", got)
	}
	mu.Lock()
	if len(opQueries) != 2 || opQueries[1] != "" {
		t.Fatalf("expected empty query on withRawResults(), got %v", opQueries)
	}
	if evidenceReads != 0 {
		t.Fatalf("expected 0 evidence reads for withRawResults(), got %d", evidenceReads)
	}
	// (c) Unhydrated output_artifact (> 4 MiB) falls back to /v1/views/evidence seamlessly.
	oversizeOutput = true
	mu.Unlock()

	fallbackOp, err := client.operation(context.Background(), "op_hyd_1")
	if err != nil {
		t.Fatalf("oversize operation() failed: %v", err)
	}
	fallbackOp = client.settled(context.Background(), fallbackOp)
	if got := (*fallbackOp.Result)["stdout"]; got != "fallback-from-evidence" {
		t.Fatalf("fallback stdout = %v, want fallback-from-evidence", got)
	}
	if _, hasPtr := (*fallbackOp.Result)["output_artifact"]; hasPtr {
		t.Fatalf("expected output_artifact cleared after fallback hydration, got %v", *fallbackOp.Result)
	}
	mu.Lock()
	if len(opQueries) != 3 || opQueries[2] != "hydrate_max_bytes=4194304" {
		t.Fatalf("expected hydrate_max_bytes=4194304 on fallback fetch, got %v", opQueries)
	}
	if evidenceReads != 1 {
		t.Fatalf("expected 1 evidence read on >4MiB fallback, got %d", evidenceReads)
	}
	mu.Unlock()

	// (d) POST /v1/intents and GET /v1/intents/{key} also pass hydrate_max_bytes=4194304 when !rawResults and omit it when rawResults.
	if _, _, err := client.submit(context.Background(), contract.Intent{Key: "key_hyd_1", Capability: "machine.exec.v1"}); err != nil {
		t.Fatalf("submit() failed: %v", err)
	}
	if _, _, err := client.withRawResults().submit(context.Background(), contract.Intent{Key: "key_hyd_1", Capability: "machine.exec.v1"}); err != nil {
		t.Fatalf("withRawResults().submit() failed: %v", err)
	}
	if _, ok, err := client.lookup(context.Background(), "key_hyd_1"); err != nil || !ok {
		t.Fatalf("lookup() failed: ok=%v err=%v", ok, err)
	}
	if _, ok, err := client.withRawResults().lookup(context.Background(), "key_hyd_1"); err != nil || !ok {
		t.Fatalf("withRawResults().lookup() failed: ok=%v err=%v", ok, err)
	}
	mu.Lock()
	if len(submitQueries) != 2 || submitQueries[0] != "hydrate_max_bytes=4194304" || submitQueries[1] != "" {
		t.Fatalf("submit queries = %v, want [hydrate_max_bytes=4194304 \"\"]", submitQueries)
	}
	if len(lookupQueries) != 2 || lookupQueries[0] != "hydrate_max_bytes=4194304" || lookupQueries[1] != "" {
		t.Fatalf("lookup queries = %v, want [hydrate_max_bytes=4194304 \"\"]", lookupQueries)
	}
	mu.Unlock()
}
