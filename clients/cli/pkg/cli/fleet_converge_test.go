package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
)

type convergeTestDaemon struct {
	t            *testing.T
	socket       string
	intents      string
	authority    string
	schemas      map[string]map[string]any
	schemaDigest map[string]string

	mu        sync.Mutex
	peers     []any
	updates   []any
	machines  []any
	decisions []any
	submitted []contract.Intent
	answers   []struct {
		op     string
		intent contract.Intent
	}
}

func newConvergeTestDaemon(t *testing.T) *convergeTestDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("", "fc7")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	schemas := map[string]map[string]any{
		capability.FleetConvergeV1: {
			"type": "object", "additionalProperties": false,
			"required": []any{"target_version"},
			"properties": map[string]any{
				"target_version":    map[string]any{"type": "string"},
				"channel":           map[string]any{"type": "string"},
				"manifest_digest":   map[string]any{"type": "string"},
				"canary_host":       map[string]any{"type": "string"},
				"gateways":          map[string]any{"type": "array"},
				"hosts":             map[string]any{"type": "array"},
				"bundles":           map[string]any{"type": "array"},
				"sandboxes":         map[string]any{"type": "array"},
				"batch_size":        map[string]any{"type": "integer"},
				"defer_offline":     map[string]any{"type": "boolean"},
				"allow_quarantined": map[string]any{"type": "boolean"},
				"max_retries":       map[string]any{"type": "integer"},
			},
		},
		capability.ReleaseQuarantineV1: {
			"type": "object", "additionalProperties": false,
			"required": []any{"version", "reason"},
			"properties": map[string]any{
				"version":         map[string]any{"type": "string"},
				"manifest_digest": map[string]any{"type": "string"},
				"reason":          map[string]any{"type": "string"},
				"clear":           map[string]any{"type": "boolean"},
			},
		},
		capability.UpdatesDecisionSnoozeV1: {
			"type": "object", "additionalProperties": false,
			"required": []any{"operation"},
			"properties": map[string]any{
				"operation":        map[string]any{"type": "string"},
				"reason":           map[string]any{"type": "string"},
				"duration_seconds": map[string]any{"type": "integer"},
				"until":            map[string]any{"type": "string"},
			},
		},
		capability.KernelOperationAnswerV1: {
			"type": "object", "additionalProperties": false,
			"properties": map[string]any{
				"reply": map[string]any{"type": "string"},
			},
		},
	}
	digests := make(map[string]string, len(schemas))
	for capName, doc := range schemas {
		d, err := kernel.DigestOf(doc)
		if err != nil {
			t.Fatal(err)
		}
		digests[capName] = string(d)
	}

	d := &convergeTestDaemon{
		t:            t,
		socket:       filepath.Join(dir, "sw-api.sock"),
		intents:      filepath.Join(dir, "intents"),
		authority:    "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
		schemas:      schemas,
		schemaDigest: digests,
	}

	server := &http.Server{Handler: d.handler(), ReadHeaderTimeout: time.Second}
	listener, err := net.Listen("unix", d.socket)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return d
}

func (d *convergeTestDaemon) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (d *convergeTestDaemon) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		d.writeJSON(w, http.StatusOK, map[string]any{
			"view": "daemon", "cursor": d.authority + ":1:10",
			"arguments": map[string]string{"daemon": d.authority}, "rows": []any{},
		})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
		wantCap := r.URL.Query().Get("capability")
		var rows []map[string]any
		for capName, dg := range d.schemaDigest {
			if wantCap != "" && capName != wantCap {
				continue
			}
			rows = append(rows, map[string]any{
				"capability": capName, "summary": capName, "bundle": "builtin@0.44.0",
				"instance": "local", "visibility": "shared", "generation": map[string]any{"registry": 1},
				"host": "compiled", "effect": "idempotent_write", "schema_in": dg, "schema_out": dg,
				"max_result_bytes": 4096, "selection": map[string]any{}, "prerequisites": []any{},
				"availability": map[string]any{"supported": true, "available": true},
			})
		}
		d.writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "registry", "cursor": d.authority + ":1:10",
			"coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, r *http.Request) {
		dg := r.PathValue("digest")
		for capName, known := range d.schemaDigest {
			if known == dg {
				d.writeJSON(w, http.StatusOK, map[string]any{
					"digest": dg, "dialect": "https://json-schema.org/draft/2020-12/schema",
					"schema": d.schemas[capName],
					"limits": map[string]any{"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false},
				})
				return
			}
		}
		d.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "failed", "message": "unknown schema"}})
	})
	for _, viewName := range []string{"peers", "updates", "machines", "decisions"} {
		name := viewName
		mux.HandleFunc("GET /v1/views/"+name, func(w http.ResponseWriter, _ *http.Request) {
			d.mu.Lock()
			var rows []any
			switch name {
			case "peers":
				rows = d.peers
			case "updates":
				rows = d.updates
			case "machines":
				rows = d.machines
			case "decisions":
				rows = d.decisions
			}
			d.mu.Unlock()
			if rows == nil {
				rows = []any{}
			}
			d.writeJSON(w, http.StatusOK, map[string]any{
				"contract_version": 8, "view": name, "cursor": d.authority + ":1:10",
				"coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0},
			})
		})
	}
	mux.HandleFunc("GET /v1/intents/{key}", func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, in := range d.submitted {
			if in.Key == key {
				args := in.Arguments
				d.writeJSON(w, http.StatusOK, contract.Operation{
					ID: "op_01JBQ8M7A4C6E8G0J274N6Q8S1", Capability: in.Capability,
					State: contract.OperationStateSucceeded, Effect: contract.EffectClassIdempotentWrite,
					Authority: contract.Authority{Daemon: d.authority, Epoch: 1},
					Intent:    contract.IntentRef{Key: in.Key}, Arguments: &args,
					AcceptedAt: time.Date(2026, 11, 27, 1, 0, 0, 0, time.UTC), Cursor: d.authority + ":1:11", RestartLimit: 5,
				})
				return
			}
		}
		d.writeJSON(w, http.StatusNotFound, map[string]any{
			"contract_version": 8,
			"error":            map[string]any{"code": contract.ErrorCodeFailed, "reason": "SW_INTENT_UNKNOWN", "message": "no Operation for key"},
		})
	})
	mux.HandleFunc("POST /v1/intents", func(w http.ResponseWriter, r *http.Request) {
		var in contract.Intent
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			d.t.Errorf("decode intent: %v", err)
			return
		}
		d.mu.Lock()
		d.submitted = append(d.submitted, in)
		opID := "op_01JBQ8M7A4C6E8G0J274N6Q8S1"
		d.mu.Unlock()
		args := in.Arguments
		d.writeJSON(w, http.StatusAccepted, contract.Operation{
			ID: opID, Capability: in.Capability, State: contract.OperationStateSucceeded,
			Effect: contract.EffectClassIdempotentWrite, Authority: contract.Authority{Daemon: d.authority, Epoch: 1},
			Intent: contract.IntentRef{Key: in.Key}, Arguments: &args,
			AcceptedAt: time.Date(2026, 11, 27, 1, 0, 0, 0, time.UTC), Cursor: d.authority + ":1:11", RestartLimit: 5,
		})
	})
	mux.HandleFunc("POST /v1/operations/{id}/intents", func(w http.ResponseWriter, r *http.Request) {
		var in contract.Intent
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			d.t.Errorf("decode op intent: %v", err)
			return
		}
		opID := r.PathValue("id")
		d.mu.Lock()
		d.answers = append(d.answers, struct {
			op     string
			intent contract.Intent
		}{op: opID, intent: in})
		d.mu.Unlock()
		args := in.Arguments
		d.writeJSON(w, http.StatusAccepted, contract.Operation{
			ID: opID, Capability: capability.FleetConvergeV1, State: contract.OperationStateSucceeded,
			Effect: contract.EffectClassIdempotentWrite, Authority: contract.Authority{Daemon: d.authority, Epoch: 1},
			Intent: contract.IntentRef{Key: in.Key}, Arguments: &args,
			AcceptedAt: time.Date(2026, 11, 27, 1, 0, 0, 0, time.UTC), Cursor: d.authority + ":1:12", RestartLimit: 5,
		})
	})
	return mux
}

func (d *convergeTestDaemon) run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		Out:          &stdout,
		ErrOut:       &stderr,
		DaemonSocket: d.socket,
		IntentDir:    d.intents,
		LoadConfig:   func(config.Options) (config.Config, error) { return config.Config{}, nil },
	})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func TestFleetConvergeValidationAndIntentPayloads(t *testing.T) {
	d := newConvergeTestDaemon(t)

	for _, bad := range [][]string{
		{"fleet", "converge"},
		{"fleet", "converge", "--version", "v0.45.0", "--channel", "nightly"},
		{"fleet", "converge", "--version", "v0.45.0", "--batch-size", "0"},
		{"fleet", "converge", "--version", "v0.45.0", "--batch-size", "101"},
		{"fleet", "converge", "--version", "v0.45.0", "--signature", "   "},
		{"fleet", "quarantine", "v0.45.0"},
		{"fleet", "snooze", "bad_id"},
		{"fleet", "snooze", "op_01JBQ8M7A4C6E8G0J274N6Q8S1", "--for", "0s"},
		{"fleet", "snooze", "op_01JBQ8M7A4C6E8G0J274N6Q8S1", "--for", "200h"},
	} {
		if _, _, err := d.run(t, bad...); err == nil {
			t.Fatalf("expected flag validation error for %v", bad)
		}
	}

	// Dry-run checks quarantine without submitting any intent.
	d.mu.Lock()
	d.updates = []any{
		map[string]any{"key": "quarantine:v0.44.9", "kind": "quarantine", "version": "v0.44.9", "quarantined": true, "reason": "bad kernel"},
	}
	d.mu.Unlock()
	if _, _, err := d.run(t, "fleet", "converge", "--version", "v0.44.9", "--dry-run"); errorCode(err) != "SW_RELEASE_QUARANTINED" {
		t.Fatalf("expected SW_RELEASE_QUARANTINED, got %v", err)
	}
	stdout, _, err := d.run(t, "fleet", "converge", "--version", "v0.44.9", "--allow-quarantined", "--signature", "ssh-ed25519-ok", "--dry-run", "-o", "json")
	if err != nil {
		t.Fatalf("dry-run --allow-quarantined failed: %v", err)
	}
	var dryPlan map[string]any
	if err := json.Unmarshal([]byte(stdout), &dryPlan); err != nil || dryPlan["dry_run"] != true || dryPlan["capability"] != capability.FleetConvergeV1 {
		t.Fatalf("unexpected dry-run JSON: %v (%s)", err, stdout)
	}
	if len(d.submitted) != 0 {
		t.Fatalf("dry-run submitted intents: %+v", d.submitted)
	}

	// Live convergence submission uses capability.FleetConvergeV1 and schema-compliant args.
	digest := "sha256:" + strings.Repeat("a", 64)
	stdout, _, err = d.run(t, "fleet", "converge",
		"--version", "v0.45.0", "--channel", "canary", "--manifest", digest,
		"--canary-host", "srv-1", "--batch-size", "3", "--defer-offline",
		"--allow-quarantined", "--key", "conv-key-1", "--no-wait", "-o", "json")
	if err != nil {
		t.Fatalf("converge submit failed: %v\n%s", err, stdout)
	}
	if len(d.submitted) != 1 {
		t.Fatalf("expected 1 submitted intent, got %d", len(d.submitted))
	}
	in := d.submitted[0]
	if in.Capability != capability.FleetConvergeV1 || in.Key != "conv-key-1" ||
		in.Arguments["target_version"] != "v0.45.0" || in.Arguments["channel"] != "canary" ||
		in.Arguments["manifest_digest"] != digest || in.Arguments["canary_host"] != "srv-1" ||
		in.Arguments["defer_offline"] != true || in.Arguments["allow_quarantined"] != true {
		t.Fatalf("unexpected converge intent: %+v", in)
	}
	if _, hasSig := in.Arguments["signature"]; hasSig {
		t.Fatalf("signature must not be sent inside fleet.converge.v1 arguments: %+v", in.Arguments)
	}

	// Quarantine & lift submissions use capability.ReleaseQuarantineV1.
	if _, _, err := d.run(t, "fleet", "quarantine", "v0.44.9", "--digest", digest, "--reason", "wave 1 fail", "--key", "q-1", "--no-wait"); err != nil {
		t.Fatalf("quarantine failed: %v", err)
	}
	if _, _, err := d.run(t, "fleet", "quarantine", "v0.44.9", "--lift", "--key", "q-2", "--no-wait"); err != nil {
		t.Fatalf("quarantine --lift failed: %v", err)
	}
	if len(d.submitted) != 3 {
		t.Fatalf("expected 3 intents, got %d", len(d.submitted))
	}
	q1, q2 := d.submitted[1], d.submitted[2]
	if q1.Capability != capability.ReleaseQuarantineV1 || q1.Arguments["clear"] != false || q1.Arguments["manifest_digest"] != digest {
		t.Fatalf("unexpected quarantine intent: %+v", q1)
	}
	if q2.Capability != capability.ReleaseQuarantineV1 || q2.Arguments["clear"] != true || q2.Arguments["reason"] != "quarantine lifted" {
		t.Fatalf("unexpected lift intent: %+v", q2)
	}
}

func TestFleetConvergeTreeDecisionsApproveAndSnooze(t *testing.T) {
	d := newConvergeTestDaemon(t)
	future := time.Now().Add(1 * time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339)

	d.mu.Lock()
	d.peers = []any{
		map[string]any{
			"daemon": d.authority, "epoch": 2, "node": "n_srv", "display_name": "Control Server",
			"enrolled_at": "2026-11-27T00:00:00Z", "roles": []string{"authority", "catalogue"}, "self": true,
			"node_role":     "server",
			"release":       map[string]any{"version": "v0.44.0", "channel": "canary"},
			"contexts":      []string{"default", "cloud"},
			"bundles":       []any{map[string]any{"name": "hetzner", "version": "1.2.0"}},
			"update_status": map[string]any{"state": "up_to_date"},
		},
	}
	d.machines = []any{
		map[string]any{
			"key": "res_1", "owner": d.authority,
			"current": map[string]any{
				"host": "srv-1", "machine": "firecracker/int-1001", "observed": "running",
				"guestd_version": "0.43.0", "guest_update_available": true,
				"fleet": map[string]any{"name": "int-1001", "provider": "firecracker", "state": "running"},
			},
		},
	}
	d.updates = []any{
		map[string]any{"key": "client:mac-1", "kind": "client", "client_id": "mac-1", "client_kind": "mac-app", "version": "0.44.0", "platform": "darwin-arm64", "update_driver": "sparkle", "compatible": true, "reload_requested": true},
		map[string]any{"key": "quarantine:v0.44.1", "kind": "quarantine", "version": "v0.44.1", "quarantined": true, "reason": "toxic"},
		map[string]any{"key": "snooze:op_snoozed", "kind": "snooze", "operation": "op_snoozed", "until": future, "snoozed_at": past, "reason": "defer 1h"},
		map[string]any{"key": "snooze:op_expired", "kind": "snooze", "operation": "op_expired", "until": past, "snoozed_at": past, "reason": "old snooze"},
	}
	d.decisions = []any{
		map[string]any{"operation": "op_snoozed", "tree_root": "op_snoozed", "action": capability.FleetConvergeV1, "summary": "snoozed converge", "answer_key": "attempt-1", "replies": []string{"once", "reject"}},
		map[string]any{"operation": "op_expired", "tree_root": "op_expired", "action": capability.HostUpgradeV1, "summary": "expired snooze host upgrade", "answer_key": "attempt-2", "replies": []string{"once", "always", "reject"}},
	}
	d.mu.Unlock()

	// --tree JSON and table output.
	stdout, _, err := d.run(t, "fleet", "converge", "--tree", "-o", "json")
	if err != nil {
		t.Fatalf("--tree -o json failed: %v", err)
	}
	var tree fleetConvergenceTree
	if err := json.Unmarshal([]byte(stdout), &tree); err != nil {
		t.Fatalf("decode tree: %v\n%s", err, stdout)
	}
	if len(tree.Peers) != 1 || len(tree.Sandboxes) != 1 || len(tree.Clients) != 1 ||
		len(tree.Quarantines) != 1 || len(tree.Snoozes) != 1 || len(tree.Decisions) != 1 ||
		tree.SnoozedDecisionCount != 1 || tree.Decisions[0].Operation != "op_expired" {
		t.Fatalf("unexpected tree: %+v", tree)
	}
	if tree.Sandboxes[0].GuestdVersion == nil || *tree.Sandboxes[0].GuestdVersion != "0.43.0" ||
		tree.Sandboxes[0].GuestUpdateAvailable == nil || !*tree.Sandboxes[0].GuestUpdateAvailable {
		t.Fatalf("unexpected sandbox guestd fields: %+v", tree.Sandboxes[0])
	}

	tableOut, _, err := d.run(t, "fleet", "converge", "--tree")
	if err != nil {
		t.Fatalf("--tree table failed: %v", err)
	}
	for _, want := range []string{"Control Server", "server", "v0.44.0", "canary", "hetzner@1.2.0", "int-1001", "0.43.0", "mac-1", "v0.44.1", "op_snoozed", "Pending Decisions: 1 (snoozed: 1)"} {
		if !strings.Contains(tableOut, want) {
			t.Fatalf("missing %q in tree table:\n%s", want, tableOut)
		}
	}

	// forge fleet decisions excludes active snoozes and keeps expired snooze decisions.
	decJSON, _, err := d.run(t, "fleet", "decisions", "-o", "json")
	if err != nil {
		t.Fatalf("fleet decisions failed: %v", err)
	}
	var decPayload struct {
		Decisions            []decisionRow `json:"decisions"`
		SnoozedDecisionCount int           `json:"snoozed_decision_count"`
	}
	if err := json.Unmarshal([]byte(decJSON), &decPayload); err != nil || len(decPayload.Decisions) != 1 ||
		decPayload.Decisions[0].Operation != "op_expired" || decPayload.SnoozedDecisionCount != 1 {
		t.Fatalf("unexpected decisions output: %v\n%s", err, decJSON)
	}
	decTable, _, err := d.run(t, "fleet", "decisions")
	if err != nil || !strings.Contains(decTable, "op_expired") || strings.Contains(decTable, "op_snoozed") {
		t.Fatalf("unexpected decisions table: %v\n%s", err, decTable)
	}

	// forge fleet approve resolves attempt-2 from decisions View and submits KernelOperationAnswerV1.
	if _, _, err := d.run(t, "fleet", "approve", "op_missing"); errorCode(err) != "SW_DECISION_NONE" {
		t.Fatalf("expected SW_DECISION_NONE, got %v", err)
	}
	if _, _, err := d.run(t, "fleet", "approve", "op_expired", "--always", "--no-wait", "-o", "json"); err != nil {
		t.Fatalf("approve --always failed: %v", err)
	}
	if len(d.answers) != 1 || d.answers[0].op != "op_expired" ||
		d.answers[0].intent.Capability != capability.KernelOperationAnswerV1 ||
		d.answers[0].intent.Key != "attempt-2" || d.answers[0].intent.Arguments["reply"] != "always" {
		t.Fatalf("unexpected approve intent: %+v", d.answers)
	}

	// forge fleet snooze submits UpdatesDecisionSnoozeV1 with duration_seconds and reason.
	if _, _, err := d.run(t, "fleet", "snooze", "op_expired", "--for", "30m", "--reason", "after deploy", "--key", "snz-1", "--no-wait", "-o", "json"); err != nil {
		t.Fatalf("snooze failed: %v", err)
	}
	if !slices.ContainsFunc(d.submitted, func(in contract.Intent) bool {
		return in.Capability == capability.UpdatesDecisionSnoozeV1 &&
			in.Key == "snz-1" &&
			in.Arguments["operation"] == "op_expired" &&
			in.Arguments["duration_seconds"] == float64(1800) &&
			in.Arguments["reason"] == "after deploy"
	}) {
		t.Fatalf("expected snooze intent in %+v", d.submitted)
	}
	_ = output.JSON
}
