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
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type checkedInSchemaEntry struct {
	Name   string `json:"name"`
	Class  string `json:"class"`
	Input  string `json:"input"`
	Output string `json:"output"`
}

type twelveVerbFakeDaemon struct {
	t             *testing.T
	socket        string
	intentsDir    string
	cachePath     string
	authority     string
	server        *http.Server
	listener      net.Listener
	mu            sync.Mutex
	views         map[string][]map[string]any
	viewErrStatus map[string]int
	// viewPage answers a View read whole from its query, when it is set and returns a page. One
	// that holds an error is a refusal.
	viewPage               func(name string, r *http.Request) map[string]any
	operations             []contract.Operation
	submitted              []contract.Intent
	opOutcomes             map[string]contract.Operation
	registryHeaders        []string
	allCtxHeaders          []string
	lastWorkspaceArgs      map[string]any
	registryEntries        []map[string]any
	registryByContext      map[string][]map[string]any
	schemas                map[string]map[string]any
	inputSchemasByCap      map[string]map[string]any
	loadedSchemasByCap     map[string]checkedInSchemaEntry
	evidenceObjects        map[string]map[string]any
	evidenceReads          map[string]int
	opResult               map[string]any
	returnTerminalOnSubmit bool
	intentHook             func(in contract.Intent) (contract.OperationState, map[string]any)
}

func twelveVerbOperationID(submission int) string {
	return fmt.Sprintf("op_01J000000000000000000%04d", submission)
}

func startTwelveVerbFakeDaemon(t *testing.T) *twelveVerbFakeDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "forge-12v-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "forged.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	f := &twelveVerbFakeDaemon{
		t:                 t,
		socket:            socket,
		intentsDir:        filepath.Join(dir, "intents"),
		cachePath:         filepath.Join(dir, "registry.json"),
		authority:         "dmn_01J00000000000000000000012",
		listener:          ln,
		viewErrStatus:     map[string]int{},
		opOutcomes:        map[string]contract.Operation{},
		schemas:           map[string]map[string]any{},
		inputSchemasByCap: map[string]map[string]any{},
		evidenceObjects:   map[string]map[string]any{},
		evidenceReads:     map[string]int{},
		views: map[string][]map[string]any{
			"machines":   {},
			"hosts":      {},
			"ownership":  {},
			"providers":  {},
			"facts":      {},
			"claims":     {},
			"conditions": {},
			"peers":      {},
		},
		opResult: map[string]any{"ok": true},
	}

	// Load REAL checked-in schemas from families/*/tests/schemas.json so schema drift
	// (missing required fields or unknown extra properties) fails tests immediately.
	f.loadCheckedInFamilySchemas(t)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, r *http.Request) {
		f.recordCtx(r)
		f.writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8,
			"view":             "daemon",
			"cursor":           f.authority + ":1:1",
			"arguments":        map[string]any{"daemon": f.authority},
			"coverage":         []any{},
			"rows":             []any{},
			"omissions":        map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
		f.recordCtx(r)
		f.mu.Lock()
		reqCtx := r.Header.Get(contextHTTPHeader)
		f.registryHeaders = append(f.registryHeaders, reqCtx)
		capFilter := r.URL.Query().Get("capability")
		sourceEntries := f.registryEntries
		if f.registryByContext != nil {
			ctxKey := strings.TrimSpace(reqCtx)
			if ctxKey == "" {
				ctxKey = "default"
			}
			if scoped, ok := f.registryByContext[ctxKey]; ok {
				sourceEntries = scoped
			}
		}
		var rows []map[string]any
		for _, entry := range sourceEntries {
			if capFilter == "" || entry["capability"] == capFilter {
				rows = append(rows, entry)
			}
		}
		f.mu.Unlock()
		f.writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8,
			"view":             "registry",
			"cursor":           f.authority + ":1:2",
			"coverage":         []any{},
			"rows":             rows,
			"omissions":        map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.recordCtx(r)
		name := r.PathValue("name")
		if name == "evidence" {
			ref := r.URL.Query().Get("ref")
			f.mu.Lock()
			obj, ok := f.evidenceObjects[ref]
			f.evidenceReads[ref]++
			f.mu.Unlock()
			if !ok {
				f.writeJSON(w, http.StatusNotFound, map[string]any{
					"error": map[string]any{"code": "failed", "reason": "SW_EVIDENCE_UNKNOWN", "message": "unknown evidence ref " + ref},
				})
				return
			}
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			evRows := make([]map[string]any, 0, len(keys))
			for _, k := range keys {
				esc := strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
				evRows = append(evRows, map[string]any{
					"selector": "/" + esc,
					"value":    obj[k],
				})
			}
			f.writeJSON(w, http.StatusOK, map[string]any{
				"contract_version": 8,
				"view":             "evidence",
				"cursor":           f.authority + ":1:3",
				"coverage":         []any{},
				"rows":             evRows,
				"omissions":        map[string]any{"rows": 0},
			})
			return
		}
		if f.viewPage != nil {
			if page := f.viewPage(name, r); page != nil {
				status := http.StatusOK
				if page["error"] != nil {
					status = http.StatusBadRequest
				}
				f.writeJSON(w, status, page)
				return
			}
		}
		f.mu.Lock()
		errStatus := f.viewErrStatus[name]
		rows, ok := f.views[name]
		f.mu.Unlock()
		if errStatus != 0 {
			f.writeJSON(w, errStatus, map[string]any{
				"error": map[string]any{"code": "failed", "reason": "SW_VIEW_UNAVAILABLE", "message": "view error " + name},
			})
			return
		}
		if !ok {
			f.writeJSON(w, http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "failed", "reason": "SW_VIEW_UNKNOWN", "message": "unknown view " + name},
			})
			return
		}
		f.writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8,
			"view":             name,
			"cursor":           f.authority + ":1:3",
			"coverage":         []any{},
			"rows":             rows,
			"omissions":        map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, r *http.Request) {
		d := r.PathValue("digest")
		f.mu.Lock()
		schema, ok := f.schemas[d]
		f.mu.Unlock()
		if !ok {
			f.writeJSON(w, http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "unknown-capability", "reason": "SW_SCHEMA_UNKNOWN", "message": "unknown schema"},
			})
			return
		}
		f.writeJSON(w, http.StatusOK, map[string]any{
			"digest":  d,
			"dialect": "https://json-schema.org/draft/2020-12/schema",
			"schema":  schema,
			"limits":  map[string]any{"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false},
		})
	})
	mux.HandleFunc("GET /v1/operations", func(w http.ResponseWriter, r *http.Request) {
		f.recordCtx(r)
		f.mu.Lock()
		ops := append([]contract.Operation(nil), f.operations...)
		f.mu.Unlock()
		f.writeJSON(w, http.StatusOK, map[string]any{"operations": ops})
	})
	mux.HandleFunc("POST /v1/workspace/search", func(w http.ResponseWriter, r *http.Request) {
		f.recordCtx(r)
		var args map[string]any
		_ = json.NewDecoder(r.Body).Decode(&args)
		f.mu.Lock()
		f.lastWorkspaceArgs = args
		f.mu.Unlock()
		f.writeJSON(w, http.StatusOK, map[string]any{
			"output": map[string]any{"machine": args["machine"], "root": "/workspace", "matches": []any{}, "match_count": 0},
		})
	})
	mux.HandleFunc("POST /v1/intents", func(w http.ResponseWriter, r *http.Request) {
		f.recordCtx(r)
		var in contract.Intent
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		schema, hasSchema := f.inputSchemasByCap[in.Capability]
		f.mu.Unlock()
		if hasSchema {
			if err := validateArgsAgainstStrictSchema(in.Capability, in.Arguments, schema); err != nil {
				f.writeJSON(w, http.StatusBadRequest, map[string]any{
					"error": map[string]any{"code": "refused", "reason": "SW_SCHEMA_VALIDATION_FAILED", "message": err.Error()},
				})
				return
			}
		}
		if in.Capability == capability.ClaimsAssertV1 {
			if err := validateClaimsAssertVocabulary(in.Arguments); err != nil {
				f.writeJSON(w, http.StatusBadRequest, map[string]any{
					"error": map[string]any{"code": "refused", "reason": "SW_CLAIM_TYPE_INVALID", "message": err.Error()},
				})
				return
			}
		}

		f.mu.Lock()
		f.submitted = append(f.submitted, in)
		opID := twelveVerbOperationID(len(f.submitted))
		state := contract.OperationStateSucceeded
		res := f.opResult
		if in.Capability == capability.MachineExecV1 {
			res = map[string]any{"status": 0, "stdout": "", "stderr": ""}
		}
		if f.intentHook != nil {
			state, res = f.intentHook(in)
		}
		if state == contract.OperationStateSucceeded && in.Capability == capability.ClaimsAssertV1 {
			subj, _ := in.Arguments["subject"].(string)
			resourceSeg := strings.Split(subj, "/")[0]
			f.views["claims"] = append(f.views["claims"], map[string]any{
				"current": map[string]any{
					"subject":  subj,
					"resource": resourceSeg,
					"type":     in.Arguments["type"],
					"object":   in.Arguments["object"],
				},
			})
		}
		if state == contract.OperationStateFailed {
			if _, hasErr := res["error"]; !hasErr {
				msg := "operation failed"
				if m, ok := res["message"].(string); ok && m != "" {
					msg = m
				}
				res = map[string]any{"error": map[string]any{"code": "refused", "message": msg}}
			}
		}
		outcome := contract.Operation{
			ID:         opID,
			Capability: in.Capability,
			State:      state,
			Result:     &res,
		}
		f.opOutcomes[opID] = outcome
		immediate := f.returnTerminalOnSubmit
		f.mu.Unlock()
		if immediate {
			f.writeJSON(w, http.StatusOK, outcome)
			return
		}
		f.writeJSON(w, http.StatusAccepted, contract.Operation{
			ID:         opID,
			Capability: in.Capability,
			State:      contract.OperationStateAccepted,
		})
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		f.mu.Lock()
		outcome, ok := f.opOutcomes[id]
		f.mu.Unlock()
		if !ok {
			res := f.opResult
			outcome = contract.Operation{ID: id, State: contract.OperationStateSucceeded, Result: &res}
		}
		f.writeJSON(w, http.StatusOK, outcome)
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		f.mu.Lock()
		state := contract.OperationStateSucceeded
		if outcome, ok := f.opOutcomes[id]; ok {
			state = outcome.State
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("id: c1\nevent: settled\ndata: {\"kind\":\"settled\",\"state\":\"" + string(state) + "\"}\n\n"))
	})

	f.server = &http.Server{Handler: mux}
	go func() { _ = f.server.Serve(ln) }()
	t.Cleanup(func() {
		_ = f.server.Close()
		_ = f.listener.Close()
		_ = os.Remove(f.socket)
	})
	return f
}

func (f *twelveVerbFakeDaemon) loadCheckedInFamilySchemas(t *testing.T) {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed resolving test file path")
	}
	pattern := filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "..", "families", "*", "tests", "schemas.json")
	files, err := filepath.Glob(pattern)
	if err != nil || len(files) == 0 {
		t.Fatalf("failed to load checked-in family schemas.json from %s: files=%v err=%v", pattern, files, err)
	}
	sort.Strings(files)

	loaded := make(map[string]checkedInSchemaEntry)
	for _, file := range files {
		raw, readErr := os.ReadFile(file)
		if readErr != nil {
			t.Fatalf("read %s: %v", file, readErr)
		}
		var entries []checkedInSchemaEntry
		if unmarshalErr := json.Unmarshal(raw, &entries); unmarshalErr != nil {
			t.Fatalf("parse %s: %v", file, unmarshalErr)
		}
		for _, e := range entries {
			loaded[e.Name] = e
		}
	}
	f.loadedSchemasByCap = loaded

	// Default core capabilities registered in the fake daemon (excluding opt-in tickets/git-observe).
	defaultCaps := []string{
		capability.MachineCreateV1,
		capability.MachineStartV1,
		capability.MachineStopV1,
		capability.MachineDeleteV1,
		capability.MachineExecV1,
		capability.MachineServiceEnsureV1,
		capability.MachineServiceStopV1,
		capability.MachineServiceReadyV1,
		capability.OffloadRunV1,
		capability.WorkPlanV1,
		capability.WorkStartV1,
		capability.PlanApplyV1,
	}
	for _, capName := range defaultCaps {
		entry, ok := loaded[capName]
		if !ok {
			t.Fatalf("checked-in schemas.json missing expected capability %s", capName)
		}
		var inSchema map[string]any
		if err := json.Unmarshal([]byte(entry.Input), &inSchema); err != nil {
			t.Fatalf("decode input schema for %s: %v", capName, err)
		}
		f.registerStrictSchema(t, capName, entry.Class, inSchema)
	}

	// Exact strict schemas for work & claims verbs (matching families/work and families/claims Rust structs).
	for capName, spec := range extraStrictSchemas() {
		f.registerStrictSchema(t, capName, spec.class, spec.schema)
	}
}

type strictSchemaSpec struct {
	class  string
	schema map[string]any
}

func extraStrictSchemas() map[string]strictSchemaSpec {
	return map[string]strictSchemaSpec{
		capability.ClaimsAssertV1: {
			class: "idempotent_write",
			schema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []any{"subject", "type", "object"},
				"properties": map[string]any{
					"subject":             map[string]any{"type": "string"},
					"type":                map[string]any{"type": "string"},
					"object":              map[string]any{"type": "object"},
					"resource_generation": map[string]any{"type": "integer"},
					"evidence":            map[string]any{"type": "object"},
					"note":                map[string]any{"type": "string"},
					"arguments":           map[string]any{"type": "object"},
				},
			},
		},
		capability.ClaimsRetractV1: {
			class: "idempotent_write",
			schema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []any{"subject", "type"},
				"properties": map[string]any{
					"subject":             map[string]any{"type": "string"},
					"type":                map[string]any{"type": "string"},
					"object":              map[string]any{"type": "object"},
					"resource_generation": map[string]any{"type": "integer"},
					"note":                map[string]any{"type": "string"},
				},
			},
		},
	}
}

func (f *twelveVerbFakeDaemon) registerStrictSchema(t *testing.T, capName, class string, inSchema map[string]any) {
	t.Helper()
	digest, err := kernel.DigestOf(inSchema)
	if err != nil {
		t.Fatalf("digest schema %s: %v", capName, err)
	}
	f.schemas[string(digest)] = inSchema
	f.inputSchemasByCap[capName] = inSchema
	f.registryEntries = append(f.registryEntries, map[string]any{
		"capability":       capName,
		"summary":          capName,
		"bundle":           "builtin@0.32.0",
		"visibility":       "shared",
		"generation":       map[string]any{"registry": 1},
		"host":             "compiled",
		"effect":           class,
		"schema_in":        string(digest),
		"schema_out":       string(digest),
		"max_result_bytes": 4096,
		"selection":        map[string]any{},
		"prerequisites":    []any{},
		"availability":     map[string]any{"supported": true, "available": true},
	})
}

func (f *twelveVerbFakeDaemon) enableCapability(capName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, already := f.inputSchemasByCap[capName]; already {
		return
	}
	if entry, ok := f.loadedSchemasByCap[capName]; ok {
		var inSchema map[string]any
		if err := json.Unmarshal([]byte(entry.Input), &inSchema); err != nil {
			f.t.Fatalf("decode checked-in schema for %s: %v", capName, err)
		}
		f.registerStrictSchema(f.t, capName, entry.Class, inSchema)
		return
	}
	var schema map[string]any
	switch capName {
	case capability.WorkspaceGitObserveV1:
		// Matches families/workspace/src/git_observer/mod.rs GitObserveInput.
		schema = map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"machine": map[string]any{"type": []any{"string", "null"}},
				"roots": map[string]any{
					"type":  []any{"array", "null"},
					"items": map[string]any{"type": "string"},
				},
			},
		}
	default:
		schema = map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"reference": map[string]any{"type": "string"},
			},
		}
	}
	f.registerStrictSchema(f.t, capName, "repeatable_read", schema)
}

func validateClaimsAssertVocabulary(args map[string]any) error {
	builtInTypes := []string{
		"contains", "checked_out", "tracks", "path", "dirty", "ahead", "behind",
		"implements", "implements.matched", "reviewing", "delivers", "delivers.matched",
		"focuses", "label", workspaceCheckoutClaimType,
	}
	claimType, _ := args["type"].(string)
	if !slices.Contains(builtInTypes, claimType) {
		return fmt.Errorf("unknown claim type %q", claimType)
	}
	if claimType == workspaceCheckoutClaimType {
		obj, ok := args["object"].(map[string]any)
		if !ok || obj["kind"] != "value" {
			return fmt.Errorf("workspace.checkout claim requires ClaimObject kind=value")
		}
		val, ok := obj["value"].(map[string]any)
		if !ok {
			return fmt.Errorf("workspace.checkout claim value must be an object")
		}
		rootVal, _ := val["root"].(string)
		if strings.TrimSpace(rootVal) == "" {
			return fmt.Errorf("workspace.checkout claim requires non-empty string value.root")
		}
		for k, v := range val {
			switch k {
			case "root", "project_root":
				if _, isStr := v.(string); !isStr {
					return fmt.Errorf("workspace.checkout value.%s must be a string", k)
				}
			default:
				return fmt.Errorf("workspace.checkout rejects unknown field %q", k)
			}
		}
	}
	return nil
}

func (f *twelveVerbFakeDaemon) recordCtx(r *http.Request) {
	if h := r.Header.Get(contextHTTPHeader); h != "" {
		f.mu.Lock()
		f.allCtxHeaders = append(f.allCtxHeaders, h)
		f.mu.Unlock()
	}
}

func (f *twelveVerbFakeDaemon) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *twelveVerbFakeDaemon) run(devRunner runner.Runner, args ...string) (string, string, error) {
	return f.runWithDeps(Dependencies{DevRunner: devRunner}, args...)
}

func (f *twelveVerbFakeDaemon) runWithDeps(deps Dependencies, args ...string) (string, string, error) {
	var stdout, stderr bytes.Buffer
	deps.Out = &stdout
	deps.ErrOut = &stderr
	deps.DaemonSocket = f.socket
	deps.IntentDir = f.intentsDir
	if deps.hostDiagCollect == nil {
		deps.hostDiagCollect = func(context.Context) hostDiagFacts { return hostDiagFacts{} }
	}
	cmd := NewRootCommand(deps)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}
