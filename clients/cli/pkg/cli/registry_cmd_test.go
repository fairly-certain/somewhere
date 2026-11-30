package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

type registryFakeDaemon struct {
	t           *testing.T
	socket      string
	intentsDir  string
	cachePath   string
	authority   string
	cursor      string
	server      *http.Server
	listener    net.Listener
	mu          sync.Mutex
	entries     []map[string]any
	schemas     map[string]map[string]any
	views       map[string][]map[string]any
	submitted   []contract.Intent
	result      map[string]any
	waitAsk     *contract.Interaction
	schemaCalls int
}

func startRegistryFakeDaemon(t *testing.T) *registryFakeDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "forge-reg-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "forged.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	f := &registryFakeDaemon{
		t:          t,
		socket:     socket,
		intentsDir: filepath.Join(dir, "intents"),
		cachePath:  filepath.Join(dir, "registry-cache.json"),
		authority:  "dmn_01J00000000000000000000001",
		cursor:     "dmn_01J00000000000000000000001:1:1",
		listener:   ln,
		schemas:    map[string]map[string]any{},
		views:      map[string][]map[string]any{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		f.writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8,
			"view":             "daemon",
			"cursor":           f.cursor,
			"arguments":        map[string]any{"daemon": f.authority},
			"coverage":         []any{},
			"rows":             []any{},
			"omissions":        map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		entries := append([]map[string]any(nil), f.entries...)
		cursor := f.cursor
		f.mu.Unlock()
		f.writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8,
			"view":             "registry",
			"cursor":           cursor,
			"coverage":         []any{},
			"rows":             entries,
			"omissions":        map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/views/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f.mu.Lock()
		rows, ok := f.views[name]
		cursor := f.cursor
		f.mu.Unlock()
		if !ok {
			f.writeJSON(w, http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "failed", "reason": "SW_VIEW_UNKNOWN", "message": "unknown view " + name},
			})
			return
		}
		f.writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8,
			"view":             name,
			"cursor":           cursor,
			"coverage":         []any{},
			"rows":             rows,
			"omissions":        map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, r *http.Request) {
		digest := r.PathValue("digest")
		f.mu.Lock()
		f.schemaCalls++
		schema, ok := f.schemas[digest]
		f.mu.Unlock()
		if !ok {
			f.writeJSON(w, http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "unknown-capability", "reason": "SW_SCHEMA_UNKNOWN", "message": "no such schema"},
			})
			return
		}
		f.writeJSON(w, http.StatusOK, map[string]any{
			"digest":  digest,
			"dialect": "https://json-schema.org/draft/2020-12/schema",
			"schema":  schema,
			"limits":  map[string]any{"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false},
		})
	})
	mux.HandleFunc("POST /v1/intents", func(w http.ResponseWriter, r *http.Request) {
		var in contract.Intent
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("decode intent: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.submitted = append(f.submitted, in)
		state := contract.OperationStateAccepted
		if f.waitAsk != nil {
			state = contract.OperationStateWaiting
		}
		f.mu.Unlock()
		f.writeJSON(w, http.StatusAccepted, contract.Operation{
			ID:         "op_01J00000000000000000000001",
			Capability: in.Capability,
			State:      state,
		})
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		res := f.result
		waitAsk := f.waitAsk
		capName := ""
		if len(f.submitted) > 0 {
			capName = f.submitted[len(f.submitted)-1].Capability
		}
		f.mu.Unlock()
		if waitAsk != nil {
			f.writeJSON(w, http.StatusOK, contract.Operation{
				ID:         r.PathValue("id"),
				Capability: capName,
				State:      contract.OperationStateWaiting,
			})
			return
		}
		f.writeJSON(w, http.StatusOK, contract.Operation{
			ID:         r.PathValue("id"),
			Capability: capName,
			State:      contract.OperationStateSucceeded,
			Result:     &res,
		})
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		waitAsk := f.waitAsk
		f.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if waitAsk != nil {
			payload, _ := json.Marshal(map[string]any{
				"kind":        "admitted",
				"intent":      "wait",
				"interaction": waitAsk,
			})
			_, _ = w.Write([]byte("id: c1\nevent: admitted\ndata: " + string(payload) + "\n\n"))
			return
		}
		_, _ = w.Write([]byte("id: c1\nevent: admitted\ndata: {\"kind\":\"admitted\"}\n\n"))
		_, _ = w.Write([]byte("id: c2\nevent: settled\ndata: {\"kind\":\"settled\",\"state\":\"succeeded\"}\n\n"))
	})

	f.server = &http.Server{Handler: mux} // #nosec G112 -- local Unix socket test fake.
	go func() { _ = f.server.Serve(ln) }()
	t.Cleanup(f.stop)
	return f
}

func (f *registryFakeDaemon) stop() {
	_ = f.server.Close()
	_ = f.listener.Close()
	_ = os.Remove(f.socket)
}

func (f *registryFakeDaemon) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *registryFakeDaemon) registerSchema(schema map[string]any) string {
	f.t.Helper()
	digest, err := kernel.DigestOf(schema)
	if err != nil {
		f.t.Fatalf("digest schema: %v", err)
	}
	f.mu.Lock()
	f.schemas[string(digest)] = schema
	f.mu.Unlock()
	return string(digest)
}

func (f *registryFakeDaemon) addCapability(capability, summary, schemaDigest string, hint *contract.CliHint) {
	row := map[string]any{
		"capability":       capability,
		"summary":          summary,
		"bundle":           "builtin@0.32.0",
		"instance":         "local",
		"visibility":       "shared",
		"generation":       map[string]any{"registry": 1},
		"host":             "compiled",
		"effect":           "idempotent_write",
		"schema_in":        schemaDigest,
		"schema_out":       schemaDigest,
		"max_result_bytes": 4096,
		"selection":        map[string]any{},
		"prerequisites":    []any{},
		"availability":     map[string]any{"supported": true, "available": true},
	}
	if hint != nil {
		row["cli"] = hint
	}
	f.mu.Lock()
	f.entries = append(f.entries, row)
	f.mu.Unlock()
}

func (f *registryFakeDaemon) run(args ...string) (stdout, stderr string, err error) {
	var outBuf, errBuf bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		Out:               &outBuf,
		ErrOut:            &errBuf,
		DaemonSocket:      f.socket,
		IntentDir:         f.intentsDir,
		MountRegistry:     true,
		RegistryCachePath: f.cachePath,
	})
	cmd.SetArgs(args)
	err = cmd.Execute()
	return outBuf.String(), errBuf.String(), err
}

func TestDynamicRegistryCommandUnknownCapabilityAndHighestVersion(t *testing.T) {
	fake := startRegistryFakeDaemon(t)
	schemaDigest := fake.registerSchema(map[string]any{
		"type":     "object",
		"required": []any{"target"},
		"properties": map[string]any{
			"target":   map[string]any{"type": "string", "description": "Target service"},
			"replicas": map[string]any{"type": "integer", "description": "Replica count"},
			"dry_run":  map[string]any{"type": "boolean", "description": "Preview only"},
			"env":      map[string]any{"type": "string", "enum": []any{"qa", "prod"}},
			"tags":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"meta":     map[string]any{"type": "object", "description": "Extra metadata"},
		},
	})
	path := []string{"widget", "ship"}
	positional := []string{"target"}
	columns := []string{"id", "status"}
	fake.addCapability("widget.deploy.v1", "Legacy widget deploy", schemaDigest, &contract.CliHint{
		Path: &path, Positional: &positional,
	})
	fake.addCapability("widget.deploy.v2", "Ship a widget to an environment", schemaDigest, &contract.CliHint{
		Path: &path, Positional: &positional, Columns: &columns,
	})
	fake.addCapability("kernel.custom.ping.v1", "Ping a custom kernel verb", fake.registerSchema(map[string]any{
		"type":       "object",
		"properties": map[string]any{},
	}), nil)
	// Existing static command paths must keep precedence over generated commands.
	staticPath := []string{"fleet", "wake"}
	fake.addCapability("fleet.wake.v1", "Generated duplicate that must not overwrite static fleet wake", schemaDigest, &contract.CliHint{
		Path: &staticPath,
	})
	fake.result = map[string]any{
		"rows": []any{
			map[string]any{"id": "w-1", "status": "live"},
		},
	}

	// Help shows CliHint path, positional argument, typed flags, enum values, and v2 capability.
	helpOut, _, err := fake.run("widget", "ship", "--help")
	if err != nil {
		t.Fatalf("widget ship --help: %v", err)
	}
	for _, want := range []string{"ship <target>", "--replicas", "--dry-run", "--env", "allowed: qa, prod", "--tags", "--meta-json", "widget.deploy.v2"} {
		if !strings.Contains(helpOut, want) {
			t.Fatalf("--help missing %q:\n%s", want, helpOut)
		}
	}

	// Default path without CliHint drops leading kernel. and trailing .v1.
	pingHelp, _, err := fake.run("custom", "ping", "--help")
	if err != nil {
		t.Fatalf("custom ping --help: %v", err)
	}
	if !strings.Contains(pingHelp, "kernel.custom.ping.v1") {
		t.Fatalf("custom ping --help missing capability:\n%s", pingHelp)
	}
	fleetWakeHelp, _, err := fake.run("fleet", "wake", "--help")
	if err != nil {
		t.Fatalf("fleet wake --help: %v", err)
	}
	if strings.Contains(fleetWakeHelp, "Generated duplicate") {
		t.Fatalf("dynamic command overwrote static fleet wake:\n%s", fleetWakeHelp)
	}

	// Execute unknown capability end-to-end with positional + typed flags + table columns.
	out, _, err := fake.run(
		"widget", "ship", "web-1",
		"--replicas", "3",
		"--dry-run",
		"--env", "qa",
		"--tags", "alpha",
		"--tags", "beta",
		"--meta-json", `{"owner":"team"}`,
	)
	if err != nil {
		t.Fatalf("widget ship failed: %v", err)
	}
	if !strings.Contains(out, "ID") || !strings.Contains(out, "STATUS") || !strings.Contains(out, "w-1") || !strings.Contains(out, "live") {
		t.Fatalf("unexpected table output:\n%s", out)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.submitted) != 1 {
		t.Fatalf("submitted %d intents, want 1", len(fake.submitted))
	}
	got := fake.submitted[0]
	if got.Capability != "widget.deploy.v2" {
		t.Fatalf("capability = %q, want widget.deploy.v2", got.Capability)
	}
	if got.Arguments["target"] != "web-1" || got.Arguments["replicas"] != float64(3) || got.Arguments["dry_run"] != true || got.Arguments["env"] != "qa" {
		t.Fatalf("unexpected arguments: %#v", got.Arguments)
	}
	tags, _ := got.Arguments["tags"].([]any)
	if len(tags) != 2 || tags[0] != "alpha" || tags[1] != "beta" {
		t.Fatalf("unexpected tags: %#v", got.Arguments["tags"])
	}
	meta, _ := got.Arguments["meta"].(map[string]any)
	if meta["owner"] != "team" {
		t.Fatalf("unexpected meta: %#v", got.Arguments["meta"])
	}
}

func TestDynamicRegistryCacheWorksOfflineAndReusesSchemas(t *testing.T) {
	fake := startRegistryFakeDaemon(t)
	schemaDigest := fake.registerSchema(map[string]any{
		"type": "object",
		"properties": map[string]any{
			"name": map[string]any{"type": "string"},
		},
	})
	fake.addCapability("alpha.echo.v1", "Echo a message", schemaDigest, nil)

	// First run populates the on-disk registry & schema cache.
	if _, _, err := fake.run("alpha", "echo", "--help"); err != nil {
		t.Fatalf("first help: %v", err)
	}
	firstCalls := fake.schemaCalls
	if firstCalls != 1 {
		t.Fatalf("schemaCalls after first run = %d, want 1", firstCalls)
	}

	// Second run with the same cursor reuses the cached schema with zero schema fetches.
	if _, _, err := fake.run("alpha", "echo", "--help"); err != nil {
		t.Fatalf("second help: %v", err)
	}
	if fake.schemaCalls != firstCalls {
		t.Fatalf("schemaCalls after cached run = %d, want %d", fake.schemaCalls, firstCalls)
	}

	// Stopping the daemon still serves --help from the on-disk cache.
	fake.stop()
	out, _, err := fake.run("alpha", "echo", "--help")
	if err != nil {
		t.Fatalf("offline help: %v", err)
	}
	if !strings.Contains(out, "--name") || !strings.Contains(out, "alpha.echo.v1") {
		t.Fatalf("offline help missing cached schema flag:\n%s", out)
	}
}

func TestDynamicRegistryInputFileNoWaitJSONLAndNonInteractiveAsk(t *testing.T) {
	fake := startRegistryFakeDaemon(t)
	schemaDigest := fake.registerSchema(map[string]any{
		"type":     "object",
		"required": []any{"name"},
		"properties": map[string]any{
			"name":  map[string]any{"type": "string"},
			"count": map[string]any{"type": "integer"},
		},
	})
	fake.addCapability("demo.task.v1", "Run a demo task", schemaDigest, nil)
	fake.result = map[string]any{"summary": "Task complete."}

	inputFile := filepath.Join(t.TempDir(), "payload.json")
	if err := os.WriteFile(inputFile, []byte(`{"name":"from-file","count":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// --input @file merged with explicit --count override, plus --no-wait -o json.
	out, _, err := fake.run("demo", "task", "--input", "@"+inputFile, "--count", "7", "--no-wait", "-o", "json")
	if err != nil {
		t.Fatalf("demo task --no-wait: %v", err)
	}
	if !strings.Contains(out, `"op_01J00000000000000000000001"`) {
		t.Fatalf("expected operation JSON, got:\n%s", out)
	}
	if got := fake.submitted[0].Arguments; got["name"] != "from-file" || got["count"] != float64(7) {
		t.Fatalf("merged args = %#v", got)
	}

	// -o jsonl streams journal entries one per line.
	jsonlOut, _, err := fake.run("demo", "task", "--name", "streamed", "-o", "jsonl")
	if err != nil {
		t.Fatalf("demo task -o jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(jsonlOut), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], `"settled"`) {
		t.Fatalf("unexpected jsonl stream:\n%s", jsonlOut)
	}

	// Non-interactive Interaction ask returns exit code 4 naming forge operation answer.
	prevOpen := openTerminal
	openTerminal = func() (io.ReadCloser, bool) { return nil, false }
	t.Cleanup(func() { openTerminal = prevOpen })

	fake.mu.Lock()
	fake.waitAsk = &contract.Interaction{
		Attempt: "att-1",
		Kind:    contract.InteractionKindCodeEntry,
		Purpose: "Enter VPN code",
	}
	fake.mu.Unlock()

	_, _, err = fake.run("demo", "task", "--name", "needs-code")
	if err == nil {
		t.Fatal("expected non-interactive interaction error")
	}
	if code := clierror.ExitCode(err); code != 4 {
		t.Fatalf("exit code = %d, want 4 (%v)", code, err)
	}
	if !strings.Contains(err.Error(), "sw operation answer") {
		t.Fatalf("error should name forge operation answer: %v", err)
	}
}

func TestForgeViewCommandRendersTableAndJSON(t *testing.T) {
	fake := startRegistryFakeDaemon(t)
	fake.views["mirrors"] = []map[string]any{
		{"key": "services/api", "current": map[string]any{"path": "services/api", "state": "current", "head": "abc123"}},
	}

	tableOut, _, err := fake.run("view", "mirrors", "--columns", "path,state")
	if err != nil {
		t.Fatalf("view mirrors table: %v", err)
	}
	if !strings.Contains(tableOut, "PATH") || !strings.Contains(tableOut, "STATE") || !strings.Contains(tableOut, "services/api") {
		t.Fatalf("unexpected view table:\n%s", tableOut)
	}

	jsonOut, _, err := fake.run("view", "mirrors", "-o", "json")
	if err != nil {
		t.Fatalf("view mirrors json: %v", err)
	}
	if !strings.Contains(jsonOut, `"mirrors"`) || !strings.Contains(jsonOut, `"abc123"`) {
		t.Fatalf("unexpected view json:\n%s", jsonOut)
	}
}

func TestHostMirrorStatusAndHostResourcesReadDaemonViews(t *testing.T) {
	fake := startRegistryFakeDaemon(t)
	fake.views["mirrors"] = []map[string]any{
		{
			"key": "services/api",
			"current": map[string]any{
				"path":           "services/api",
				"gitlab_path":    "development/services/api",
				"state":          "current",
				"default_branch": "master",
				"head":           "abcdef0123456789",
			},
		},
	}
	fake.views["hosts"] = []map[string]any{
		{
			"key":    "local",
			"source": "firecracker",
			"current": map[string]any{
				"instance": "firecracker",
				"host": map[string]any{
					"name":    "dev-host",
					"backend": "firecracker",
					"resources": map[string]any{
						"total_mib":     32768,
						"available_mib": 12000,
					},
				},
			},
		},
	}

	mirrorOut, _, err := fake.run("host", "mirror", "status")
	if err != nil {
		t.Fatalf("host mirror status: %v", err)
	}
	if !strings.Contains(mirrorOut, "current") || !strings.Contains(mirrorOut, "services/api") || !strings.Contains(mirrorOut, "abcdef012345") {
		t.Fatalf("unexpected mirror status:\n%s", mirrorOut)
	}

	resOut, _, err := fake.run("host", "resources", "-o", "json")
	if err != nil {
		t.Fatalf("host resources: %v", err)
	}
	if !strings.Contains(resOut, `"total_mib": 32768`) || !strings.Contains(resOut, `"available_mib": 12000`) {
		t.Fatalf("unexpected host resources:\n%s", resOut)
	}
}

func TestLoadRegistryCacheUsesFastCursorProbeWhenWarm(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "freg-*")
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

	var mu sync.Mutex
	cursor := "dmn_test:1:6"
	var requests []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.URL.RequestURI())
		cur := cursor
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		row := map[string]any{
			"capability": "demo.ping.v1",
			"summary":    "Ping demo",
		}
		if r.URL.Query().Get("rows") == "1" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cursor":    cur,
				"rows":      []any{row},
				"omissions": map[string]any{"rows": 150, "continuation": cur + "+1"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor":    cur,
			"rows":      []any{row},
			"omissions": map[string]any{"rows": 0},
		})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	cachePath := filepath.Join(dir, "registry.json")
	root := NewRootCommand(Dependencies{DaemonSocket: socket})

	// Cold cache: fetches full registry (no rows=1 probe needed when empty) and saves cache.
	got := loadRegistryCache(t.Context(), root, socket, cachePath)
	if got.Cursor != "dmn_test:1:6" || len(got.Entries) != 1 {
		t.Fatalf("cold load got=%+v", got)
	}
	mu.Lock()
	requests = nil
	mu.Unlock()

	// Warm cache with unchanged cursor: must do only one rows=1 probe and zero full fetches.
	got2 := loadRegistryCache(t.Context(), root, socket, cachePath)
	if got2.Cursor != "dmn_test:1:6" || len(got2.Entries) != 1 {
		t.Fatalf("warm load got=%+v", got2)
	}
	mu.Lock()
	warmReqs := append([]string(nil), requests...)
	cursor = "dmn_test:1:7"
	requests = nil
	mu.Unlock()
	if len(warmReqs) != 1 || warmReqs[0] != "/v1/views/registry?rows=1" {
		t.Fatalf("expected single rows=1 probe on warm cache, got requests=%v", warmReqs)
	}

	// Cursor changed: probes rows=1, sees mismatch, then fetches full registry.
	got3 := loadRegistryCache(t.Context(), root, socket, cachePath)
	if got3.Cursor != "dmn_test:1:7" {
		t.Fatalf("refreshed load cursor=%q, want dmn_test:1:7", got3.Cursor)
	}
	mu.Lock()
	dirtyReqs := append([]string(nil), requests...)
	mu.Unlock()
	if len(dirtyReqs) != 2 || dirtyReqs[0] != "/v1/views/registry?rows=1" || !strings.HasPrefix(dirtyReqs[1], "/v1/views/registry?") {
		t.Fatalf("expected [rows=1 probe, full registry] after cursor change, got %v", dirtyReqs)
	}
}
