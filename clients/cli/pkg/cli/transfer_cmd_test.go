package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

type transferFakeDaemon struct {
	socket          string
	intents         string
	mu              sync.Mutex
	transferRows    []map[string]any
	artifactRows    []map[string]any
	artifactBodies  map[string][]byte
	artifactHeaders map[string]string
	operations      map[string]map[string]any
	submitted       []map[string]any
	opIntents       []map[string]any
}

func startTransferFakeDaemon(t *testing.T) *transferFakeDaemon {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "swd.sock")
	f := &transferFakeDaemon{
		socket:          sock,
		intents:         filepath.Join(dir, "intents"),
		artifactBodies:  map[string][]byte{},
		artifactHeaders: map[string]string{},
		operations:      map[string]map[string]any{},
	}
	openObjSchema := map[string]any{
		"type":                 "object",
		"additionalProperties": true,
		"properties": map[string]any{
			"transfer_id":         map[string]any{"type": "string"},
			"machine":             map[string]any{"type": "string"},
			"instance":            map[string]any{"type": "string"},
			"expected_generation": map[string]any{"type": "integer"},
			"remote_path":         map[string]any{"type": "string"},
			"expected_size_bytes": map[string]any{"type": "integer"},
			"expected_sha256":     map[string]any{"type": "string"},
			"artifact_id":         map[string]any{"type": "string"},
			"path":                map[string]any{"type": "string"},
			"mode":                map[string]any{"type": "integer"},
		},
	}
	openObjDigest, err := kernel.DigestOf(openObjSchema)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view":      "daemon",
			"arguments": map[string]string{"daemon": "dmn_01"},
			"rows":      []map[string]any{},
		})
	})
	mux.HandleFunc("/v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
		capName := r.URL.Query().Get("capability")
		if capName == "" {
			capName = "machine.transfer.resume.v1"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"view": "registry",
			"rows": []map[string]any{
				{"capability": capName, "schema_in": openObjDigest},
			},
		})
	})
	mux.HandleFunc("/v1/schemas/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"digest":  openObjDigest,
			"dialect": "https://json-schema.org/draft/2020-12/schema",
			"schema":  openObjSchema,
			"limits":  map[string]any{"max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false},
		})
	})
	mux.HandleFunc("/v1/views/transfers", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		rows := make([]map[string]any, len(f.transferRows))
		for i, row := range f.transferRows {
			rows[i] = map[string]any{"current": row}
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows, "cursor": "cur_1"})
	})
	mux.HandleFunc("/v1/views/artifacts", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		rows := make([]map[string]any, len(f.artifactRows))
		for i, row := range f.artifactRows {
			rows[i] = map[string]any{"current": row}
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows, "cursor": "cur_1"})
	})
	mux.HandleFunc("/v1/offload/artifacts/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/v1/offload/artifacts/")
		f.mu.Lock()
		body, ok := f.artifactBodies[id]
		hdr := f.artifactHeaders[id]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "SW_RUN_ARTIFACT_MISSING", "message": "missing"})
			return
		}
		if hdr != "" {
			w.Header().Set("X-Sw-Artifact-Sha256", hdr)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/v1/intents", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.submitted = append(f.submitted, req)
		capName, _ := req["capability"].(string)
		args, _ := req["arguments"].(map[string]any)
		var result any
		switch capName {
		case "machine.transfer.resume.v1":
			result = map[string]any{
				"transfer": map[string]any{
					"transfer_id":         args["transfer_id"],
					"machine":             args["machine"],
					"instance":            "local",
					"direction":           "upload",
					"remote_path":         args["remote_path"],
					"size_bytes":          args["expected_size_bytes"],
					"sha256":              args["expected_sha256"],
					"mode":                0o644,
					"state":               "committed",
					"route_kind":          "local_binary",
					"resource_generation": args["expected_generation"],
				},
			}
		case "artifacts.publish.v1":
			result = map[string]any{
				"artifact": map[string]any{
					"artifact_id": "art_0123456789abcdef0123456789abcdef",
					"path":        args["path"],
					"sha256":      "sha256:" + strings.Repeat("a", 64),
					"size_bytes":  128,
					"state":       "active",
					"instance":    args["instance"],
					"machine":     args["machine"],
				},
			}
		case "artifacts.materialize.v1":
			result = map[string]any{
				"artifact_id": args["artifact_id"],
				"instance":    args["instance"],
				"machine":     args["machine"],
				"path":        args["path"],
				"size_bytes":  128,
				"sha256":      strings.Repeat("a", 64),
				"mode":        args["mode"],
			}
		case "artifacts.retire.v1":
			result = map[string]any{
				"artifact": map[string]any{
					"artifact_id": args["artifact_id"],
					"path":        "dist/app.bin",
					"sha256":      "sha256:" + strings.Repeat("a", 64),
					"size_bytes":  128,
					"state":       "retired",
				},
			}
		default:
			result = map[string]any{"ok": true}
		}
		opID := "op_transfer_1"
		op := map[string]any{
			"id":         opID,
			"capability": capName,
			"state":      "succeeded",
			"result":     result,
		}
		f.operations[opID] = op
		f.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(op)
	})
	mux.HandleFunc("/v1/operations/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/operations/")
		if strings.HasSuffix(rest, "/intents") {
			opID := strings.TrimSuffix(rest, "/intents")
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			req["_operation_id"] = opID
			f.mu.Lock()
			f.opIntents = append(f.opIntents, req)
			op := map[string]any{
				"id":         opID,
				"capability": "machine.transfer.v1",
				"state":      "cancelled",
			}
			f.operations[opID] = op
			f.mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(op)
			return
		}
		f.mu.Lock()
		op, ok := f.operations[rest]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "SW_OPERATION_UNKNOWN", "message": "not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(op)
	})
	mux.HandleFunc("/v1/views/authority", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"rows": []any{}, "cursor": "cur_1"})
	})
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
}

func (f *transferFakeDaemon) run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		In:           strings.NewReader(""),
		Out:          &stdout,
		ErrOut:       &stderr,
		DaemonSocket: f.socket,
		IntentDir:    f.intents,
	})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func TestTransferCommandListShowResumeCancel(t *testing.T) {
	f := startTransferFakeDaemon(t)
	sha := strings.Repeat("b", 64)
	f.transferRows = []map[string]any{
		{
			"transfer_id":         "tr_001",
			"machine":             "boat/vm-1",
			"instance":            "boat",
			"direction":           "download",
			"remote_path":         "dist/build.tar",
			"size_bytes":          4096,
			"sha256":              sha,
			"mode":                0o644,
			"state":               "paused",
			"route_kind":          "bounded_exec",
			"resource_generation": 7,
		},
		{
			"transfer_id":         "tr_002",
			"machine":             "local/dev-1",
			"instance":            "local",
			"direction":           "upload",
			"remote_path":         "app.bin",
			"size_bytes":          1024,
			"sha256":              strings.Repeat("c", 64),
			"mode":                0o755,
			"state":               "committed",
			"route_kind":          "local_binary",
			"resource_generation": 2,
		},
	}

	// List via top-level `sw transfer ls` with filter.
	out, _, err := f.run(t, "transfer", "ls", "--state", "paused", "-o", "json")
	if err != nil {
		t.Fatalf("transfer ls: %v", err)
	}
	var listResp struct {
		Transfers []transferViewRow `json:"transfers"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil {
		t.Fatalf("decode ls json: %v\n%s", err, out)
	}
	if len(listResp.Transfers) != 1 || listResp.Transfers[0].TransferID != "tr_001" {
		t.Fatalf("unexpected filtered transfers: %+v", listResp.Transfers)
	}

	// Show via `sw fs transfer show tr_001`.
	out, _, err = f.run(t, "fs", "transfer", "show", "tr_001")
	if err != nil {
		t.Fatalf("fs transfer show: %v", err)
	}
	if !strings.Contains(out, "tr_001") || !strings.Contains(out, "dist/build.tar") || !strings.Contains(out, "0644") {
		t.Fatalf("unexpected show output:\n%s", out)
	}

	// Missing transfer returns SW_TRANSFER_NOT_FOUND.
	if _, _, err := f.run(t, "transfer", "show", "tr_missing"); err == nil || !strings.Contains(err.Error(), "SW_TRANSFER_NOT_FOUND") {
		t.Fatalf("expected SW_TRANSFER_NOT_FOUND, got %v", err)
	}

	// Resume resolves View row automatically and submits machine.transfer.resume.v1.
	out, _, err = f.run(t, "transfer", "resume", "tr_001", "-o", "json")
	if err != nil {
		t.Fatalf("transfer resume: %v", err)
	}
	var resumed transferViewRow
	if err := json.Unmarshal([]byte(out), &resumed); err != nil {
		t.Fatalf("decode resume json: %v\n%s", err, out)
	}
	if resumed.TransferID != "tr_001" || resumed.State != "committed" || resumed.ResourceGeneration != 7 {
		t.Fatalf("unexpected resumed row: %+v", resumed)
	}
	f.mu.Lock()
	if len(f.submitted) != 1 || f.submitted[0]["capability"] != "machine.transfer.resume.v1" {
		t.Fatalf("expected machine.transfer.resume.v1 submission, got %+v", f.submitted)
	}
	f.mu.Unlock()

	// Cancel sends kernel.operation.cancel.v1.
	_, _, err = f.run(t, "transfer", "cancel", "op_xfer_99")
	if err != nil {
		t.Fatalf("transfer cancel: %v", err)
	}
	f.mu.Lock()
	if len(f.opIntents) != 1 || f.opIntents[0]["capability"] != "kernel.operation.cancel.v1" || f.opIntents[0]["_operation_id"] != "op_xfer_99" {
		t.Fatalf("unexpected cancel opIntent: %+v", f.opIntents)
	}
	f.mu.Unlock()
}
