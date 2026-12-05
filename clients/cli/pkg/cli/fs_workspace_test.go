package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

func TestFSLSTruncationPropagatedInStructuredAndTableOutput(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.workspaceFS = func(verb string, _ map[string]any) (int, map[string]any) {
		if verb != "list" {
			return http.StatusNotFound, map[string]any{}
		}
		return http.StatusOK, map[string]any{
			"output": map[string]any{
				"entries": []any{
					map[string]any{"path": "src/a.ts", "kind": "file", "size": 12, "mode": 0o644, "mtime_ms": 1700000000000},
				},
				"truncated": true,
			},
		}
	}

	stdout, _, err := f.run("", "fs", "ls", "9054", "src", "-o", "json")
	if err != nil {
		t.Fatalf("fs ls -o json: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, stdout)
	}
	if raw["truncated"] != true {
		t.Fatalf("expected explicit truncated=true in JSON, got %v", raw)
	}

	stdout, _, err = f.run("", "fs", "ls", "9054", "src", "-o", "yaml")
	if err != nil {
		t.Fatalf("fs ls -o yaml: %v", err)
	}
	if !strings.Contains(stdout, "truncated: true") {
		t.Fatalf("expected explicit truncated: true in YAML, got %q", stdout)
	}

	stdout, stderr, err := f.run("", "fs", "ls", "9054", "src")
	if err != nil {
		t.Fatalf("fs ls table: %v", err)
	}
	if !strings.Contains(stdout, "truncated") {
		t.Fatalf("expected truncation indicator in table stdout, got %q", stdout)
	}
	if !strings.Contains(stderr, "truncated") {
		t.Fatalf("expected truncation warning on stderr, got %q", stderr)
	}
}

func TestFSReadMultiPageRejectsMissingOrNonAdvancingOffsetAndChangedSHA(t *testing.T) {
	t.Run("truncated without next_byte_offset fails", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.workspaceFS = func(verb string, _ map[string]any) (int, map[string]any) {
			return http.StatusOK, map[string]any{"output": map[string]any{"items": []any{map[string]any{
				"path": "big.txt", "exists": true, "sha256": "sha256:aaaa",
				"content": "partial", "truncated": true,
			}}}}
		}
		_, _, err := f.run("", "fs", "read", "9054", "big.txt")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_READ_TRUNCATED" {
			t.Fatalf("expected SW_FS_READ_TRUNCATED, got %v", err)
		}
	})

	t.Run("truncated with non-advancing next_byte_offset fails", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		calls := 0
		f.workspaceFS = func(verb string, _ map[string]any) (int, map[string]any) {
			calls++
			next := 10
			if calls == 2 {
				next = 10 // did not advance beyond current offset 10
			}
			return http.StatusOK, map[string]any{"output": map[string]any{"items": []any{map[string]any{
				"path": "big.txt", "exists": true, "sha256": "sha256:aaaa",
				"content": "0123456789", "truncated": true, "next_byte_offset": next,
			}}}}
		}
		_, _, err := f.run("", "fs", "read", "9054", "big.txt")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_READ_TRUNCATED" {
			t.Fatalf("expected SW_FS_READ_TRUNCATED on stalled offset, got %v", err)
		}
		if calls != 2 {
			t.Fatalf("expected to stop on round 2, got %d calls", calls)
		}
	})

	t.Run("sha256 change across pages fails instead of splicing", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		calls := 0
		f.workspaceFS = func(verb string, _ map[string]any) (int, map[string]any) {
			calls++
			if calls == 1 {
				return http.StatusOK, map[string]any{"output": map[string]any{"items": []any{map[string]any{
					"path": "changing.txt", "exists": true, "sha256": "sha256:version1",
					"content": "part-1-", "truncated": true, "next_byte_offset": 7,
				}}}}
			}
			return http.StatusOK, map[string]any{"output": map[string]any{"items": []any{map[string]any{
				"path": "changing.txt", "exists": true, "sha256": "sha256:version2",
				"content": "part-2", "truncated": false,
			}}}}
		}
		stdout, _, err := f.run("", "fs", "read", "9054", "changing.txt")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_READ_CHANGED" {
			t.Fatalf("expected SW_FS_READ_CHANGED, got %v", err)
		}
		if stdout != "" {
			t.Fatalf("must not write spliced content on change, got stdout=%q", stdout)
		}
	})

	t.Run("missing sha256 on multi-page read fails", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.workspaceFS = func(verb string, _ map[string]any) (int, map[string]any) {
			return http.StatusOK, map[string]any{"output": map[string]any{"items": []any{map[string]any{
				"path": "no-sha.txt", "exists": true,
				"content": "part-1", "truncated": true, "next_byte_offset": 6,
			}}}}
		}
		_, _, err := f.run("", "fs", "read", "9054", "no-sha.txt")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_READ_CHANGED" {
			t.Fatalf("expected SW_FS_READ_CHANGED on missing sha256, got %v", err)
		}
	})
}

func TestFSPatchRequiresAppliedTrueAndMapsStructuredExitCodes(t *testing.T) {
	t.Run("applied=false fails both patch and write", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.workspacePatch = func(_ map[string]any) (map[string]any, *contract.ErrorDetail) {
			return map[string]any{
				"operation": "op_partial",
				"applied":   false,
				"touched":   []any{"app.ts"},
				"error":     map[string]any{"code": "ambiguous_match", "message": "matched 2 times", "path": "app.ts"},
			}, nil
		}
		_, _, err := f.run("", "fs", "patch", "9054", "app.ts", "--old", "foo", "--new", "bar")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_WORKSPACE_PATCH_NOT_APPLIED" || typed.Status != 3 {
			t.Fatalf("expected SW_WORKSPACE_PATCH_NOT_APPLIED with exit 3, got %v (typed=%+v)", err, typed)
		}

		f.workspacePatch = func(_ map[string]any) (map[string]any, *contract.ErrorDetail) {
			return map[string]any{"operation": "op_unapplied", "applied": false, "touched": []any{}}, nil
		}
		_, _, err = f.run("hello", "fs", "write", "9054", "notes.txt")
		if !errors.As(err, &typed) || typed.Code != "SW_WORKSPACE_PATCH_NOT_APPLIED" {
			t.Fatalf("expected SW_WORKSPACE_PATCH_NOT_APPLIED on fs write, got %v", err)
		}
	})

	t.Run("filename containing not_found or ambiguous_match does not skew exit code", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.workspacePatch = func(_ map[string]any) (map[string]any, *contract.ErrorDetail) {
			reason := "SW_WORKSPACE_PATCH_REFUSED"
			return nil, &contract.ErrorDetail{
				Code:    "failed",
				Reason:  &reason,
				Message: "the patch was refused with nothing written: stale_digest: digest mismatch (edit 0, src/target_not_found_ambiguous_match.ts)",
			}
		}
		_, _, err := f.run("", "fs", "patch", "9054", "src/target_not_found_ambiguous_match.ts", "--old", "a", "--new", "b")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_WORKSPACE_PATCH_REFUSED" {
			t.Fatalf("expected SW_WORKSPACE_PATCH_REFUSED, got %v", err)
		}
		if typed.Status == 2 || typed.Status == 3 {
			t.Fatalf("stale_digest on misleading filename must not map to exit 2/3, got status=%d", typed.Status)
		}
	})

	t.Run("file not_found does not falsely map to exit 2 while ambiguous_match maps to 3", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.workspacePatch = func(_ map[string]any) (map[string]any, *contract.ErrorDetail) {
			reason := "SW_WORKSPACE_PATCH_REFUSED"
			return nil, &contract.ErrorDetail{
				Code:    "failed",
				Reason:  &reason,
				Message: "the patch was refused with nothing written: not_found: file does not exist (edit 0, missing.ts)",
			}
		}
		_, _, err := f.run("", "fs", "patch", "9054", "missing.ts", "--old", "a", "--new", "b")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Status == 2 || typed.Status == 3 {
			t.Fatalf("file not_found should not map to exit 2/3, got %+v", typed)
		}

		f.workspacePatch = func(_ map[string]any) (map[string]any, *contract.ErrorDetail) {
			reason := "SW_WORKSPACE_PATCH_REFUSED"
			return nil, &contract.ErrorDetail{
				Code:    "failed",
				Reason:  &reason,
				Message: "the patch was refused with nothing written: ambiguous_match: matched 2 times (edit 0, dup.ts); 2 matches",
			}
		}
		_, _, err = f.run("", "fs", "patch", "9054", "dup.ts", "--old", "a", "--new", "b")
		if !errors.As(err, &typed) || typed.Code != "SW_WORKSPACE_PATCH_REFUSED" || typed.Status != 3 {
			t.Fatalf("ambiguous_match should map to exit 3, got %v (typed=%+v)", err, typed)
		}
	})
}

func TestFSNon409DeclinedAndEscapeRefusedDoNotFallbackToExec(t *testing.T) {
	t.Run("non-declined 409 conflict returns refusal instead of falling back", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) {
			t.Fatal("machine.exec.v1 must not run on non-declined 409")
			return 1, "", "", nil
		}
		f.workspaceFS = func(verb string, _ map[string]any) (int, map[string]any) {
			return http.StatusConflict, map[string]any{
				"error": map[string]any{
					"code":    "conflict",
					"reason":  "SW_LEASE_CONFLICT",
					"message": "workspace busy",
				},
			}
		}
		_, _, err := f.run("", "fs", "read", "9054", "src/app.ts")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_LEASE_CONFLICT" {
			t.Fatalf("expected SW_LEASE_CONFLICT, got %v", err)
		}
		if len(f.sent) != 0 {
			t.Fatalf("no Intent should have been submitted, got %+v", f.sent)
		}
	})

	t.Run("typed 404 daemon refusal does not fall back to exec", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) {
			t.Fatal("machine.exec.v1 must not run on typed 404 refusal")
			return 1, "", "", nil
		}
		f.workspaceFS = func(verb string, _ map[string]any) (int, map[string]any) {
			return http.StatusNotFound, map[string]any{
				"error": map[string]any{
					"code":    "failed",
					"reason":  "SW_DELEGATION_UNKNOWN",
					"message": "unknown delegation",
				},
			}
		}
		_, _, err := f.run("", "fs", "read", "9054", "src/app.ts")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_DELEGATION_UNKNOWN" {
			t.Fatalf("expected SW_DELEGATION_UNKNOWN, got %v", err)
		}
	})

	t.Run("binary_file falls back to exec while escape_refused fails", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, base64.StdEncoding.EncodeToString([]byte("BINARY_BYTES")) + "\n", "", nil
		}
		f.workspaceFS = func(verb string, _ map[string]any) (int, map[string]any) {
			return http.StatusOK, map[string]any{"output": map[string]any{"items": []any{map[string]any{
				"path": "bin.dat", "exists": true, "truncated": false, "content": "",
				"error": map[string]any{"code": "binary_file", "message": "file contains NUL bytes"},
			}}}}
		}
		stdout, _, err := f.run("", "fs", "read", "9054", "bin.dat")
		if err != nil || stdout != "BINARY_BYTES" {
			t.Fatalf("expected binary_file fallback to exec, got stdout=%q err=%v", stdout, err)
		}

		f2 := startExecFakeDaemon(t)
		f2.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) {
			t.Fatal("escape_refused must not bypass confinement via machine.exec.v1")
			return 1, "", "", nil
		}
		f2.workspaceFS = func(verb string, _ map[string]any) (int, map[string]any) {
			return http.StatusOK, map[string]any{"output": map[string]any{"items": []any{map[string]any{
				"path": "link.txt", "exists": false, "truncated": false, "content": "",
				"error": map[string]any{"code": "escape_refused", "message": "symlink escapes root"},
			}}}}
		}
		_, _, err = f2.run("", "fs", "read", "9054", "link.txt")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_READ_FAILED" {
			t.Fatalf("expected SW_FS_READ_FAILED on escape_refused, got %v", err)
		}
	})
}

func TestResolveFSRepoDirAllowsCleanRelativePathsAndRejectsUnsafePaths(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	dir, resolved, err := resolveFSRepoDir("frontend")
	if err != nil || dir != "stack/frontends/frontend" || resolved != "frontends/frontend" {
		t.Fatalf("manifest alias frontend: dir=%q resolved=%q err=%v", dir, resolved, err)
	}

	for _, tc := range []struct {
		in           string
		wantDir      string
		wantResolved string
	}{
		{"custom-service", "stack/custom-service", "custom-service"},
		{"acme/web-app", "stack/acme/web-app", "acme/web-app"},
		{"acme/web-app/", "stack/acme/web-app", "acme/web-app"},
	} {
		dir, resolved, err := resolveFSRepoDir(tc.in)
		if err != nil || dir != tc.wantDir || resolved != tc.wantResolved {
			t.Fatalf("resolveFSRepoDir(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.in, dir, resolved, err, tc.wantDir, tc.wantResolved)
		}
	}

	for _, bad := range []string{
		"/etc/passwd",
		"../escape",
		"a/../b",
		".",
		"./foo",
		"foo//bar",
		"~/other",
		"foo\x00bar",
		"foo\nbar",
		"foo\tbar",
		`a\b`,
	} {
		if _, _, err := resolveFSRepoDir(bad); err == nil {
			t.Fatalf("expected resolveFSRepoDir(%q) to fail", bad)
		}
	}

	// End-to-end check with forge fs read --repo custom-org/my-repo.
	f := startExecFakeDaemon(t)
	fs := &fastFS{files: map[string]string{"README.md": "hello\n"}}
	f.workspaceFS = fs.serve
	stdout, _, err := f.run("", "fs", "read", "9054", "--repo", "custom-org/my-repo", "README.md")
	if err != nil || stdout != "hello\n" {
		t.Fatalf("fs read --repo custom-org/my-repo: stdout=%q err=%v", stdout, err)
	}
	if fs.args[0]["repository"] != "custom-org/my-repo" {
		t.Fatalf("expected repository=custom-org/my-repo, got %v", fs.args[0])
	}
}

// workspaceIntentFakeDaemon models real forged's top-level flattened Operation.Result
// and POST /v1/workspace/{verb} SW_FAST_READ_DECLINED -> workspace.{read,list,patch}.v1 Intents.
type workspaceIntentFakeDaemon struct {
	socket    string
	intents   string
	authority string
	mu        sync.Mutex
	sent      []contract.Intent
	fastCalls []string
	fastFunc  func(verb string, args map[string]any) (int, map[string]any)
	intentFn  func(in contract.Intent) (contract.OperationState, map[string]any)
	// evidence answers GET /v1/views/evidence as swd's kernel does, previews included.
	evidence *kernelEvidenceView
}

func startWorkspaceIntentFakeDaemon(t *testing.T) *workspaceIntentFakeDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "forge-ws-intent-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	openSchema := map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type":    "object",
		"properties": map[string]any{
			"machine":                map[string]any{"type": "string"},
			"repository":             map[string]any{"type": "string"},
			"root":                   map[string]any{"type": "string"},
			"items":                  map[string]any{"type": "array"},
			"max_total_bytes":        map[string]any{"type": "integer"},
			"path":                   map[string]any{"type": "string"},
			"depth":                  map[string]any{"type": "integer"},
			"include_hidden":         map[string]any{"type": "boolean"},
			"skip":                   map[string]any{"type": "array"},
			"edits":                  map[string]any{"type": "array"},
			"command":                map[string]any{"type": "array"},
			"steps":                  map[string]any{"type": "array"},
			"parallel":               map[string]any{"type": "boolean"},
			"strip_ansi":             map[string]any{"type": "boolean"},
			"tail_lines":             map[string]any{"type": "integer"},
			"exclusive_write":        map[string]any{"type": "boolean"},
			"timeout_seconds":        map[string]any{"type": "integer"},
			"max_output_bytes":       map[string]any{"type": "integer"},
			"code":                   map[string]any{"type": "string"},
			"language":               map[string]any{"type": "string"},
			"write":                  map[string]any{"type": "boolean"},
			"paths":                  map[string]any{"type": "array"},
			"max_files":              map[string]any{"type": "integer"},
			"include_imports":        map[string]any{"type": "boolean"},
			"exclude_tests":          map[string]any{"type": "boolean"},
			"exported_only":          map[string]any{"type": "boolean"},
			"max_depth":              map[string]any{"type": "integer"},
			"omit_stderr_on_success": map[string]any{"type": "boolean"},
			"stdout_tail_lines":      map[string]any{"type": "integer"},
			"stderr_tail_lines":      map[string]any{"type": "integer"},
		},
	}
	schemaDigest, err := kernel.DigestOf(openSchema)
	if err != nil {
		t.Fatal(err)
	}

	f := &workspaceIntentFakeDaemon{
		socket:    filepath.Join(dir, "sw-api.sock"),
		intents:   filepath.Join(dir, "intents"),
		authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
		evidence:  newKernelEvidenceView(),
	}

	var r viewMachine
	r.Host, r.Machine, r.ProviderInstance, r.Observed = "lab", "firecracker/int-9054", "local", "running"
	r.Resource.ID, r.Resource.Generation = "res_firecracker_int-9054", 1
	r.Platform = "linux-amd64"
	r.Fleet = dashboard.FleetMachine{Name: "int-9054", Provider: "firecracker", State: "running"}

	ops := map[string]*contract.Operation{}
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"view": "daemon", "cursor": f.authority + ":1:1",
			"arguments": map[string]string{"daemon": f.authority}, "rows": []any{},
		})
	})
	mux.HandleFunc("GET /v1/views/machines", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "machines", "cursor": f.authority + ":1:1",
			"coverage": []any{}, "omissions": map[string]any{"rows": 0},
			"rows": []map[string]any{{"key": r.Resource.ID, "current": r, "freshness": "current", "source": "local", "owner": f.authority}},
		})
	})
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
		caps := []string{
			capability.WorkspaceReadV1, capability.WorkspaceSearchV1, capability.WorkspaceListV1,
			capability.WorkspaceOutlineV1, capability.WorkspaceCapsuleV1, capability.WorkspacePatchV1,
			capability.WorkspaceRunV1, capability.WorkspaceEvalV1, capability.MachineExecV1,
		}
		rows := make([]map[string]any, 0, len(caps))
		for _, c := range caps {
			rows = append(rows, map[string]any{"capability": c, "schema_in": string(schemaDigest), "schema_out": string(schemaDigest)})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "view": "registry", "cursor": f.authority + ":1:1",
			"coverage": []any{}, "rows": rows, "omissions": map[string]any{"rows": 0},
		})
	})
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"contract_version": 8, "digest": string(schemaDigest),
			"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": openSchema,
		})
	})
	mux.Handle("GET /v1/views/evidence", f.evidence)
	mux.HandleFunc("POST /v1/workspace/{verb}", func(w http.ResponseWriter, req *http.Request) {
		var args map[string]any
		_ = json.NewDecoder(req.Body).Decode(&args)
		verb := req.PathValue("verb")
		f.mu.Lock()
		f.fastCalls = append(f.fastCalls, verb)
		fn := f.fastFunc
		f.mu.Unlock()
		status, body := fn(verb, args)
		writeJSON(w, status, body)
	})
	mux.HandleFunc("POST /v1/intents", func(w http.ResponseWriter, req *http.Request) {
		var in contract.Intent
		_ = json.NewDecoder(req.Body).Decode(&in)
		f.mu.Lock()
		f.sent = append(f.sent, in)
		id := fmt.Sprintf("op_01JBQB3C4D5E6F7G8H9J0K1M%02d", len(f.sent))
		fn := f.intentFn
		f.mu.Unlock()
		state, res := fn(in)
		args := in.Arguments
		op := &contract.Operation{
			ID: id, Capability: in.Capability, Authority: contract.Authority{Daemon: f.authority},
			State: state, Arguments: &args, Result: &res,
		}
		f.mu.Lock()
		ops[id] = op
		f.mu.Unlock()
		writeJSON(w, http.StatusAccepted, op)
	})
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, req *http.Request) {
		f.mu.Lock()
		op := ops[req.PathValue("id")]
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, op)
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, req *http.Request) {
		f.mu.Lock()
		op := ops[req.PathValue("id")]
		f.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if op != nil && op.State == contract.OperationStateWaiting {
			_, _ = fmt.Fprintf(w, "id: %s:1:2\nevent: entry\ndata: {\"kind\":\"admitted\",\"intent\":\"wait\",\"subjects\":[{\"subject\":\"attempt:%s/1\"}]}\n\n", f.authority, op.ID)
			return
		}
		_, _ = fmt.Fprintf(w, "id: %s:1:2\nevent: settled\ndata: {}\n\n", f.authority)
	})

	ln, err := net.Listen("unix", f.socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux} // #nosec G112 -- local test fake
	go func() { _ = srv.Serve(ln) }()
	// Close, not Shutdown: the client's transport can dial a spare connection that never
	// carries a request, and Shutdown waits five seconds before it treats such a
	// connection as idle.
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return f
}

func (f *workspaceIntentFakeDaemon) run(stdin string, args ...string) (string, string, error) {
	options := &globalOptions{config: config.Config{}}
	root := newFSCommand(options, daemonPaths{socket: f.socket, intents: f.intents})
	root.SilenceUsage = true
	root.SilenceErrors = true
	root.PersistentFlags().StringVarP((*string)(&options.format), "output", "o", "table", "")
	root.PersistentFlags().BoolVarP(&options.quiet, "quiet", "q", false, "")
	var out, errOut bytes.Buffer
	root.SetIn(strings.NewReader(stdin))
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errOut.String(), err
}

func TestFastReadDeclinedSubmitsWorkspaceIntentAndFlattenedPatchResultWorks(t *testing.T) {
	f := startWorkspaceIntentFakeDaemon(t)
	f.fastFunc = func(verb string, _ map[string]any) (int, map[string]any) {
		return http.StatusConflict, map[string]any{
			"error": map[string]any{
				"code":    "failed",
				"reason":  "SW_FAST_READ_DECLINED",
				"message": "workspace." + verb + ".v1 is not served outside an Operation for this call",
			},
		}
	}
	f.intentFn = func(in contract.Intent) (contract.OperationState, map[string]any) {
		switch in.Capability {
		case capability.WorkspaceReadV1:
			return contract.OperationStateSucceeded, map[string]any{
				"machine": "firecracker/int-9054",
				"root":    "~",
				"items": []any{map[string]any{
					"path": "src/a.ts", "exists": true, "sha256": "sha256:abc",
					"truncated": false, "content": "from-intent\n",
				}},
			}
		case capability.WorkspaceListV1:
			return contract.OperationStateSucceeded, map[string]any{
				"machine": "firecracker/int-9054",
				"root":    "~",
				"entries": []any{
					map[string]any{"path": "src/a.ts", "kind": "file", "size": 12, "mode": 0o644, "mtime_ms": 1700000000000},
				},
				"truncated": true,
			}
		case capability.WorkspacePatchV1:
			// Real forged flattens PatchOut directly into Operation.Result with string "machine".
			return contract.OperationStateSucceeded, map[string]any{
				"machine":   "firecracker/int-9054",
				"root":      "~",
				"operation": "op_real_flat",
				"applied":   true,
				"touched":   []any{"src/a.ts"},
			}
		default:
			t.Fatalf("unexpected capability %s (must not fall back to machine.exec.v1)", in.Capability)
			return contract.OperationStateFailed, map[string]any{}
		}
	}

	// 1. SW_FAST_READ_DECLINED on read -> submits workspace.read.v1 Intent.
	stdout, _, err := f.run("", "read", "9054", "src/a.ts")
	if err != nil || stdout != "from-intent\n" {
		t.Fatalf("read via declined fast path: stdout=%q err=%v", stdout, err)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != capability.WorkspaceReadV1 {
		t.Fatalf("expected workspace.read.v1 Intent, got %+v", f.sent)
	}

	// 2. SW_FAST_READ_DECLINED on ls -> submits workspace.list.v1 Intent and preserves truncated.
	stdout, _, err = f.run("", "ls", "9054", "src", "-o", "json")
	if err != nil {
		t.Fatalf("ls via declined fast path: %v", err)
	}
	var lsRec fsListRecord
	if err := json.Unmarshal([]byte(stdout), &lsRec); err != nil || !lsRec.Truncated || len(lsRec.Entries) != 1 {
		t.Fatalf("lsRec=%+v err=%v", lsRec, err)
	}
	if len(f.sent) != 2 || f.sent[1].Capability != capability.WorkspaceListV1 {
		t.Fatalf("expected workspace.list.v1 Intent, got %+v", f.sent)
	}

	// 3. Real flattened workspace.patch.v1 Result (string "machine" + top-level "applied": true).
	stdout, _, err = f.run("", "patch", "9054", "src/a.ts", "--old", "a", "--new", "b", "-o", "json")
	if err != nil {
		t.Fatalf("patch with flattened forged result: %v", err)
	}
	var patchRec fsPatchRecord
	if err := json.Unmarshal([]byte(stdout), &patchRec); err != nil || !patchRec.Patched || patchRec.Operation != "op_real_flat" {
		t.Fatalf("patchRec=%+v err=%v", patchRec, err)
	}
}

func TestFSRootSearchRunLargeWriteAndApprovalFailFast(t *testing.T) {
	shortenAskPendingGraceForTest(t)
	f := startWorkspaceIntentFakeDaemon(t)
	var seenSearchArgs map[string]any
	f.fastFunc = func(verb string, args map[string]any) (int, map[string]any) {
		switch verb {
		case "search":
			seenSearchArgs = args
			return http.StatusOK, map[string]any{
				"output": map[string]any{
					"machine":        "firecracker/int-9054",
					"root":           args["root"],
					"matches":        []any{map[string]any{"path": "src/a.ts", "line": 12, "column": 3, "text": "const x = 1;"}},
					"match_count":    1,
					"truncated":      false,
					"files_searched": 4,
					"engine":         "rg",
				},
			}
		case "read":
			return http.StatusOK, map[string]any{
				"output": map[string]any{
					"items": []any{map[string]any{"path": "src/a.ts", "exists": true, "sha256": "sha256:abc", "content": "ok\n", "truncated": false}},
				},
			}
		default:
			return http.StatusNotFound, map[string]any{}
		}
	}
	f.intentFn = func(in contract.Intent) (contract.OperationState, map[string]any) {
		switch in.Capability {
		case capability.WorkspacePatchV1:
			if in.Arguments["root"] == "~/approval-wait" {
				return contract.OperationStateWaiting, map[string]any{}
			}
			return contract.OperationStateSucceeded, map[string]any{
				"machine": "firecracker/int-9054", "root": in.Arguments["root"],
				"operation": "op_big_write", "applied": true, "touched": []any{"big.ts"},
			}
		case capability.WorkspaceRunV1:
			cmd, _ := in.Arguments["command"].([]any)
			if len(cmd) > 0 && cmd[0] == "fail" {
				return contract.OperationStateSucceeded, map[string]any{
					"machine": "firecracker/int-9054", "root": in.Arguments["root"],
					"ok": false, "exit_code": 7, "duration_ms": 12,
					"steps": []any{map[string]any{"exit_code": 7, "stdout": "", "stderr": "boom\n", "duration_ms": 12}},
				}
			}
			return contract.OperationStateSucceeded, map[string]any{
				"machine": "firecracker/int-9054", "root": in.Arguments["root"],
				"ok": true, "exit_code": 0, "duration_ms": 5,
				"steps": []any{map[string]any{"exit_code": 0, "stdout": "all green\n", "stderr": "", "duration_ms": 5}},
			}
		default:
			return contract.OperationStateFailed, map[string]any{}
		}
	}

	// 1. --repo and --root together are refused.
	if _, _, err := f.run("", "read", "9054", "--repo", "frontend", "--root", "eval-bench/t8", "src/a.ts"); err == nil || !strings.Contains(err.Error(), "SW_FS_SCOPE_INVALID") {
		t.Fatalf("expected SW_FS_SCOPE_INVALID when both --repo and --root set, got %v", err)
	}

	// 2. forge fs search with --root and --path works on the fast path.
	stdout, _, err := f.run("", "search", "9054", "const x", "--root", "eval-bench/t8", "--path", "src", "-F")
	if err != nil {
		t.Fatalf("fs search: %v", err)
	}
	if strings.TrimSpace(stdout) != "src/a.ts:12:const x = 1;" {
		t.Fatalf("unexpected search stdout: %q", stdout)
	}
	if seenSearchArgs["root"] != "~/eval-bench/t8" || seenSearchArgs["path"] != "src" || seenSearchArgs["literal"] != true {
		t.Fatalf("unexpected search args: %+v", seenSearchArgs)
	}

	// 3. forge fs write >4 KiB (16 KiB) uses workspace.patch.v1 (backed by kernel artifact spill).
	big := strings.Repeat("export const v = 1;\n", 1000)
	stdout, _, err = f.run(big, "write", "9054", "--root", "~/eval-bench/t8", "big.ts", "-o", "json")
	if err != nil {
		t.Fatalf("large fs write via workspace.patch.v1: %v", err)
	}
	var wrote fsWriteRecord
	if err := json.Unmarshal([]byte(stdout), &wrote); err != nil || wrote.Operation != "op_big_write" || wrote.Bytes != len(big) {
		t.Fatalf("wrote=%+v err=%v", wrote, err)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != capability.WorkspacePatchV1 || f.sent[0].Arguments["root"] != "~/eval-bench/t8" {
		t.Fatalf("expected workspace.patch.v1 with root ~/eval-bench/t8, got %+v", f.sent)
	}

	// 4. Waiting approval ask fails fast with SW_APPROVAL_REQUIRED instead of hanging silently.
	_, _, err = f.run("x", "write", "9054", "--root", "approval-wait", "a.ts")
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_APPROVAL_REQUIRED" {
		t.Fatalf("expected SW_APPROVAL_REQUIRED when approval ask waits non-interactively, got %v", err)
	}

	// 5. forge fs run executes workspace.run.v1, streams stdout/stderr, and propagates non-zero exit code.
	stdout, _, err = f.run("", "run", "9054", "--root", "eval-bench/t8", "--", "echo", "hi")
	if err != nil || stdout != "all green\n" {
		t.Fatalf("fs run ok: stdout=%q err=%v", stdout, err)
	}
	_, stderr, err := f.run("", "run", "9054", "--root", "eval-bench/t8", "--", "fail")
	if !errors.As(err, &typed) || typed.Code != "SW_FS_RUN_FAILED" || typed.Status != 7 || !strings.Contains(stderr, "boom\n") {
		t.Fatalf("fs run fail: err=%v typed=%+v stderr=%q", err, typed, stderr)
	}
}

func TestFSOutlineEvalAndParallelRun(t *testing.T) {
	f := startWorkspaceIntentFakeDaemon(t)
	var seenOutlineArgs, seenCapsuleArgs map[string]any
	f.fastFunc = func(verb string, args map[string]any) (int, map[string]any) {
		switch verb {
		case "capsule":
			seenCapsuleArgs = args
			return http.StatusOK, map[string]any{
				"output": map[string]any{
					"machine":      "firecracker/int-9054",
					"root":         args["root"],
					"ecosystems":   []any{"node"},
					"package_name": "desk-app",
					"scripts":      map[string]any{"test": "vp test run"},
					"recommended_commands": []any{map[string]any{
						"kind": "test", "command": []any{"./node_modules/.bin/vp", "test", "run"}, "note": "package.json",
					}},
					"hints":       []any{"Never run tsc --noEmit"},
					"top_entries": []any{"package.json", "src/"},
				},
			}
		case "outline":
			seenOutlineArgs = args
			return http.StatusOK, map[string]any{
				"output": map[string]any{
					"machine":    "firecracker/int-9054",
					"root":       args["root"],
					"file_count": 1,
					"truncated":  false,
					"files": []any{map[string]any{
						"path":   "src/desk.tsx",
						"lines":  42,
						"sha256": "sha256:0123456789abcdef0123",
						"symbols": []any{map[string]any{
							"kind": "function", "name": "Desk", "line": 10, "end_line": 40,
							"exported": true, "signature": "export function Desk()",
						}},
					}},
				},
			}
		default:
			return http.StatusNotFound, map[string]any{}
		}
	}
	var seenEvalArgs, seenRunArgs map[string]any
	f.intentFn = func(in contract.Intent) (contract.OperationState, map[string]any) {
		switch in.Capability {
		case capability.WorkspaceEvalV1:
			seenEvalArgs = in.Arguments
			return contract.OperationStateSucceeded, map[string]any{
				"machine": "firecracker/int-9054", "root": in.Arguments["root"],
				"ok": true, "result": map[string]any{"count": 3},
				"stdout": "scanned\n", "stderr": "",
				"touched": []any{}, "after_digests": []any{}, "rolled_back": false, "duration_ms": 14,
			}
		case capability.WorkspaceRunV1:
			seenRunArgs = in.Arguments
			return contract.OperationStateSucceeded, map[string]any{
				"machine": "firecracker/int-9054", "root": in.Arguments["root"],
				"ok": true, "exit_code": 0, "duration_ms": 22,
				"steps": []any{
					map[string]any{"exit_code": 0, "stdout": "lint ok\n", "stderr": "", "duration_ms": 10},
					map[string]any{"exit_code": 0, "stdout": "ts ok\n", "stderr": "", "duration_ms": 22},
				},
			}
		default:
			return contract.OperationStateFailed, map[string]any{}
		}
	}

	// 1. forge fs outline hits POST /v1/workspace/outline fast path.
	stdout, _, err := f.run("", "outline", "9054", "src", "--root", "eval-bench/r4")
	if err != nil {
		t.Fatalf("fs outline: %v", err)
	}
	if !strings.Contains(stdout, "src/desk.tsx (42 lines") || !strings.Contains(stdout, "L10-40 export function Desk") {
		t.Fatalf("unexpected outline stdout: %q", stdout)
	}
	if seenOutlineArgs["root"] != "~/eval-bench/r4" || seenOutlineArgs["path"] != "src" {
		t.Fatalf("unexpected outline args: %+v", seenOutlineArgs)
	}

	// 2. forge fs eval submits workspace.eval.v1 with code, lang, and write flag.
	stdout, _, err = f.run("", "eval", "9054", "--root", "eval-bench/r4", "--lang", "js", "--code", "return {count: 3};")
	if err != nil {
		t.Fatalf("fs eval: %v", err)
	}
	if !strings.Contains(stdout, "scanned") || !strings.Contains(stdout, `"count": 3`) {
		t.Fatalf("unexpected eval stdout: %q", stdout)
	}
	if seenEvalArgs["code"] != "return {count: 3};" || seenEvalArgs["language"] != "js" {
		t.Fatalf("unexpected eval args: %+v", seenEvalArgs)
	}

	// 3. forge fs run --parallel --step --tail --raw-ansi --keep-stderr --stdout-tail --stderr-tail sends parallel steps.
	stdout, _, err = f.run("", "run", "9054", "--root", "eval-bench/r4", "--parallel", "--tail", "50", "--stdout-tail", "30", "--stderr-tail", "10", "--raw-ansi", "--keep-stderr", "--step", "vp lint", "--step", "tsrs --noEmit")
	if err != nil {
		t.Fatalf("fs run --parallel: %v", err)
	}
	if !strings.Contains(stdout, "lint ok") || !strings.Contains(stdout, "ts ok") {
		t.Fatalf("unexpected parallel run stdout: %q", stdout)
	}
	if seenRunArgs["parallel"] != true || seenRunArgs["strip_ansi"] != false || seenRunArgs["tail_lines"] != float64(50) || seenRunArgs["omit_stderr_on_success"] != false || seenRunArgs["stdout_tail_lines"] != float64(30) || seenRunArgs["stderr_tail_lines"] != float64(10) {
		t.Fatalf("unexpected parallel run args: %+v", seenRunArgs)
	}

	// 4. forge fs capsule hits POST /v1/workspace/capsule fast path.
	stdout, _, err = f.run("", "capsule", "9054", "--root", "eval-bench/r4", "--depth", "2")
	if err != nil {
		t.Fatalf("fs capsule: %v", err)
	}
	if !strings.Contains(stdout, "desk-app") || !strings.Contains(stdout, "ecosystems: node") || !strings.Contains(stdout, "Never run tsc --noEmit") {
		t.Fatalf("unexpected capsule stdout: %q", stdout)
	}
	if seenCapsuleArgs["root"] != "~/eval-bench/r4" || seenCapsuleArgs["max_depth"] != float64(2) {
		t.Fatalf("unexpected capsule args: %+v", seenCapsuleArgs)
	}
}

func TestFSRunTimeoutPreservesPartialOutputAndReturnsStructuredError(t *testing.T) {
	t.Run("workspace.run.v1 step timeout preserves stdout/stderr and returns SW_FS_RUN_TIMEOUT", func(t *testing.T) {
		f := startWorkspaceIntentFakeDaemon(t)
		f.intentFn = func(in contract.Intent) (contract.OperationState, map[string]any) {
			return contract.OperationStateSucceeded, map[string]any{
				"machine": "firecracker/int-9054", "root": in.Arguments["root"],
				"ok": false, "exit_code": -1, "duration_ms": 5001,
				"steps": []any{map[string]any{
					"exit_code": -1, "stdout": "epoch 1 loss=0.42\n", "stderr": "killed by timeout\n",
					"timed_out": true, "duration_ms": 5001,
				}},
			}
		}

		stdout, stderr, err := f.run("", "run", "9054", "--root", "ml", "--timeout", "5", "--", "python3", "train.py")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_RUN_TIMEOUT" || typed.Status != 124 {
			t.Fatalf("expected SW_FS_RUN_TIMEOUT exit 124, got err=%v typed=%+v", err, typed)
		}
		if !strings.Contains(stdout, "epoch 1 loss=0.42\n") {
			t.Fatalf("expected partial stdout preserved, got %q", stdout)
		}
		if !strings.Contains(stderr, "killed by timeout\n") {
			t.Fatalf("expected partial stderr preserved, got %q", stderr)
		}

		// Structured JSON mode also preserves steps + partial output alongside SW_FS_RUN_TIMEOUT.
		jsonOut, _, err := f.run("", "run", "9054", "--root", "ml", "--timeout", "5", "-o", "json", "--", "python3", "train.py")
		if !errors.As(err, &typed) || typed.Code != "SW_FS_RUN_TIMEOUT" {
			t.Fatalf("expected SW_FS_RUN_TIMEOUT in JSON mode, got %v", err)
		}
		var runOut fsRunOutput
		if decErr := json.Unmarshal([]byte(jsonOut), &runOut); decErr != nil {
			t.Fatalf("invalid json output on timeout: %v (%q)", decErr, jsonOut)
		}
		if len(runOut.Steps) != 1 || !runOut.Steps[0].TimedOut || runOut.Steps[0].Stdout != "epoch 1 loss=0.42\n" {
			t.Fatalf("unexpected structured timeout output: %+v", runOut)
		}
	})

	t.Run("workspace.run.v1 failed operation preserves partial stdout/stderr tail", func(t *testing.T) {
		f := startWorkspaceIntentFakeDaemon(t)
		f.intentFn = func(_ contract.Intent) (contract.OperationState, map[string]any) {
			reason := "SW_PROVIDER_TIMEOUT"
			return contract.OperationStateFailed, map[string]any{
				"stdout": "step 1 ok\nstep 2 running...\n",
				"stderr": "deadline reached\n",
				"error": map[string]any{
					"code":    "failed",
					"reason":  reason,
					"message": "provider exec timed out after 30s",
				},
			}
		}

		stdout, stderr, err := f.run("", "run", "9054", "--timeout", "30", "--", "sleep", "60")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_PROVIDER_TIMEOUT" || typed.Status != 124 {
			t.Fatalf("expected SW_PROVIDER_TIMEOUT exit 124, got err=%v typed=%+v", err, typed)
		}
		if !strings.Contains(stdout, "step 2 running...") || !strings.Contains(stderr, "deadline reached") {
			t.Fatalf("expected partial stdout/stderr preserved on failed op, stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("machine.exec.v1 fallback preserves partial output on provider timeout", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
			reason := "SW_EXEC_TIMEOUT"
			return 124, "partial out\n", "partial err\n", &contract.ErrorDetail{
				Code:    "failed",
				Reason:  &reason,
				Message: "command timed out after 10s",
			}
		}
		// Attach partial stdout/stderr directly onto the failed op result by wrapping run via execFakeDaemon
		// (when execHandler returns non-nil failErr, startExecFakeDaemon sets Result={"error": failErr};
		// test both the timeout propagation here and partial-output hydration in TestRunDaemonExecHydratesPartialOutputOnFailedOperation).
		_, _, err := f.run("", "fs", "run", "9054", "--timeout", "10", "--", "sleep", "20")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_EXEC_TIMEOUT" || typed.Status != 124 {
			t.Fatalf("expected SW_EXEC_TIMEOUT exit 124 on exec fallback, got err=%v typed=%+v", err, typed)
		}
	})
}
