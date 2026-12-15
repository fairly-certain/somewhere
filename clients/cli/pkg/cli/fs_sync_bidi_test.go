package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

type bidiLocalExecFake struct {
	socket  string
	intents string
}

func startBidiLocalExecFakeDaemon(t *testing.T, homeDir string) *bidiLocalExecFake {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "swd.sock")
	openObjSchema := map[string]any{
		"type":                 "object",
		"additionalProperties": true,
		"properties": map[string]any{
			"machine":         map[string]any{"type": "string"},
			"argv":            map[string]any{"type": "array"},
			"dir":             map[string]any{"type": "string"},
			"stdin":           map[string]any{"type": "string"},
			"timeout_seconds": map[string]any{"type": "integer"},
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
			capName = "machine.exec.v1"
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
	mux.HandleFunc("/v1/views/machines", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"rows": []map[string]any{{
				"current": map[string]any{
					"name":     "vm-1",
					"instance": "local",
					"observed": "running",
				},
			}},
			"cursor": "cur_1",
		})
	})
	mux.HandleFunc("/v1/intents", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Capability string `json:"capability"`
			Arguments  struct {
				Machine string   `json:"machine"`
				Argv    []string `json:"argv"`
				Stdin   string   `json:"stdin"`
			} `json:"arguments"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var stdout, stderr bytes.Buffer
		status := 0
		if len(req.Arguments.Argv) > 0 {
			cmd := exec.Command(req.Arguments.Argv[0], req.Arguments.Argv[1:]...)
			cmd.Dir = homeDir
			cmd.Env = append(os.Environ(), "HOME="+homeDir)
			cmd.Stdin = strings.NewReader(req.Arguments.Stdin)
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					status = ee.ExitCode()
				} else {
					status = 1
				}
			}
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "op_exec_1",
			"capability": req.Capability,
			"state":      "succeeded",
			"result": map[string]any{
				"machine": req.Arguments.Machine,
				"status":  status,
				"stdout":  stdout.String(),
				"stderr":  stderr.String(),
			},
		})
	})
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return &bidiLocalExecFake{socket: sock, intents: filepath.Join(dir, "intents")}
}

func TestPlanTwoWayCASSync3WayAndConflicts(t *testing.T) {
	shaA1 := sha256HexBytes([]byte("a-v1"))
	shaA2 := sha256HexBytes([]byte("a-v2"))
	shaB1 := sha256HexBytes([]byte("b-v1"))
	shaB2 := sha256HexBytes([]byte("b-v2"))
	shaC1 := sha256HexBytes([]byte("c-v1"))
	shaC2 := sha256HexBytes([]byte("c-v2"))
	shaC3 := sha256HexBytes([]byte("c-v3"))
	shaD := sha256HexBytes([]byte("d-deleted"))
	shaNewL := sha256HexBytes([]byte("new-local"))
	shaNewG := sha256HexBytes([]byte("new-guest"))

	local := []casFileEntry{
		{Path: "a.txt", Size: 4, Mode: 0o644, SHA256: shaA2, Chunks: []string{shaA2}}, // changed locally
		{Path: "b.txt", Size: 4, Mode: 0o644, SHA256: shaB1, Chunks: []string{shaB1}}, // changed on guest
		{Path: "c.txt", Size: 4, Mode: 0o644, SHA256: shaC2, Chunks: []string{shaC2}}, // conflict (both changed)
		{Path: "d.txt", Size: 9, Mode: 0o644, SHA256: shaD, Chunks: []string{shaD}},   // deleted on guest
		{Path: "new_local.txt", Size: 9, Mode: 0o644, SHA256: shaNewL, Chunks: []string{shaNewL}},
	}
	guest := map[string]casFileEntry{
		"a.txt":         {Path: "a.txt", Size: 4, Mode: 0o644, SHA256: shaA1},
		"b.txt":         {Path: "b.txt", Size: 4, Mode: 0o644, SHA256: shaB2},
		"c.txt":         {Path: "c.txt", Size: 4, Mode: 0o644, SHA256: shaC3},
		"new_guest.txt": {Path: "new_guest.txt", Size: 9, Mode: 0o644, SHA256: shaNewG},
	}
	baseline := map[string]string{
		"a.txt": shaA1,
		"b.txt": shaB1,
		"c.txt": shaC1,
		"d.txt": shaD,
	}

	plan, err := planTwoWayCASSync(local, guest, baseline, bidiModeTwoWay, "fail", true, nil)
	if err != nil {
		t.Fatalf("planTwoWayCASSync fail: %v", err)
	}
	if len(plan.PushWrites) != 2 || len(plan.PullWrites) != 2 || len(plan.PullDeletes) != 1 || len(plan.Conflicts) != 1 {
		t.Fatalf("unexpected 3-way plan: %+v", plan)
	}
	if plan.Conflicts[0].Path != "c.txt" || plan.Conflicts[0].Reason != "both_modified" {
		t.Fatalf("unexpected conflict: %+v", plan.Conflicts[0])
	}

	// keep_both adds conflict copies to both push and pull without discarding either edit.
	keepPlan, err := planTwoWayCASSync(local, guest, baseline, bidiModeTwoWay, "keep_both", true, nil)
	if err != nil {
		t.Fatalf("planTwoWayCASSync keep_both: %v", err)
	}
	if len(keepPlan.PushWrites) != 3 || len(keepPlan.PullWrites) != 3 || len(keepPlan.Conflicts) != 1 {
		t.Fatalf("unexpected keep_both plan: %+v", keepPlan)
	}

	// Unsafe guest path is rejected before touching local disk.
	_, err = planTwoWayCASSync(nil, map[string]casFileEntry{
		"../escape": {Path: "../escape", Size: 1, Mode: 0o644, SHA256: shaA1},
	}, nil, bidiModePull, "fail", false, nil)
	if err == nil || !strings.Contains(err.Error(), "SW_TRANSFER_PATH_UNSAFE") {
		t.Fatalf("expected SW_TRANSFER_PATH_UNSAFE, got %v", err)
	}
}

func TestFSSyncPullAndTwoWayEndToEndWithLocalPythonGuest(t *testing.T) {
	homeDir := t.TempDir()
	f := startBidiLocalExecFakeDaemon(t, homeDir)
	guestRoot := filepath.Join(t.TempDir(), "guest")
	localRoot := filepath.Join(t.TempDir(), "local")
	if err := os.MkdirAll(guestRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(localRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	if err := os.WriteFile(filepath.Join(guestRoot, "from-guest.txt"), []byte("guest-v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localRoot, "from-local.txt"), []byte("local-v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) (string, error) {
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
		return stdout.String(), err
	}

	// 1. --two-way --plan inspects both sides without modifying either tree.
	out, err := run("fs", "sync", "local/vm-1", localRoot, guestRoot, "--two-way", "--plan", "-o", "json")
	if err != nil {
		t.Fatalf("two-way --plan: %v", err)
	}
	var planRec bidiSyncRecord
	if err := json.Unmarshal([]byte(out), &planRec); err != nil {
		t.Fatalf("decode plan: %v\n%s", err, out)
	}
	if !planRec.PlanOnly || planRec.Applied || planRec.Pushed != 1 || planRec.Pulled != 1 {
		t.Fatalf("unexpected plan record: %+v", planRec)
	}
	if _, err := os.Stat(filepath.Join(localRoot, "from-guest.txt")); !os.IsNotExist(err) {
		t.Fatalf("--plan must not write local files")
	}
	if _, err := os.Stat(filepath.Join(guestRoot, "from-local.txt")); !os.IsNotExist(err) {
		t.Fatalf("--plan must not write guest files")
	}

	// 2. --two-way apply syncs both directions cleanly.
	out, err = run("fs", "sync", "local/vm-1", localRoot, guestRoot, "--two-way", "-o", "json")
	if err != nil {
		t.Fatalf("two-way apply: %v", err)
	}
	var applyRec bidiSyncRecord
	if err := json.Unmarshal([]byte(out), &applyRec); err != nil {
		t.Fatalf("decode apply: %v\n%s", err, out)
	}
	if !applyRec.Applied || applyRec.Pushed != 1 || applyRec.Pulled != 1 {
		t.Fatalf("unexpected apply record: %+v", applyRec)
	}
	if got, _ := os.ReadFile(filepath.Join(localRoot, "from-guest.txt")); string(got) != "guest-v1\n" {
		t.Fatalf("pulled file mismatch: %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(guestRoot, "from-local.txt")); string(got) != "local-v1\n" {
		t.Fatalf("pushed file mismatch: %q", string(got))
	}

	// 3. Repeat --two-way is a zero-byte no-op.
	out, err = run("fs", "sync", "local/vm-1", localRoot, guestRoot, "--two-way", "-o", "json")
	if err != nil {
		t.Fatalf("two-way repeat: %v", err)
	}
	var repeatRec bidiSyncRecord
	if err := json.Unmarshal([]byte(out), &repeatRec); err != nil {
		t.Fatalf("decode repeat: %v\n%s", err, out)
	}
	if repeatRec.Pushed != 0 || repeatRec.Pulled != 0 || repeatRec.Unchanged != 2 || repeatRec.PayloadBytesSent != 0 || repeatRec.PayloadBytesPull != 0 {
		t.Fatalf("expected zero-byte repeat, got %+v", repeatRec)
	}

	// 4. Divergent edits trigger SW_TRANSFER_CONFLICT under --conflict=fail.
	if err := os.WriteFile(filepath.Join(localRoot, "from-guest.txt"), []byte("local-edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(guestRoot, "from-guest.txt"), []byte("guest-edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := run("fs", "sync", "local/vm-1", localRoot, guestRoot, "--two-way"); err == nil || !strings.Contains(err.Error(), "SW_TRANSFER_CONFLICT") {
		t.Fatalf("expected SW_TRANSFER_CONFLICT, got %v", err)
	}

	// 5. --two-way refuses --conflict=overwrite.
	if _, err := run("fs", "sync", "local/vm-1", localRoot, guestRoot, "--two-way", "--conflict", "overwrite"); err == nil || !strings.Contains(err.Error(), "SW_FS_SYNC_INVALID") {
		t.Fatalf("expected SW_FS_SYNC_INVALID for --two-way --conflict=overwrite, got %v", err)
	}

	// 6. --pull updates local directory from guest with --conflict=overwrite.
	out, err = run("fs", "sync", "local/vm-1", localRoot, guestRoot, "--pull", "--conflict", "overwrite", "-o", "json")
	if err != nil {
		t.Fatalf("pull overwrite: %v", err)
	}
	var pullRec bidiSyncRecord
	if err := json.Unmarshal([]byte(out), &pullRec); err != nil {
		t.Fatalf("decode pull: %v\n%s", err, out)
	}
	if !pullRec.Applied || pullRec.Pulled != 1 {
		t.Fatalf("unexpected pull record: %+v", pullRec)
	}
	if got, _ := os.ReadFile(filepath.Join(localRoot, "from-guest.txt")); string(got) != "guest-edit\n" {
		t.Fatalf("expected guest-edit after pull overwrite, got %q", string(got))
	}
}
