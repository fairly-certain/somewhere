package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

func TestRunRawCommandJSONProducesValidJSON(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "run", "-o", "json", "--", "sh", "-c", "printf 'hello-json\\n'")
	if err != nil {
		t.Fatalf("sw run -o json failed: %v\nstdout=%q", err, stdout)
	}
	var receipt runWorkloadReceipt
	if err := json.Unmarshal([]byte(stdout), &receipt); err != nil {
		t.Fatalf("sw run -o json emitted invalid JSON: %v\nstdout=%q", err, stdout)
	}
	if receipt.Mode != "raw" || receipt.Stdout != "hello-json\n" {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
}

func TestRunListReportsDeclaredWorkloadsAndPackageScripts(t *testing.T) {
	dir := t.TempDir()
	pkg := `{"name":"demo","scripts":{"hello":"echo hi","lint":"eslint ."}}`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "run", "--list", "--dir", dir, "-o", "json")
	if err != nil {
		t.Fatalf("sw run --list failed: %v\nstdout=%q", err, stdout)
	}
	var doc struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("invalid json: %v\nstdout=%q", err, stdout)
	}
	if doc.Scripts["hello"] != "echo hi" || doc.Scripts["lint"] != "eslint ." {
		t.Fatalf("unexpected scripts: %+v", doc.Scripts)
	}
}

func TestInitSetupAndStableBinaryResolution(t *testing.T) {
	noLock := t.TempDir()
	if err := os.WriteFile(filepath.Join(noLock, "package.json"), []byte(`{"name":"demo"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := detectRepoStack(noLock).Setup; got != "npm install" {
		t.Fatalf("without package-lock.json: Setup = %q, want %q", got, "npm install")
	}

	withLock := t.TempDir()
	if err := os.WriteFile(filepath.Join(withLock, "package.json"), []byte(`{"name":"demo"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withLock, "package-lock.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := detectRepoStack(withLock).Setup; got != "npm ci" {
		t.Fatalf("with package-lock.json: Setup = %q, want %q", got, "npm ci")
	}

	bin := resolveAbsoluteSomewhereBinary(initPlatformHooks{
		selfExe:  func() (string, error) { return "/home/u/.local/share/somewhere/releases/v1/linux-amd64/somewhere", nil },
		lookPath: func(string) (string, error) { return "/home/u/.local/bin/somewhere", nil },
		statPath: os.Stat,
	})
	if bin != "/home/u/.local/bin/somewhere" {
		t.Fatalf("resolveAbsoluteSomewhereBinary = %q, want stable PATH symlink", bin)
	}
}

func TestLogPrinterTailBuffersLastNLines(t *testing.T) {
	var out bytes.Buffer
	p := newLogPrinter(&out, false, false, []string{"api"})
	p.tailLimit = 2
	comp := "api"
	for _, msg := range []string{"line1", "line2", "line3", "line4"} {
		m := msg
		if err := p.frame(contract.OutputFrame{Kind: contract.OutputFrameKindLine, Component: &comp, Message: &m}); err != nil {
			t.Fatal(err)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("expected buffered frames before flushTail, got %q", out.String())
	}
	if err := p.flushTail(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "line3") || !strings.Contains(got, "line4") || strings.Contains(got, "line1") || strings.Contains(got, "line2") {
		t.Fatalf("unexpected tailed output: %q", got)
	}
}

func TestVerifyRemoteWorkspaceCleanFailsFastWhenStopped(t *testing.T) {
	cmd := &cobra.Command{Use: "down"}
	cmd.SetContext(t.Context())
	err := verifyRemoteWorkspaceClean(cmd, &globalOptions{format: output.Table}, daemonAccess{}, viewMachine{
		Machine:  "firecracker/stopped-box",
		Observed: "stopped",
	}, nil)
	if errorCode(err) != "SW_DOWN_WORKSPACE_STOPPED" {
		t.Fatalf("stopped machine destroy guard: got %v (code=%q), want SW_DOWN_WORKSPACE_STOPPED", err, errorCode(err))
	}
	if strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
		t.Fatalf("stopped workspace must not be mislabeled as SW_DOWN_DIRTY_WORKSPACE: %v", err)
	}
	if !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("expected stopped state in error message, got %q", err.Error())
	}
}

func TestDestroyProbeHonorsSomewhereManagedManifest(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	home := t.TempDir()
	stackDir := filepath.Join(home, "stack")
	repoDir := filepath.Join(stackDir, "frontends", "app")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Create a bare remote + clean cloned repo so unpushed/dirty checks pass.
	bareDir := filepath.Join(t.TempDir(), "app.git")
	runGit := func(dir string, args ...string) {
		t.Helper()
		c := exec.CommandContext(t.Context(), "git", args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit(t.TempDir(), "init", "--bare", bareDir)
	runGit(repoDir, "init")
	runGit(repoDir, "remote", "add", "origin", bareDir)
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(repoDir, "add", "README.md")
	runGit(repoDir, "commit", "-m", "init")
	runGit(repoDir, "push", "-u", "origin", "HEAD")

	// Provisioned files listed in .somewhere-managed must NOT trigger uninspected.
	if err := os.WriteFile(filepath.Join(stackDir, "stack.sh"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stackDir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stackDir, "logs", "mis.log"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stackDir, ".somewhere-managed"), []byte("# managed\nstack.sh\nlogs/\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runProbe := func() guestDestroyProbe {
		t.Helper()
		c := exec.CommandContext(t.Context(), "sh", "-c", guestDestroyProbeScript, "sw-destroy-probe", "/nonexistent-workspace")
		c.Env = append(os.Environ(), "HOME="+home)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("probe failed: %v\n%s", err, out)
		}
		var res guestDestroyProbe
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatalf("probe invalid json: %v\n%s", err, out)
		}
		return res
	}

	clean := runProbe()
	if len(clean.Uninspected) != 0 || len(clean.Repositories) != 1 {
		t.Fatalf("expected 0 uninspected and 1 repo with .somewhere-managed, got %+v", clean)
	}

	// An unlisted loose user file MUST still fail closed as uninspected!
	if err := os.WriteFile(filepath.Join(stackDir, "user-notes.txt"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirty := runProbe()
	if len(dirty.Uninspected) != 1 || dirty.Uninspected[0].Path != "stack/user-notes.txt" {
		t.Fatalf("expected unlisted user-notes.txt to be flagged uninspected, got %+v", dirty.Uninspected)
	}
}

func TestVerifyRemoteWorkspaceCleanHydratesSpilledOutputArtifact(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	schemaRaw := []byte(`{"properties":{"machine":{"type":"string"},"roots":{"type":"array"}},"type":"object"}`)
	schemaSum := sha256.Sum256(schemaRaw)
	schemaDigest := "sha256:" + hex.EncodeToString(schemaSum[:])

	var dirtyCount int
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"arguments": map[string]string{"daemon": "auth_test"}})
	})
	mux.HandleFunc("/v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authority": "auth_test",
			"position":  1,
			"rows": []map[string]any{
				{"capability": "workspace.git.observe.v1", "schema_in": schemaDigest, "availability": map[string]any{"available": true}},
			},
		})
	})
	mux.HandleFunc("/v1/schemas/", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"digest": schemaDigest, "schema": json.RawMessage(schemaRaw)})
	})
	spilledResult := map[string]any{"output_artifact": "art_spilled_git_observe"}
	opDoc := contract.Operation{
		ID:        "op_git_obs_1",
		Authority: contract.Authority{Daemon: "auth_test"},
		State:     contract.OperationStateSucceeded,
		Result:    &spilledResult,
	}
	mux.HandleFunc("/v1/intents", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(opDoc)
	})
	mux.HandleFunc("/v1/operations/op_git_obs_1", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(opDoc)
	})
	mux.HandleFunc("/v1/views/evidence", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("ref"); got != "art_spilled_git_observe" {
			http.Error(w, "unexpected ref "+got, http.StatusNotFound)
			return
		}
		subj := "sw:machine/boat/test-box/repo/app/checkout/main"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authority": "auth_test",
			"position":  1,
			"rows": []map[string]any{
				{"selector": "/machines_observed", "value": 1},
				{"selector": "/claims", "value": []map[string]any{
					{"subject": subj, "machine": "boat/test-box", "type": "checked_out", "object": "sw:repo/app/branch/main"},
					{"subject": subj, "machine": "boat/test-box", "type": "dirty", "object": dirtyCount},
					{"subject": subj, "machine": "boat/test-box", "type": "ahead", "object": 0},
				}},
			},
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	access := newDaemonAccess(sock, t.TempDir(), &bytes.Buffer{})
	cmd := &cobra.Command{Use: "down"}
	cmd.SetContext(t.Context())
	opts := &globalOptions{format: output.Table, nonInteractive: true}
	row := viewMachine{Machine: "boat/test-box", Observed: "running"}

	dirtyCount = 0
	if err := verifyRemoteWorkspaceClean(cmd, opts, access, row, []string{"/workspace/app"}); err != nil {
		t.Fatalf("clean spilled workspace.git.observe.v1 output should pass, got: %v", err)
	}

	dirtyCount = 2
	err = verifyRemoteWorkspaceClean(cmd, opts, access, row, []string{"/workspace/app"})
	if errorCode(err) != "SW_DOWN_DIRTY_WORKSPACE" {
		t.Fatalf("dirty spilled workspace.git.observe.v1 output should fail with SW_DOWN_DIRTY_WORKSPACE, got %v (code=%q)", err, errorCode(err))
	}
}
