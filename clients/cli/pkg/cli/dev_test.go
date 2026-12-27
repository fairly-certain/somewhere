package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type devHybridRunner struct {
	real    runner.ExecRunner
	calls   []runner.Command
	onForge func(runner.Command) (runner.Result, error)
}

func (r *devHybridRunner) Run(ctx context.Context, cmd runner.Command) (runner.Result, error) {
	r.calls = append(r.calls, cmd)
	if cmd.Name == "git" || cmd.Name == "tar" {
		return r.real.Run(ctx, cmd)
	}
	if r.onForge != nil {
		return r.onForge(cmd)
	}
	return runner.Result{}, nil
}

func (r *devHybridRunner) Replace(cmd runner.Command) error {
	return r.real.Replace(cmd)
}

func initDevTestRepo(t *testing.T) (repoDir, headSHA string) {
	t.Helper()
	dir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "test@local"},
		{"config", "user.name", "test"},
	} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"add", "README.md"},
		{"commit", "-qm", "init"},
	} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return dir, strings.TrimSpace(string(out))
}

func TestDevScriptSubcommandsInvokeExpectedScriptsAndArgs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		args       []string
		wantScript string
		wantArgs   []string
	}{
		{
			name:       "fanout preset stress",
			args:       []string{"dev", "fanout", "--pool", "forge-dev", "--preset", "stress", "--runs", "200", "--shards", "10", "--cmd", "echo ok", "--dry-run"},
			wantScript: remoteFanoutScript,
			wantArgs:   []string{"--pool", "forge-dev", "--preset", "stress", "--runs", "200", "--shards", "10", "--cmd", "echo ok", "--dry-run"},
		},
		{
			name:       "fanout explicit shards",
			args:       []string{"dev", "fanout", "--provider", "boat", "--no-sync", "--keep", "--", "echo a", "echo b"},
			wantScript: remoteFanoutScript,
			wantArgs:   []string{"--provider", "boat", "--no-sync", "--keep", "--", "echo a", "echo b"},
		},
		{
			name:       "matrix",
			args:       []string{"dev", "matrix", "--mode", "conform", "--bench-mode", "fullstack", "--providers", "boat,exe", "--dry-run"},
			wantScript: providerMatrixScript,
			wantArgs:   []string{"--mode", "conform", "--bench-mode", "fullstack", "--providers", "boat,exe", "--dry-run"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := &runner.Fake{}
			var out, errOut bytes.Buffer
			in := strings.NewReader("stdin-data")
			root := NewRootCommand(Dependencies{
				In:        in,
				Out:       &out,
				ErrOut:    &errOut,
				DevRunner: fake,
			})
			root.SetArgs(tc.args)
			if err := root.Execute(); err != nil {
				t.Fatalf("execute %v: %v", tc.args, err)
			}
			calls, _ := fake.Snapshot()
			if len(calls) != 1 {
				t.Fatalf("got %d runner calls, want 1", len(calls))
			}
			call := calls[0]
			if call.Name != "bash" {
				t.Fatalf("runner Name = %q, want bash", call.Name)
			}
			if len(call.Args) == 0 || filepath.Base(call.Args[0]) != tc.wantScript {
				t.Fatalf("script arg = %v, want basename %q", call.Args, tc.wantScript)
			}
			if gotArgs := call.Args[1:]; !reflect.DeepEqual(gotArgs, tc.wantArgs) {
				t.Fatalf("script args = %#v, want %#v", gotArgs, tc.wantArgs)
			}
			if call.Stdin != in || call.Stdout != &out || call.Stderr != &errOut || !call.Interactive {
				t.Fatal("expected stdio streams and interactive flag forwarded")
			}
		})
	}
}

func TestDevNativeSubcommandsJSONAndHumanOutput(t *testing.T) {
	repoDir, headSHA := initDevTestRepo(t)
	t.Chdir(repoDir)

	cfgPath := filepath.Join(t.TempDir(), "forge.yaml")
	cfgYAML := "instances:\n  - id: boat\n    kind: boat\n  - id: boat-dev\n    kind: boat\n    configuration:\n      from: old-snap\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	f := newFakeForged(t)
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/views/machines" {
			f.write(w, http.StatusOK, map[string]any{
				"contract_version": 8,
				"view":             "machines",
				"cursor":           f.authority + ":1:1",
				"coverage":         []any{},
				"rows": []any{
					map[string]any{"name": "rdev-orphan-9", "provider": "boat-dev", "state": "running"},
					map[string]any{"name": "int-9440", "provider": "firecracker", "state": "running"},
				},
				"omissions": map[string]any{"rows": 0},
			})
			return true
		}
		return false
	}

	runCLI := func(args ...string) (string, string, error) {
		var out, errOut bytes.Buffer
		root := NewRootCommand(Dependencies{
			Out:          &out,
			ErrOut:       &errOut,
			DaemonSocket: f.socket,
			IntentDir:    f.intents,
			DevRunner:    &devHybridRunner{},
		})
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), errOut.String(), err
	}

	stdout, _, err := runCLI("dev", "status", "-o", "json")
	if err != nil {
		t.Fatalf("dev status -o json: %v", err)
	}
	var st devStatusResult
	if err := json.Unmarshal([]byte(stdout), &st); err != nil || st.Bound {
		t.Fatalf("unexpected status: %+v err=%v", st, err)
	}

	stdout, _, err = runCLI("dev", "up", "--provider", "boat-dev", "--name", "cli-smoke", "--dry-run")
	if err != nil || !strings.Contains(stdout, "action=up target=boat-dev/cli-smoke") {
		t.Fatalf("dev up --dry-run: stdout=%q err=%v", stdout, err)
	}
	stdout, _, err = runCLI("dev", "up", "--provider", "boat-dev", "--name", "cli-smoke", "--dry-run", "-o", "json")
	if err != nil {
		t.Fatalf("dev up --dry-run -o json: %v", err)
	}
	var upRes devUpResult
	if err := json.Unmarshal([]byte(stdout), &upRes); err != nil || upRes.Target != "boat-dev/cli-smoke" || !upRes.DryRun {
		t.Fatalf("unexpected up json: %+v err=%v", upRes, err)
	}

	stdout, _, err = runCLI("dev", "sync", "--target", "boat-dev/cli-smoke", "--dry-run", "-o", "json")
	if err != nil {
		t.Fatalf("dev sync --dry-run -o json: %v", err)
	}
	var syncRes devSyncResult
	if err := json.Unmarshal([]byte(stdout), &syncRes); err != nil || syncRes.HeadSHA != headSHA || !syncRes.DryRun {
		t.Fatalf("unexpected sync json: %+v err=%v", syncRes, err)
	}

	stdout, _, err = runCLI("dev", "down", "--target", "boat-dev/cli-smoke", "--dry-run", "-o", "json")
	if err != nil {
		t.Fatalf("dev down --dry-run -o json: %v", err)
	}
	var downRes devDownResult
	if err := json.Unmarshal([]byte(stdout), &downRes); err != nil || downRes.Target != "boat-dev/cli-smoke" || !downRes.DryRun {
		t.Fatalf("unexpected down json: %+v err=%v", downRes, err)
	}

	stdout, _, err = runCLI("dev", "gc", "--dry-run", "-o", "json")
	if err != nil {
		t.Fatalf("dev gc --dry-run -o json: %v", err)
	}
	var gcRes devGCResult
	if err := json.Unmarshal([]byte(stdout), &gcRes); err != nil || !gcRes.DryRun || len(gcRes.Orphans) != 1 || gcRes.Orphans[0].Target != "boat-dev/rdev-orphan-9" {
		t.Fatalf("unexpected gc json: %+v err=%v", gcRes, err)
	}

	stdout, _, err = runCLI("--config", cfgPath, "dev", "snapshot", "refresh", "--instance", "boat-dev", "--dry-run", "-o", "json")
	if err != nil {
		t.Fatalf("dev snapshot refresh --dry-run -o json: %v", err)
	}
	var snapRes devSnapshotRefreshResult
	if err := json.Unmarshal([]byte(stdout), &snapRes); err != nil || !snapRes.DryRun || snapRes.BaseInstance != "boat" || snapRes.PreviousSnapshot != "old-snap" {
		t.Fatalf("unexpected snapshot refresh json: %+v err=%v", snapRes, err)
	}

	stdout, _, err = runCLI("dev", "pull-branch", "--target", "boat-dev/agent-1", "--branch", "lane/core/w1-context-id", "--prepare-worktree", "--dry-run")
	if err != nil || !strings.Contains(stdout, "action=pull-branch target=boat-dev/agent-1") || !strings.Contains(stdout, "core-w1-context-id") {
		t.Fatalf("unexpected pull-branch dry-run: stdout=%q err=%v", stdout, err)
	}
	stdout, _, err = runCLI("dev", "pull-branch", "--target", "boat-dev/agent-1", "--branch", "lane/core/w1-context-id", "--prepare-worktree", "--dry-run", "-o", "json")
	if err != nil {
		t.Fatalf("dev pull-branch -o json: %v", err)
	}
	var pullRes devPullBranchResult
	if err := json.Unmarshal([]byte(stdout), &pullRes); err != nil || !pullRes.DryRun || pullRes.Lane != "core" || !strings.HasSuffix(pullRes.WorktreePath, filepath.Join(".claude", "worktrees", "core-w1-context-id")) {
		t.Fatalf("unexpected pull-branch json: %+v err=%v", pullRes, err)
	}

	for _, badArgs := range [][]string{
		{"dev", "pull-branch", "--target", "boat-dev/agent-1", "--branch", "main", "--dry-run"},
		{"dev", "pull-branch", "--target", "boat-dev/agent-1", "--force", "--dry-run"},
		{"dev", "pull-branch", "--target", "boat-dev/agent-1", "--branch", "lane/core/w1-context-id", "--allow-dirty", "--prepare-worktree", "--dry-run"},
	} {
		if _, _, err := runCLI(badArgs...); err == nil || !strings.Contains(err.Error(), "SW_USAGE") {
			t.Fatalf("args %v: got err=%v, want SW_USAGE", badArgs, err)
		}
	}
}

func TestDevPropagatesExitCode(t *testing.T) {
	repoDir, headSHA := initDevTestRepo(t)
	t.Chdir(repoDir)
	if err := saveDevState(filepath.Join(repoDir, ".git", devStateFileName), devState{
		Target:       "boat-dev/box1",
		RepoDir:      devDefaultRepoDir,
		BaseSHA:      headSHA,
		WorktreePath: repoDir,
	}); err != nil {
		t.Fatal(err)
	}

	f := setupComputeFakeForged(t)
	f.capabilities = append(f.capabilities, capability.MachineExecV1)
	props := f.document["properties"].(map[string]any)
	for _, k := range []string{"machine", "host", "argv", "cwd", "dir", "stdin", "env", "tty", "cols", "rows"} {
		props[k] = map[string]any{"type": "string"}
	}
	digest, err := kernel.DigestOf(f.document)
	if err != nil {
		t.Fatal(err)
	}
	f.schema = string(digest)
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		if op.Capability == capability.MachineExecV1 {
			return map[string]any{"machine": "boat-dev/box1", "status": 7, "stderr": "boom\n"}, true
		}
		return nil, false
	}
	_, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "dev", "exec", "--", "false")
	if err == nil {
		t.Fatal("expected error from failing dev exec")
	}
	if got := clierror.ExitCode(err); got != 7 {
		t.Fatalf("ExitCode() = %d, want 7 (err=%v)", got, err)
	}
}

func TestDevRunAndExecRequireCommand(t *testing.T) {
	t.Parallel()
	for _, sub := range []string{"run", "exec"} {
		fake := &runner.Fake{}
		var out, errOut bytes.Buffer
		root := NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DevRunner: fake})
		root.SetArgs([]string{"dev", sub})
		if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "SW_USAGE") {
			t.Fatalf("dev %s without args: got err=%v, want SW_USAGE", sub, err)
		}
	}
}

func TestDevSnapshotRefreshRequiresInstance(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DevRunner: &runner.Fake{}})
	root.SetArgs([]string{"dev", "snapshot", "refresh"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "SW_USAGE") {
		t.Fatalf("dev snapshot refresh without --instance: got err=%v, want SW_USAGE", err)
	}
}

func TestDevSnapshotRefreshWireSequenceAndDevStatusJSONError(t *testing.T) {
	repoDir, headSHA := initDevTestRepo(t)
	t.Chdir(repoDir)

	cfgPath := filepath.Join(t.TempDir(), "forge.yaml")
	cfgYAML := "instances:\n  - id: boat\n    kind: boat\n  - id: boat-dev\n    kind: boat\n    configuration:\n      from: old-snap\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	f := setupComputeFakeForged(t)
	f.capabilities = append(f.capabilities, capability.MachineCreateV1, capability.MachineStopV1, capability.MachineCheckpointV1)
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		if op.Capability == capability.MachineCheckpointV1 {
			return map[string]any{"checkpoint": "snap-new-1"}, true
		}
		return map[string]any{"ok": true}, true
	}

	stdout, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "--config", cfgPath, "dev", "snapshot", "refresh", "--instance", "boat-dev", "-o", "json")
	if err != nil {
		t.Fatalf("dev snapshot refresh failed: %v", err)
	}
	wantCaps := []string{
		capability.MachineCreateV1,
		capability.MachineStopV1,
		capability.MachineCheckpointV1,
		capability.MachineDeleteV1,
	}
	if len(f.sent) != len(wantCaps) {
		t.Fatalf("got %d intents, want %d: %+v", len(f.sent), len(wantCaps), f.sent)
	}
	for i, want := range wantCaps {
		if f.sent[i].Capability != want {
			t.Fatalf("intent[%d] = %s, want %s", i, f.sent[i].Capability, want)
		}
	}
	wantTarget := "boat/forge-dev-snap-" + headSHA[:8]
	createArgs := f.sent[0].Arguments
	if createArgs["machine"] != wantTarget || createArgs["instance"] != "boat" {
		t.Fatalf("machine.create.v1 args = %+v, want machine=%q instance=%q", createArgs, wantTarget, "boat")
	}
	if _, hasProvider := createArgs["provider"]; hasProvider {
		t.Fatalf("machine.create.v1 must not send provider: %+v", createArgs)
	}
	if f.sent[1].Arguments["machine"] != wantTarget || f.sent[2].Arguments["machine"] != wantTarget {
		t.Fatalf("stop/checkpoint args must name %q: stop=%+v cp=%+v", wantTarget, f.sent[1].Arguments, f.sent[2].Arguments)
	}
	var snapRes devSnapshotRefreshResult
	if err := json.Unmarshal([]byte(stdout), &snapRes); err != nil || snapRes.NewSnapshot != "snap-new-1" || !snapRes.TempDestroyed {
		t.Fatalf("unexpected snapshot refresh result: %+v err=%v", snapRes, err)
	}

	// When machine.checkpoint.v1 returns machine.capture, prefer it over checkpoint op ID.
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		if op.Capability == capability.MachineCheckpointV1 {
			return map[string]any{
				"checkpoint": "op_cp_fallback",
				"machine":    map[string]any{"capture": "snap_capture_preferred"},
			}, true
		}
		return map[string]any{"ok": true}, true
	}
	stdoutCapture, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "--config", cfgPath, "dev", "snapshot", "refresh", "--instance", "boat-dev", "-o", "json")
	if err != nil {
		t.Fatalf("dev snapshot refresh (capture) failed: %v", err)
	}
	var snapResCapture devSnapshotRefreshResult
	if err := json.Unmarshal([]byte(stdoutCapture), &snapResCapture); err != nil || snapResCapture.NewSnapshot != "snap_capture_preferred" {
		t.Fatalf("expected NewSnapshot=snap_capture_preferred, got %+v err=%v", snapResCapture, err)
	}

	// Structured JSON error parity for dev status/down outside a Git repo.
	t.Chdir(t.TempDir())
	for _, sub := range []string{"status", "down"} {
		out, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", sub, "-o", "json")
		if err == nil || !strings.Contains(out, "SW_DEV_NOT_GIT") {
			t.Fatalf("dev %s -o json outside git repo: err=%v stdout=%q", sub, err, out)
		}
	}
}

func TestFindDevScriptUpward(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	script := filepath.Join(dir, "tools", "scripts", remoteDevScript)
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte("#!/usr/bin/env bash\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(dir, "cli", "internal", "cli")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	got, ok := findDevScriptUpward(nested, remoteDevScript)
	if !ok || got != script {
		t.Fatalf("findDevScriptUpward = (%q, %v), want (%q, true)", got, ok, script)
	}
	if _, ok := findDevScriptUpward(t.TempDir(), remoteDevScript); ok {
		t.Fatal("expected findDevScriptUpward to return false outside a Forge checkout")
	}
}

func setupDevExecFakeForged(t *testing.T) *fakeForged {
	t.Helper()
	f := setupComputeFakeForged(t)
	f.capabilities = append(f.capabilities, capability.MachineCreateV1, capability.MachineExecV1)
	props := f.document["properties"].(map[string]any)
	for _, k := range []string{"machine", "host", "cwd", "dir", "stdin", "env", "tty", "cols", "rows", "instance", "provider", "name", "resource_profile"} {
		props[k] = map[string]any{"type": "string"}
	}
	props["memory_mib"] = map[string]any{"type": "integer"}
	props["argv"] = map[string]any{"type": "array"}
	digest, err := kernel.DigestOf(f.document)
	if err != nil {
		t.Fatal(err)
	}
	f.schema = string(digest)
	return f
}

func opArgsMap(op *contract.Operation) map[string]any {
	if op == nil || op.Arguments == nil {
		return nil
	}
	return *op.Arguments
}

func TestDevDefaultRepoDirAndRemotePathExpansion(t *testing.T) {
	// 1. Unit assertions on defaultDevRepoDir and shellQuoteRemotePath.
	if got := defaultDevRepoDir("/tmp/My_Repo 123"); got != "~/workspace/my-repo-123" {
		t.Fatalf("defaultDevRepoDir = %q, want ~/workspace/my-repo-123", got)
	}
	if got := defaultDevRepoDir("/home/user/somewhere"); got != "~/workspace/somewhere" {
		t.Fatalf("defaultDevRepoDir(somewhere) = %q, want ~/workspace/somewhere", got)
	}
	if got := shellQuoteRemotePath("~/workspace/my-repo"); got != `"$HOME/"'workspace/my-repo'` {
		t.Fatalf("shellQuoteRemotePath(~/workspace/my-repo) = %q", got)
	}
	if got := shellQuoteRemotePath("~/workspace/a'b;$(id)"); got != `"$HOME/"'workspace/a'\''b;$(id)'` {
		t.Fatalf("shellQuoteRemotePath(injection) = %q", got)
	}
	if got := shellQuoteRemotePath("~"); got != `"$HOME"` {
		t.Fatalf("shellQuoteRemotePath(~) = %q", got)
	}
	if got := shellQuoteRemotePath("/workspace/custom"); got != `'/workspace/custom'` {
		t.Fatalf("shellQuoteRemotePath(/workspace/custom) = %q", got)
	}

	// 2. End-to-end dev up + dev exec + dev run verify non-root default dir and "$HOME/" expansion.
	parent := t.TempDir()
	repoDir := filepath.Join(parent, "Lazy_Probe")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "test@local"},
		{"config", "user.name", "test"},
	} {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "README.md"}, {"commit", "-qm", "init"}} {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	t.Chdir(repoDir)

	f := setupDevExecFakeForged(t)
	var execArgvs [][]string
	var execDirs []string
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		args := opArgsMap(op)
		switch op.Capability {
		case capability.MachineCreateV1:
			return map[string]any{"machine": args["machine"], "state": "running"}, true
		case capability.MachineExecV1:
			if rawArgv, ok := args["argv"].([]any); ok {
				argv := make([]string, 0, len(rawArgv))
				for _, item := range rawArgv {
					if s, ok := item.(string); ok {
						argv = append(argv, s)
					}
				}
				execArgvs = append(execArgvs, argv)
			}
			dir, _ := args["dir"].(string)
			execDirs = append(execDirs, dir)
			return map[string]any{"machine": args["machine"], "status": 0, "stdout": "ok\n"}, true
		}
		return nil, false
	}

	stdout, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "probe1")
	if err != nil {
		t.Fatalf("dev up failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	if len(execArgvs) != 1 {
		t.Fatalf("expected 1 sync exec call during dev up, got %d: %v", len(execArgvs), execArgvs)
	}
	syncScript := strings.Join(execArgvs[0], " ")
	wantQuoted := `"$HOME/"'workspace/lazy-probe'`
	if !strings.Contains(syncScript, `target="$HOME/${target#"~/"}"`) || !slices.Contains(execArgvs[0], "~/workspace/lazy-probe") {
		t.Fatalf("expected sync script to expand ~/ via $HOME, got: %s", syncScript)
	}
	if strings.Contains(syncScript, "/workspace/somewhere") || strings.Contains(syncScript, "'~/") {
		t.Fatalf("sync script must not hardcode /workspace/somewhere or single-quote ~/: %s", syncScript)
	}

	st, bound, err := loadDevState(filepath.Join(repoDir, ".git", devStateFileName))
	if err != nil || !bound || st.RepoDir != "~/workspace/lazy-probe" {
		t.Fatalf("unexpected saved dev state: bound=%v st=%+v err=%v", bound, st, err)
	}

	stdout, stderr, err = runCLIWithFake(t, f, &devHybridRunner{}, "dev", "exec", "--", "go", "test", "./...")
	if err != nil {
		t.Fatalf("dev exec failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
	}
	if len(execArgvs) != 2 {
		t.Fatalf("expected 2 total exec calls after dev exec, got %d", len(execArgvs))
	}
	if execDirs[1] != "" {
		t.Fatalf("dev exec must not pass literal ~/ in dir field, got %q", execDirs[1])
	}
	execScript := strings.Join(execArgvs[1], " ")
	if !strings.Contains(execScript, "cd "+wantQuoted+` && exec "$@"`) {
		t.Fatalf("expected dev exec to cd via $HOME expansion, got: %s", execScript)
	}
}

// swd refuses a request over 8 MiB, so the files of a first sync must not travel in one.
func TestDevSyncSendsALargeTreeInChunks(t *testing.T) {
	repoDir, _ := initDevTestRepo(t)
	big := make([]byte, 3<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	// Git quotes the second name in its line output, which once left the file behind.
	if err := os.Mkdir(filepath.Join(repoDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"big.bin": big, "sub/a.txt": []byte("a\n"), "ünïcode name.txt": []byte("x\n")} {
		if err := os.WriteFile(filepath.Join(repoDir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("git", "-C", repoDir, "add", "-A").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v %s", err, out)
	}

	guestHome, guestTmp := t.TempDir(), t.TempDir()
	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	access := newDaemonAccess(f.socket, t.TempDir(), io.Discard)
	send := func() {
		t.Helper()
		files := collectSyncFiles(t.Context(), runner.ExecRunner{}, repoDir, "")
		if _, err := syncFilesOverDaemon(t.Context(), access, "maybe", "boat/box", "~/work", repoDir, files); err != nil {
			t.Fatal(err)
		}
	}
	send()
	for i, args := range f.sent {
		if raw, _ := json.Marshal(args); len(raw) > 64<<10 {
			t.Errorf("intent %d is %d bytes, so the files are in the request", i, len(raw))
		}
	}
	for _, name := range []string{"README.md", "big.bin", "sub/a.txt", "ünïcode name.txt"} {
		want, _ := os.ReadFile(filepath.Join(repoDir, name))
		if got, err := os.ReadFile(filepath.Join(guestHome, "work", name)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("guest %s: %d bytes, want %d (%v)", name, len(got), len(want), err)
		}
	}
	assertNoSyncLeftovers(t, guestHome, guestTmp)

	// The archive names the folders too, or they would arrive writable by everyone.
	if info, err := os.Stat(filepath.Join(guestHome, "work", "sub")); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("guest folder: %v (%v), want 0755", info, err)
	}

	// A later sync of a small tree still costs one guest call.
	if err := os.Remove(filepath.Join(repoDir, "big.bin")); err != nil {
		t.Fatal(err)
	}
	before := len(f.sent)
	send()
	if calls := len(f.sent) - before; calls != 1 {
		t.Errorf("a small sync made %d guest calls, want 1", calls)
	}
}

func TestDevUpRollsBackSandboxOnInitialSyncFailure(t *testing.T) {
	repoDir, _ := initDevTestRepo(t)
	t.Chdir(repoDir)

	f := setupDevExecFakeForged(t)
	var deletedTargets []map[string]any
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		args := opArgsMap(op)
		switch op.Capability {
		case capability.MachineCreateV1:
			return map[string]any{"machine": args["machine"], "state": "running"}, true
		case capability.MachineExecV1:
			return map[string]any{
				"machine": args["machine"],
				"status":  1,
				"stderr":  "mkdir: cannot create directory '/workspace': Permission denied\n",
			}, true
		case capability.MachineDeleteV1:
			deletedTargets = append(deletedTargets, args)
			return map[string]any{"deleted": true}, true
		}
		return nil, false
	}

	_, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "orphan-guard")
	if errorCode(err) != "SW_DEV_SYNC_FAILED" {
		t.Fatalf("expected SW_DEV_SYNC_FAILED, got err=%v", err)
	}
	if len(deletedTargets) != 1 {
		t.Fatalf("expected 1 machine.delete.v1 rollback call, got %d: %+v", len(deletedTargets), deletedTargets)
	}
	if deletedTargets[0]["machine"] != "boat/orphan-guard" || deletedTargets[0]["force"] != true {
		t.Fatalf("unexpected rollback delete args: %+v", deletedTargets[0])
	}
	if _, statErr := os.Stat(filepath.Join(repoDir, ".git", devStateFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("dev state file must not be written when initial sync fails (statErr=%v)", statErr)
	}
}

func TestDevDefaultProviderFallback(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }
	floatPtr := func(v float64) *float64 { return &v }
	makeRow := func(instance, kind string, health contract.ProviderRowHealth, model contract.ProviderEconomicsBillingModel, rate float64, canStart *bool, catalogOnly *bool) contract.ProviderRow {
		tiers := []contract.PriceTier{{Size: "default", RunningUsdPerHour: rate}}
		return contract.ProviderRow{
			Instance:    instance,
			Kind:        kind,
			Health:      health,
			CatalogOnly: catalogOnly,
			Economics: &contract.ProviderEconomics{
				BillingModel: model,
				Tiers:        &tiers,
				Quotas:       &contract.ProviderQuotas{CanStart: canStart},
			},
		}
	}

	t.Run("prefers healthy boat-dev when configured", func(t *testing.T) {
		rows := []contract.ProviderRow{
			makeRow("exe", "exe", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelIncludedPool, 0.0, nil, nil),
			makeRow("boat", "boat", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelIncludedPool, 0.036, nil, nil),
			makeRow("boat-dev", "boat", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelIncludedPool, 0.036, nil, nil),
		}
		if got := selectDevDefaultProvider(rows); got != "boat-dev" {
			t.Fatalf("selectDevDefaultProvider = %q, want boat-dev", got)
		}
	})

	t.Run("falls back to cheapest healthy included_pool when boat-dev is absent", func(t *testing.T) {
		rows := []contract.ProviderRow{
			makeRow("local", "firecracker", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelLocalFree, 0.0, nil, nil),
			makeRow("modal", "modal", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelPayg, 0.010, nil, nil),
			makeRow("boat-big", "boat", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelIncludedPool, 0.144, nil, nil),
			makeRow("boat", "boat", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelIncludedPool, 0.036, nil, nil),
		}
		if got := selectDevDefaultProvider(rows); got != "boat" {
			t.Fatalf("selectDevDefaultProvider = %q, want boat", got)
		}
	})

	t.Run("skips unhealthy, blocked, catalog-only, and exhausted pools", func(t *testing.T) {
		exhausted := makeRow("boat-empty", "boat", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelIncludedPool, 0.010, nil, nil)
		exhausted.Economics.Allowance = &contract.ProviderAllowance{
			IncludedTotalUsd:     floatPtr(20.0),
			IncludedRemainingUsd: floatPtr(0.0),
		}
		rows := []contract.ProviderRow{
			makeRow("boat-dev", "boat", contract.ProviderRowHealthUnavailable, contract.ProviderEconomicsBillingModelIncludedPool, 0.036, nil, nil),
			makeRow("exe-blocked", "exe", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelIncludedPool, 0.0, boolPtr(false), nil),
			makeRow("exe-catalog", "exe", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelIncludedPool, 0.0, nil, boolPtr(true)),
			exhausted,
			makeRow("boat", "boat", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelIncludedPool, 0.036, boolPtr(true), nil),
		}
		if got := selectDevDefaultProvider(rows); got != "boat" {
			t.Fatalf("selectDevDefaultProvider = %q, want boat", got)
		}
	})

	t.Run("falls back to devDefaultProvider when no included_pool is available", func(t *testing.T) {
		rows := []contract.ProviderRow{
			makeRow("local", "firecracker", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelLocalFree, 0.0, nil, nil),
			makeRow("modal", "modal", contract.ProviderRowHealthOk, contract.ProviderEconomicsBillingModelPayg, 0.010, nil, nil),
		}
		if got := selectDevDefaultProvider(rows); got != devDefaultProvider {
			t.Fatalf("selectDevDefaultProvider = %q, want %q", got, devDefaultProvider)
		}
	})

	t.Run("dev up resolves cheapest healthy included_pool from providers view and forwards context", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		t.Chdir(repoDir)

		f := setupDevExecFakeForged(t)
		var seenContextHeader string
		f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/views/providers" {
				seenContextHeader = r.Header.Get(contextHTTPHeader)
				f.write(w, http.StatusOK, map[string]any{
					"contract_version": 8,
					"view":             "providers",
					"cursor":           f.authority + ":1:1",
					"coverage":         []any{},
					"rows": []any{
						map[string]any{
							"key": "local",
							"current": map[string]any{
								"instance": "local",
								"kind":     "firecracker",
								"health":   "ok",
								"economics": map[string]any{
									"billing_model": "local_free",
								},
							},
						},
						map[string]any{
							"key": "boat-big",
							"current": map[string]any{
								"instance": "boat-big",
								"kind":     "boat",
								"health":   "ok",
								"economics": map[string]any{
									"billing_model": "included_pool",
									"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.144}},
								},
							},
						},
						map[string]any{
							"key": "boat",
							"current": map[string]any{
								"instance": "boat",
								"kind":     "boat",
								"health":   "ok",
								"economics": map[string]any{
									"billing_model": "included_pool",
									"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.036}},
								},
							},
						},
					},
					"omissions": map[string]any{"rows": 0},
				})
				return true
			}
			return false
		}

		stdout, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "--context", "custom", "dev", "up", "--name", "auto-box", "--dry-run", "-o", "json")
		if err != nil {
			t.Fatalf("dev up --dry-run failed: %v\nstderr=%s", err, stderr)
		}
		var upRes devUpResult
		if err := json.Unmarshal([]byte(stdout), &upRes); err != nil {
			t.Fatalf("unmarshal devUpResult: %v\n%s", err, stdout)
		}
		if upRes.Provider != "boat" || upRes.Target != "boat/auto-box" {
			t.Fatalf("expected fallback to boat/auto-box, got %+v", upRes)
		}
		if seenContextHeader != "custom" {
			t.Fatalf("expected %s=custom when querying providers view, got %q", contextHTTPHeader, seenContextHeader)
		}
	})
}

func TestDevUpMemoryAndResourceProfile(t *testing.T) {
	repoDir, _ := initDevTestRepo(t)
	t.Chdir(repoDir)

	t.Run("forwards memory-mib to machine.create.v1 on boat", func(t *testing.T) {
		f := setupDevExecFakeForged(t)
		var createArgs []map[string]any
		f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
			args := opArgsMap(op)
			switch op.Capability {
			case capability.MachineCreateV1:
				createArgs = append(createArgs, args)
				return map[string]any{"machine": args["machine"], "state": "running"}, true
			case capability.MachineExecV1:
				return map[string]any{"machine": args["machine"], "status": 0}, true
			}
			return nil, false
		}

		stdout, stderr, err := runCLIWithFake(t, f, &devHybridRunner{},
			"dev", "up", "--provider", "boat", "--name", "big-box", "--memory-mib", "16384", "-o", "json")
		if err != nil {
			t.Fatalf("dev up failed: %v\nstdout=%s\nstderr=%s", err, stdout, stderr)
		}
		if len(createArgs) != 1 {
			t.Fatalf("expected 1 machine.create.v1 call, got %d", len(createArgs))
		}
		if got := createArgs[0]["memory_mib"]; got != float64(16384) {
			t.Fatalf("memory_mib = %#v, want 16384", got)
		}
		if _, hasProfile := createArgs[0]["resource_profile"]; hasProfile {
			t.Fatalf("resource_profile should be omitted when unset: %+v", createArgs[0])
		}
		var res devUpResult
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatalf("unmarshal devUpResult: %v\n%s", err, stdout)
		}
		if res.MemoryMiB != 16384 || res.ResourceProfile != "" {
			t.Fatalf("devUpResult = %+v, want MemoryMiB=16384 ResourceProfile=\"\"", res)
		}
	})

	t.Run("forwards resource-profile on guest-profile providers (firecracker) and omits memory_mib when unset", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			args    []string
			wantMem any
			wantRP  string
		}{
			{
				name:    "standard with memory override",
				args:    []string{"dev", "up", "--provider", "firecracker", "--name", "fc-std", "--memory-mib", "16384", "--resource-profile", "standard", "-o", "json"},
				wantMem: float64(16384),
				wantRP:  "standard",
			},
			{
				name:    "solver without memory override",
				args:    []string{"dev", "up", "--provider", "firecracker", "--name", "fc-solver", "--resource-profile", "solver", "-o", "json"},
				wantMem: nil,
				wantRP:  "solver",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := setupDevExecFakeForged(t)
				var createArgs []map[string]any
				f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
					args := opArgsMap(op)
					switch op.Capability {
					case capability.MachineCreateV1:
						createArgs = append(createArgs, args)
						return map[string]any{"machine": args["machine"], "state": "running"}, true
					case capability.MachineExecV1:
						return map[string]any{"machine": args["machine"], "status": 0}, true
					}
					return nil, false
				}

				stdout, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, tc.args...)
				if err != nil {
					t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
				}
				if len(createArgs) != 1 {
					t.Fatalf("expected 1 create call, got %d", len(createArgs))
				}
				if tc.wantMem == nil {
					if _, hasMem := createArgs[0]["memory_mib"]; hasMem {
						t.Fatalf("memory_mib should be omitted when unset: %+v", createArgs[0])
					}
				} else if got := createArgs[0]["memory_mib"]; got != tc.wantMem {
					t.Fatalf("memory_mib = %#v, want %#v", got, tc.wantMem)
				}
				if got := createArgs[0]["resource_profile"]; got != tc.wantRP {
					t.Fatalf("resource_profile = %#v, want %q", got, tc.wantRP)
				}
				var res devUpResult
				if err := json.Unmarshal([]byte(stdout), &res); err != nil {
					t.Fatalf("unmarshal devUpResult: %v\n%s", err, stdout)
				}
				if res.ResourceProfile != tc.wantRP {
					t.Fatalf("devUpResult.ResourceProfile = %q, want %q", res.ResourceProfile, tc.wantRP)
				}
			})
		}
	})

	t.Run("propagates daemon refusal when resource-profile is unsupported on provider (boat)", func(t *testing.T) {
		isolatedRepo, _ := initDevTestRepo(t)
		t.Chdir(isolatedRepo)

		f := setupDevExecFakeForged(t)
		f.lifecycleFailure = func(op *contract.Operation) *contract.ErrorDetail {
			if op.Capability == capability.MachineCreateV1 {
				return &contract.ErrorDetail{
					Code:    "SW_PROVIDER_ACTION_UNSUPPORTED",
					Message: "the boat instance takes no resource_profile: they name staged guest provisioning, which no verb composes yet",
				}
			}
			return nil
		}
		_, _, err := runCLIWithFake(t, f, &devHybridRunner{},
			"dev", "up", "--provider", "boat", "--name", "bad-profile-boat", "--resource-profile", "standard")
		if err == nil || !strings.Contains(errorCode(err), "SW_PROVIDER_ACTION_UNSUPPORTED") || !strings.Contains(err.Error(), "resource_profile") {
			t.Fatalf("expected SW_PROVIDER_ACTION_UNSUPPORTED refusal naming resource_profile, got %v (code=%q)", err, errorCode(err))
		}
		for _, p := range []string{
			filepath.Join(isolatedRepo, ".git", devStateFileName),
			filepath.Join(isolatedRepo, ".git", devHashManifestFileName),
		} {
			if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
				t.Fatalf("refused dev up must not write %s (statErr=%v)", p, statErr)
			}
		}
	})

	t.Run("dry-run renders sizing flags cleanly in text and json", func(t *testing.T) {
		f := setupDevExecFakeForged(t)
		stdout, stderr, err := runCLIWithFake(t, f, &devHybridRunner{},
			"dev", "up", "--provider", "firecracker", "--name", "dry-box", "--memory-mib", "16384", "--resource-profile", "standard", "--dry-run")
		if err != nil {
			t.Fatalf("dry-run text failed: %v\nstderr=%s", err, stderr)
		}
		if !strings.Contains(stdout, "memory_mib=16384") || !strings.Contains(stdout, "resource_profile=standard") {
			t.Fatalf("dry-run text missing sizing fields: %q", stdout)
		}
		if len(f.sent) != 0 {
			t.Fatalf("dry-run must not submit intents, got %d", len(f.sent))
		}

		stdoutJSON, stderr, err := runCLIWithFake(t, f, &devHybridRunner{},
			"dev", "up", "--provider", "firecracker", "--name", "dry-box", "--memory-mib", "16384", "--resource-profile", "standard", "--dry-run", "-o", "json")
		if err != nil {
			t.Fatalf("dry-run json failed: %v\nstderr=%s", err, stderr)
		}
		var res devUpResult
		if err := json.Unmarshal([]byte(stdoutJSON), &res); err != nil {
			t.Fatalf("unmarshal dry-run json: %v\n%s", err, stdoutJSON)
		}
		if res.MemoryMiB != 16384 || res.ResourceProfile != "standard" || !res.DryRun {
			t.Fatalf("unexpected dry-run json: %+v", res)
		}
	})

	t.Run("rejects invalid sizing values with SW_USAGE before calling swd", func(t *testing.T) {
		cases := [][]string{
			{"dev", "up", "--provider", "boat", "--name", "bad1", "--memory-mib", "-1"},
			{"dev", "up", "--provider", "boat", "--name", "bad2", "--memory-mib", "-4096"},
			{"dev", "up", "--provider", "boat", "--name", "bad3", "--memory-mib", "0"},
			{"dev", "up", "--provider", "firecracker", "--name", "bad4", "--resource-profile", "huge"},
			{"dev", "up", "--provider", "firecracker", "--name", "bad5", "--resource-profile", "Standard"},
			{"dev", "up", "--provider", "firecracker", "--name", "bad6", "--resource-profile", ""},
		}
		for _, args := range cases {
			f := setupDevExecFakeForged(t)
			_, _, err := runCLIWithFake(t, f, &devHybridRunner{}, args...)
			if errorCode(err) != "SW_USAGE" {
				t.Fatalf("args %v: got err=%v (code=%q), want SW_USAGE", args, err, errorCode(err))
			}
			if len(f.sent) != 0 {
				t.Fatalf("args %v: expected 0 intents submitted on usage error, got %d", args, len(f.sent))
			}
		}
	})
}

func setupDevGuestShellFakeForged(t *testing.T, guestHome, guestTmp string) (*fakeForged, *[]string) {
	t.Helper()
	f := setupDevExecFakeForged(t)
	var execLog []string
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		args := opArgsMap(op)
		switch op.Capability {
		case capability.MachineCreateV1:
			return map[string]any{"machine": args["machine"], "state": "running"}, true
		case capability.MachineDeleteV1:
			return map[string]any{"deleted": true}, true
		case capability.MachineExecV1:
			rawArgv, _ := args["argv"].([]any)
			argv := make([]string, len(rawArgv))
			for i, a := range rawArgv {
				argv[i], _ = a.(string)
			}
			execLog = append(execLog, strings.Join(argv, " "))
			stdinStr, _ := args["stdin"].(string)
			cmd := exec.Command(argv[0], argv[1:]...)
			cmd.Dir = guestHome
			cmd.Env = append(os.Environ(), "HOME="+guestHome, "TMPDIR="+guestTmp)
			cmd.Stdin = strings.NewReader(stdinStr)
			var outBuf, errBuf bytes.Buffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			err := cmd.Run()
			status := 0
			if err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					status = exitErr.ExitCode()
				} else {
					status = 1
				}
			}
			return map[string]any{
				"machine": args["machine"],
				"status":  status,
				"stdout":  outBuf.String(),
				"stderr":  errBuf.String(),
			}, true
		}
		return nil, false
	}
	return f, &execLog
}

func runGitInRepo(t *testing.T, repoDir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestDevSyncContentHashDeltaAndLifecycle(t *testing.T) {
	repoDir, _ := initDevTestRepo(t)
	// Seed 5 tracked files plus README.md.
	for i := 1; i <= 5; i++ {
		name := fmt.Sprintf("tracked_%d.txt", i)
		if err := os.WriteFile(filepath.Join(repoDir, name), []byte(fmt.Sprintf("orig-%d\n", i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGitInRepo(t, repoDir, "add", "-A")
	runGitInRepo(t, repoDir, "commit", "-qm", "seed tracked files")
	t.Chdir(repoDir)

	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	guestRepo := filepath.Join(guestHome, "workspace", "delta-repo")
	f, execLog := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

	runDev := func(args ...string) (string, string, error) {
		t.Helper()
		return runCLIWithFake(t, f, &devHybridRunner{}, args...)
	}

	// 1. sw dev up performs initial sync and writes private 0600 hash manifest beside sw-remote-dev.env.
	if _, stderr, err := runDev("dev", "up", "--provider", "boat", "--name", "delta-box", "--repo-dir", "~/workspace/delta-repo"); err != nil {
		t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
	}
	manifestPath := filepath.Join(repoDir, ".git", devHashManifestFileName)
	info, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatalf("hash manifest not created on dev up: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("hash manifest mode = %04o, want 0600", perm)
	}
	manifest, ok := loadDevHashManifest(manifestPath)
	if !ok || manifest.Target != "boat/delta-box" || manifest.RepoDir != "~/workspace/delta-repo" || len(manifest.Files) != 6 {
		t.Fatalf("unexpected initial manifest: ok=%v manifest=%+v", ok, manifest)
	}

	// 2. Dirty 10 files (5 tracked + 5 untracked) and sync once.
	dirtyFiles := make([]string, 0, 10)
	for i := 1; i <= 5; i++ {
		name := fmt.Sprintf("tracked_%d.txt", i)
		dirtyFiles = append(dirtyFiles, name)
		if err := os.WriteFile(filepath.Join(repoDir, name), []byte(fmt.Sprintf("dirty-%d\n", i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		name := fmt.Sprintf("sub/untracked_%d.txt", i)
		dirtyFiles = append(dirtyFiles, name)
		if err := os.WriteFile(filepath.Join(repoDir, filepath.FromSlash(name)), []byte(fmt.Sprintf("untracked-%d\n", i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out, stderr, err := runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("first dirty dev sync failed: %v\nstderr=%s", err, stderr)
	}
	var syncRes devSyncResult
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil {
		t.Fatalf("unmarshal sync result: %v\n%s", err, out)
	}
	if syncRes.Files != 10 || syncRes.Deleted != 0 || syncRes.Skipped != 0 {
		t.Fatalf("first dirty sync = %+v, want Files=10 Deleted=0 Skipped=0", syncRes)
	}

	// Pin an explicit past mtime on all 10 guest files so we can prove unchanged files are never clobbered.
	sentinelTime := time.Unix(1_700_000_000, 0)
	for _, rel := range dirtyFiles {
		guestPath := filepath.Join(guestRepo, filepath.FromSlash(rel))
		if err := os.Chtimes(guestPath, sentinelTime, sentinelTime); err != nil {
			t.Fatalf("chtimes %s: %v", guestPath, err)
		}
	}

	// 3. Repeat sync with unchanged dirty files -> 0 files uploaded, 0 archive/exec RPCs, mtimes preserved!
	beforeExecs := len(*execLog)
	out, stderr, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("repeat no-op dev sync failed: %v\nstderr=%s", err, stderr)
	}
	if gotExecs := len(*execLog) - beforeExecs; gotExecs != 0 {
		t.Fatalf("repeat unchanged dev sync made %d guest RPCs, want 0", gotExecs)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil {
		t.Fatalf("unmarshal repeat sync: %v", err)
	}
	if syncRes.Files != 0 || syncRes.Deleted != 0 || syncRes.Skipped != 10 {
		t.Fatalf("repeat sync = %+v, want Files=0 Deleted=0 Skipped=10", syncRes)
	}
	for _, rel := range dirtyFiles {
		st, statErr := os.Stat(filepath.Join(guestRepo, filepath.FromSlash(rel)))
		if statErr != nil || !st.ModTime().Equal(sentinelTime) {
			t.Fatalf("guest %s mtime clobbered: got=%v want=%v err=%v", rel, st.ModTime(), sentinelTime, statErr)
		}
	}

	// 4. Repeat via `sw dev run -- true` -> 0 sync RPCs (only the single command exec RPC runs!).
	beforeExecs = len(*execLog)
	if _, stderr, err := runDev("dev", "run", "--", "true"); err != nil {
		t.Fatalf("dev run failed: %v\nstderr=%s", err, stderr)
	}
	if gotExecs := len(*execLog) - beforeExecs; gotExecs != 1 {
		t.Fatalf("dev run with unchanged dirty files made %d guest RPCs, want 1 (command only)", gotExecs)
	}

	// 5. Modify ONLY 1 of the 10 dirty files -> only that 1 file is uploaded; other 9 mtimes stay intact.
	if err := os.WriteFile(filepath.Join(repoDir, "tracked_3.txt"), []byte("dirty-3-v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	beforeExecs = len(*execLog)
	out, stderr, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("single-edit dev sync failed: %v\nstderr=%s", err, stderr)
	}
	if gotExecs := len(*execLog) - beforeExecs; gotExecs != 1 {
		t.Fatalf("single-edit dev sync made %d guest RPCs, want 1", gotExecs)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil {
		t.Fatalf("unmarshal single-edit sync: %v", err)
	}
	if syncRes.Files != 1 || syncRes.Skipped != 9 {
		t.Fatalf("single-edit sync = %+v, want Files=1 Skipped=9", syncRes)
	}
	gotBody, err := os.ReadFile(filepath.Join(guestRepo, "tracked_3.txt"))
	if err != nil || string(gotBody) != "dirty-3-v2\n" {
		t.Fatalf("guest tracked_3.txt = %q (err=%v), want dirty-3-v2", string(gotBody), err)
	}
	for _, rel := range dirtyFiles {
		if rel == "tracked_3.txt" {
			continue
		}
		st, statErr := os.Stat(filepath.Join(guestRepo, filepath.FromSlash(rel)))
		if statErr != nil || !st.ModTime().Equal(sentinelTime) {
			t.Fatalf("unchanged guest %s mtime clobbered: got=%v want=%v err=%v", rel, st.ModTime(), sentinelTime, statErr)
		}
	}

	// 6. Mode-only change (chmod +x) triggers re-sync.
	if err := os.Chmod(filepath.Join(repoDir, "tracked_2.txt"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, stderr, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("chmod dev sync failed: %v\nstderr=%s", err, stderr)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil {
		t.Fatalf("unmarshal chmod sync: %v", err)
	}
	if syncRes.Files != 1 {
		t.Fatalf("chmod sync = %+v, want Files=1", syncRes)
	}
	if st, statErr := os.Stat(filepath.Join(guestRepo, "tracked_2.txt")); statErr != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("guest tracked_2.txt mode = %v (err=%v), want 0755", st.Mode().Perm(), statErr)
	}

	// 7. Symlink create, unchanged skip, retarget, and deletion.
	linkPath := filepath.Join(repoDir, "alias.txt")
	if err := os.Symlink("README.md", linkPath); err != nil {
		t.Fatal(err)
	}
	out, _, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("symlink create sync failed: %v", err)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 1 {
		t.Fatalf("symlink create sync = %+v (err=%v), want Files=1", syncRes, err)
	}
	if target, err := os.Readlink(filepath.Join(guestRepo, "alias.txt")); err != nil || target != "README.md" {
		t.Fatalf("guest alias.txt = %q (err=%v), want README.md", target, err)
	}
	beforeExecs = len(*execLog)
	if _, _, err := runDev("dev", "sync", "-o", "json"); err != nil {
		t.Fatalf("unchanged symlink sync failed: %v", err)
	}
	if len(*execLog)-beforeExecs != 0 {
		t.Fatalf("unchanged symlink sync should make 0 RPCs, got %d", len(*execLog)-beforeExecs)
	}
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("tracked_1.txt", linkPath); err != nil {
		t.Fatal(err)
	}
	out, _, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("symlink retarget sync failed: %v", err)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 1 {
		t.Fatalf("symlink retarget sync = %+v (err=%v), want Files=1", syncRes, err)
	}
	if target, err := os.Readlink(filepath.Join(guestRepo, "alias.txt")); err != nil || target != "tracked_1.txt" {
		t.Fatalf("guest retargeted alias.txt = %q (err=%v), want tracked_1.txt", target, err)
	}
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	out, _, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("symlink delete sync failed: %v", err)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Deleted != 1 || syncRes.Files != 0 {
		t.Fatalf("symlink delete sync = %+v (err=%v), want Deleted=1 Files=0", syncRes, err)
	}
	if _, err := os.Lstat(filepath.Join(guestRepo, "alias.txt")); !os.IsNotExist(err) {
		t.Fatalf("guest alias.txt should have been deleted, err=%v", err)
	}

	// 8. Revert a dirty tracked file back to HEAD -> hash differs from manifest so it IS re-synced!
	runGitInRepo(t, repoDir, "checkout", "--", "tracked_1.txt")
	out, stderr, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("revert-to-HEAD dev sync failed: %v\nstderr=%s", err, stderr)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 1 {
		t.Fatalf("revert-to-HEAD sync = %+v (err=%v), want Files=1", syncRes, err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "tracked_1.txt")); err != nil || string(got) != "orig-1\n" {
		t.Fatalf("guest tracked_1.txt after revert = %q (err=%v), want orig-1", string(got), err)
	}

	// 9. Delete a previously synced untracked file -> removed remotely; repeat sync makes 0 RPCs.
	if err := os.Remove(filepath.Join(repoDir, "sub", "untracked_1.txt")); err != nil {
		t.Fatal(err)
	}
	out, stderr, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("untracked delete sync failed: %v\nstderr=%s", err, stderr)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Deleted != 1 || syncRes.Files != 0 {
		t.Fatalf("untracked delete sync = %+v (err=%v), want Deleted=1 Files=0", syncRes, err)
	}
	if _, err := os.Lstat(filepath.Join(guestRepo, "sub", "untracked_1.txt")); !os.IsNotExist(err) {
		t.Fatalf("guest sub/untracked_1.txt should have been deleted, err=%v", err)
	}
	beforeExecs = len(*execLog)
	if _, _, err := runDev("dev", "sync", "-o", "json"); err != nil {
		t.Fatalf("post-delete no-op sync failed: %v", err)
	}
	if len(*execLog)-beforeExecs != 0 {
		t.Fatalf("post-delete no-op sync should make 0 RPCs, got %d", len(*execLog)-beforeExecs)
	}

	// 10. Delete a tracked file (uncommitted), verify remote deletion + no-op repeat + restore to HEAD re-syncs it.
	if err := os.Remove(filepath.Join(repoDir, "tracked_5.txt")); err != nil {
		t.Fatal(err)
	}
	out, stderr, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("tracked delete sync failed: %v\nstderr=%s", err, stderr)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Deleted != 1 || syncRes.Files != 0 {
		t.Fatalf("tracked delete sync = %+v (err=%v), want Deleted=1 Files=0", syncRes, err)
	}
	if _, err := os.Lstat(filepath.Join(guestRepo, "tracked_5.txt")); !os.IsNotExist(err) {
		t.Fatalf("guest tracked_5.txt should have been deleted, err=%v", err)
	}
	beforeExecs = len(*execLog)
	if _, _, err := runDev("dev", "sync", "-o", "json"); err != nil {
		t.Fatalf("post-tracked-delete no-op sync failed: %v", err)
	}
	if len(*execLog)-beforeExecs != 0 {
		t.Fatalf("post-tracked-delete no-op sync should make 0 RPCs, got %d", len(*execLog)-beforeExecs)
	}
	runGitInRepo(t, repoDir, "checkout", "--", "tracked_5.txt")
	out, stderr, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("tracked restore sync failed: %v\nstderr=%s", err, stderr)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 1 {
		t.Fatalf("tracked restore sync = %+v (err=%v), want Files=1", syncRes, err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "tracked_5.txt")); err != nil || string(got) != "orig-5\n" {
		t.Fatalf("guest tracked_5.txt after restore = %q (err=%v), want orig-5", string(got), err)
	}

	// 11. Committing already-synced edits advances BaseSHA with 0 daemon RPCs!
	runGitInRepo(t, repoDir, "add", "-A")
	runGitInRepo(t, repoDir, "commit", "-qm", "commit already-synced edits")
	newHead := runGitInRepo(t, repoDir, "rev-parse", "HEAD")
	beforeExecs = len(*execLog)
	out, stderr, err = runDev("dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("post-commit sync failed: %v\nstderr=%s", err, stderr)
	}
	if len(*execLog)-beforeExecs != 0 {
		t.Fatalf("committing already-synced files should make 0 RPCs, got %d", len(*execLog)-beforeExecs)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 0 || syncRes.Deleted != 0 || syncRes.HeadSHA != newHead {
		t.Fatalf("post-commit sync = %+v (err=%v), want Files=0 Deleted=0 HeadSHA=%s", syncRes, err, newHead)
	}
	st, bound, err := loadDevState(filepath.Join(repoDir, ".git", devStateFileName))
	if err != nil || !bound || st.BaseSHA != newHead {
		t.Fatalf("expected BaseSHA to advance to %s, got bound=%v st=%+v err=%v", newHead, bound, st, err)
	}

	// 12. --full forces a full resync of all files in the worktree (both `dev sync --full` and `dev run --full`).
	// Currently 6 original tracked files + 4 remaining sub/untracked_*.txt = 10 files.
	out, stderr, err = runDev("dev", "sync", "--full", "-o", "json")
	if err != nil {
		t.Fatalf("dev sync --full failed: %v\nstderr=%s", err, stderr)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil {
		t.Fatalf("unmarshal --full sync: %v\n%s", err, out)
	}
	if !syncRes.Full || syncRes.Files != 10 || syncRes.Skipped != 0 {
		t.Fatalf("dev sync --full = %+v, want Full=true Files=10 Skipped=0", syncRes)
	}
	beforeExecs = len(*execLog)
	if _, stderr, err := runDev("dev", "run", "--full", "--", "true"); err != nil {
		t.Fatalf("dev run --full failed: %v\nstderr=%s", err, stderr)
	}
	if gotExecs := len(*execLog) - beforeExecs; gotExecs != 3 {
		t.Fatalf("dev run --full made %d guest RPCs, want 3 (prepare + sync + command)", gotExecs)
	}

	// 13. sw dev down cleans up both sw-remote-dev.env and sw-remote-dev-hashes.json.
	if _, stderr, err := runDev("dev", "down"); err != nil {
		t.Fatalf("dev down failed: %v\nstderr=%s", err, stderr)
	}
	for _, p := range []string{filepath.Join(repoDir, ".git", devStateFileName), manifestPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("dev down must remove %s (stat err=%v)", p, err)
		}
	}
}

func TestDevSyncManifestFallbackFailureAndTargetMismatch(t *testing.T) {
	t.Run("partial failure after delete invalidates manifest so local restore still re-uploads", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("orig-a\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "b.txt"), []byte("orig-b\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, repoDir, "add", "-A")
		runGitInRepo(t, repoDir, "commit", "-qm", "add a and b")
		t.Chdir(repoDir)

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		guestRepo := filepath.Join(guestHome, "workspace", "fail-repo")
		f, _ := setupDevGuestShellFakeForged(t, guestHome, guestTmp)
		baseHandler := f.flatResult
		failUploads := false
		f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
			if op.Capability == capability.MachineExecV1 && failUploads {
				args := opArgsMap(op)
				rawArgv, _ := args["argv"].([]any)
				if len(rawArgv) >= 4 && rawArgv[3] == fsSyncArg0 {
					return map[string]any{"machine": args["machine"], "status": 1, "stderr": "disk full\n"}, true
				}
			}
			return baseHandler(op)
		}

		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "fail-box", "--repo-dir", "~/workspace/fail-repo"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}

		// Delete a.txt AND edit b.txt: delete succeeds on guest, upload fails!
		if err := os.Remove(filepath.Join(repoDir, "a.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "b.txt"), []byte("edited-b\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		failUploads = true
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); errorCode(err) != "SW_DEV_SYNC_FAILED" {
			t.Fatalf("expected SW_DEV_SYNC_FAILED on failed upload, got %v", err)
		}
		// Delete actually ran on guest before upload failed.
		if _, err := os.Lstat(filepath.Join(guestRepo, "a.txt")); !os.IsNotExist(err) {
			t.Fatalf("expected guest a.txt to be deleted before upload failure, err=%v", err)
		}
		// Manifest must invalidate both mutated paths (a.txt=deleted, b.txt=unknown) and keep them tracked.
		manifest, ok := loadDevHashManifest(filepath.Join(repoDir, ".git", devHashManifestFileName))
		if !ok {
			t.Fatal("expected pre-mutation manifest to remain valid JSON")
		}
		if manifest.Files["a.txt"].Kind != devSyncedKindDeleted {
			t.Fatalf("manifest a.txt = %+v, want Kind=deleted", manifest.Files["a.txt"])
		}
		if manifest.Files["b.txt"].Kind != devSyncedKindUnknown {
			t.Fatalf("manifest b.txt = %+v, want Kind=unknown", manifest.Files["b.txt"])
		}

		// User restores a.txt locally with its exact original content before retrying!
		runGitInRepo(t, repoDir, "checkout", "--", "a.txt")
		failUploads = false
		out, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "-o", "json")
		if err != nil {
			t.Fatalf("recovery sync failed: %v\nstderr=%s", err, stderr)
		}
		var syncRes devSyncResult
		if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 2 {
			t.Fatalf("recovery sync = %+v (err=%v), want Files=2 (both restored a.txt and edited b.txt)", syncRes, err)
		}
		if got, err := os.ReadFile(filepath.Join(guestRepo, "a.txt")); err != nil || string(got) != "orig-a\n" {
			t.Fatalf("guest a.txt after restore retry = %q (err=%v), want orig-a", string(got), err)
		}
		if got, err := os.ReadFile(filepath.Join(guestRepo, "b.txt")); err != nil || string(got) != "edited-b\n" {
			t.Fatalf("guest b.txt after retry = %q (err=%v), want edited-b", string(got), err)
		}
	})

	t.Run("saveDevState failure prevents manifest from claiming new BaseSHA", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		t.Chdir(repoDir)

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		f, _ := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "state-fail-box", "--repo-dir", "~/workspace/state-fail"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}
		origHead := runGitInRepo(t, repoDir, "rev-parse", "HEAD")

		if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("committed-v2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, repoDir, "add", "README.md")
		runGitInRepo(t, repoDir, "commit", "-qm", "v2")
		newHead := runGitInRepo(t, repoDir, "rev-parse", "HEAD")

		// Make stateFile unreplaceable by replacing sw-remote-dev.env with a directory? No, loadDevState
		// must still read it first; make .git/sw-remote-dev.env readable while pre-mutation manifest writes,
		// then verify atomicfile.Write fails when .git is read-only after upload (by locking .git right before).
		// Instead, replace .git/sw-remote-dev.env only if we simulate failure via a read-only dir when there are
		// no mutations (already synced before commit -> saveDevState runs directly!).
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("sync v2 failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("v3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Sync dirty v3 first, then commit v3 so next sync has 0 mutations and attempts saveDevState(newHead3).
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("sync dirty v3 failed: %v", err)
		}
		runGitInRepo(t, repoDir, "add", "README.md")
		runGitInRepo(t, repoDir, "commit", "-qm", "v3")
		headV3 := runGitInRepo(t, repoDir, "rev-parse", "HEAD")
		if headV3 == newHead || newHead == origHead {
			t.Fatalf("expected distinct commits: orig=%s v2=%s v3=%s", origHead, newHead, headV3)
		}

		gitDir := filepath.Join(repoDir, ".git")
		if err := os.Chmod(gitDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(gitDir, 0o700) })

		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err == nil {
			t.Fatal("expected error when saving sw-remote-dev.env fails")
		}
		manifest, ok := loadDevHashManifest(filepath.Join(gitDir, devHashManifestFileName))
		if !ok {
			t.Fatal("expected manifest to remain readable")
		}
		if manifest.BaseSHA != newHead {
			t.Fatalf("manifest.BaseSHA = %s, must stay at %s (not %s) when saveDevState fails", manifest.BaseSHA, newHead, headV3)
		}

		// Restore permissions and confirm retry advances both files cleanly.
		if err := os.Chmod(gitDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("retry after restoring permissions failed: %v\nstderr=%s", err, stderr)
		}
		st, bound, err := loadDevState(filepath.Join(gitDir, devStateFileName))
		if err != nil || !bound || st.BaseSHA != headV3 {
			t.Fatalf("state BaseSHA = %s (bound=%v err=%v), want %s", st.BaseSHA, bound, err, headV3)
		}
		manifest, ok = loadDevHashManifest(filepath.Join(gitDir, devHashManifestFileName))
		if !ok || manifest.BaseSHA != headV3 {
			t.Fatalf("manifest BaseSHA = %s (ok=%v), want %s", manifest.BaseSHA, ok, headV3)
		}
	})

	t.Run("missing or corrupt manifest converges reverted dirty files back to HEAD", func(t *testing.T) {
		for _, mode := range []string{"missing", "corrupt"} {
			t.Run(mode, func(t *testing.T) {
				repoDir, _ := initDevTestRepo(t)
				if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("clean-head\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				runGitInRepo(t, repoDir, "add", "tracked.txt")
				runGitInRepo(t, repoDir, "commit", "-qm", "add tracked")
				t.Chdir(repoDir)

				guestHome := t.TempDir()
				guestTmp := t.TempDir()
				guestRepo := filepath.Join(guestHome, "workspace", "fallback-repo")
				f, execLog := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

				if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "corrupt-box", "--repo-dir", "~/workspace/fallback-repo"); err != nil {
					t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
				}
				// Dirty tracked.txt and sync it to guest.
				if err := os.WriteFile(filepath.Join(repoDir, "tracked.txt"), []byte("dirty-copy\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
					t.Fatalf("initial dirty sync failed: %v", err)
				}
				if got, err := os.ReadFile(filepath.Join(guestRepo, "tracked.txt")); err != nil || string(got) != "dirty-copy\n" {
					t.Fatalf("guest tracked.txt = %q (err=%v), want dirty-copy", string(got), err)
				}

				// Revert tracked.txt back to HEAD AND break the manifest!
				runGitInRepo(t, repoDir, "checkout", "--", "tracked.txt")
				manifestPath := filepath.Join(repoDir, ".git", devHashManifestFileName)
				if mode == "corrupt" {
					if err := os.WriteFile(manifestPath, []byte("{corrupt json"), 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.Remove(manifestPath); err != nil {
						t.Fatal(err)
					}
				}

				// Full fallback convergence must overwrite dirty-copy on guest with clean-head!
				out, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "-o", "json")
				if err != nil {
					t.Fatalf("%s fallback sync failed: %v\nstderr=%s", mode, err, stderr)
				}
				var syncRes devSyncResult
				if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 2 || syncRes.Skipped != 0 {
					t.Fatalf("%s fallback sync = %+v (err=%v), want Files=2 Skipped=0", mode, syncRes, err)
				}
				if got, err := os.ReadFile(filepath.Join(guestRepo, "tracked.txt")); err != nil || string(got) != "clean-head\n" {
					t.Fatalf("guest tracked.txt after %s fallback = %q (err=%v), want clean-head", mode, string(got), err)
				}
				if _, ok := loadDevHashManifest(manifestPath); !ok {
					t.Fatalf("expected valid authoritative manifest after %s fallback", mode)
				}

				// Immediate repeat sync makes 0 RPCs.
				beforeExecs := len(*execLog)
				if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
					t.Fatalf("repeat sync after %s repair failed: %v", mode, err)
				}
				if len(*execLog)-beforeExecs != 0 {
					t.Fatalf("expected 0 RPCs after %s repair, got %d", mode, len(*execLog)-beforeExecs)
				}
			})
		}
	})

	t.Run("destination overrides do not inherit bound BaseSHA or overwrite bound manifest", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		if err := os.WriteFile(filepath.Join(repoDir, "clean.txt"), []byte("clean\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "editable.txt"), []byte("orig\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, repoDir, "add", "-A")
		runGitInRepo(t, repoDir, "commit", "-qm", "seed")
		t.Chdir(repoDir)

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		guestRepoA := filepath.Join(guestHome, "workspace", "repo-a")
		guestRepoAlt := filepath.Join(guestHome, "workspace", "repo-alt")
		f, _ := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "box-a", "--repo-dir", "~/workspace/repo-a"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "editable.txt"), []byte("dirty\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "ephemeral.txt"), []byte("temp\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("sync box-a failed: %v", err)
		}

		statePath := filepath.Join(repoDir, ".git", devStateFileName)
		manifestPath := filepath.Join(repoDir, ".git", devHashManifestFileName)
		stateBefore, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		manifestBefore, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatal(err)
		}

		// Override --target: must send ALL 4 worktree files (not pruned by box-a's BaseSHA) and leave bound files untouched.
		out, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "--target", "boat/box-b", "-o", "json")
		if err != nil {
			t.Fatalf("override --target sync failed: %v\nstderr=%s", err, stderr)
		}
		var syncRes devSyncResult
		if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 4 || syncRes.Skipped != 0 || syncRes.BaseSHA != "" {
			t.Fatalf("override --target sync = %+v (err=%v), want Files=4 Skipped=0 BaseSHA=\"\"", syncRes, err)
		}

		// Override --repo-dir: also sends ALL 4 worktree files into repo-alt and leaves bound files untouched.
		out, stderr, err = runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "--repo-dir", "~/workspace/repo-alt", "-o", "json")
		if err != nil {
			t.Fatalf("override --repo-dir sync failed: %v\nstderr=%s", err, stderr)
		}
		syncRes = devSyncResult{}
		if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 4 || syncRes.Skipped != 0 {
			t.Fatalf("override --repo-dir sync = %+v (err=%v), want Files=4 Skipped=0", syncRes, err)
		}
		if got, err := os.ReadFile(filepath.Join(guestRepoAlt, "clean.txt")); err != nil || string(got) != "clean\n" {
			t.Fatalf("guest repo-alt clean.txt = %q (err=%v), want clean", string(got), err)
		}

		stateAfter, _ := os.ReadFile(statePath)
		manifestAfter, _ := os.ReadFile(manifestPath)
		if !bytes.Equal(stateBefore, stateAfter) {
			t.Fatalf("bound sw-remote-dev.env was mutated by destination override:\nbefore=%s\nafter=%s", stateBefore, stateAfter)
		}
		if !bytes.Equal(manifestBefore, manifestAfter) {
			t.Fatalf("bound sw-remote-dev-hashes.json was mutated by destination override:\nbefore=%s\nafter=%s", manifestBefore, manifestAfter)
		}

		// Now revert editable.txt to HEAD and delete ephemeral.txt locally; returning to bound box-a must still detect both!
		runGitInRepo(t, repoDir, "checkout", "--", "editable.txt")
		if err := os.Remove(filepath.Join(repoDir, "ephemeral.txt")); err != nil {
			t.Fatal(err)
		}
		out, stderr, err = runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "-o", "json")
		if err != nil {
			t.Fatalf("return sync box-a failed: %v\nstderr=%s", err, stderr)
		}
		syncRes = devSyncResult{}
		if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != 1 || syncRes.Deleted != 1 {
			t.Fatalf("return sync box-a = %+v (err=%v), want Files=1 Deleted=1", syncRes, err)
		}
		if got, err := os.ReadFile(filepath.Join(guestRepoA, "editable.txt")); err != nil || string(got) != "orig\n" {
			t.Fatalf("guest repo-a editable.txt = %q (err=%v), want orig", string(got), err)
		}
		if _, err := os.Lstat(filepath.Join(guestRepoA, "ephemeral.txt")); !os.IsNotExist(err) {
			t.Fatalf("guest repo-a ephemeral.txt should have been deleted, err=%v", err)
		}
	})

	t.Run("remote delete never traverses intermediate symlinks", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		outside := t.TempDir()
		victim := filepath.Join(outside, "keep.txt")
		if err := os.WriteFile(victim, []byte("precious\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		guestRepo := filepath.Join(guestHome, "work")
		if err := os.MkdirAll(guestRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(guestRepo, "escape")); err != nil {
			t.Fatal(err)
		}

		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		access := newDaemonAccess(f.socket, t.TempDir(), io.Discard)
		if err := deleteRemoteFilesOverDaemon(t.Context(), access, "maybe", "boat/box", "~/work", []string{"escape/keep.txt"}); err != nil {
			t.Fatalf("deleteRemoteFilesOverDaemon returned error: %v", err)
		}
		if got, err := os.ReadFile(victim); err != nil || string(got) != "precious\n" {
			t.Fatalf("victim outside guest repo was modified or removed: got=%q err=%v", string(got), err)
		}
	})

	t.Run("dev up rollback leaves no hash manifest behind", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		t.Chdir(repoDir)

		f := setupDevExecFakeForged(t)
		f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
			args := opArgsMap(op)
			switch op.Capability {
			case capability.MachineCreateV1:
				return map[string]any{"machine": args["machine"], "state": "running"}, true
			case capability.MachineExecV1:
				return map[string]any{"machine": args["machine"], "status": 1, "stderr": "sync failed\n"}, true
			case capability.MachineDeleteV1:
				return map[string]any{"deleted": true}, true
			}
			return nil, false
		}
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "rollback-box"); errorCode(err) != "SW_DEV_SYNC_FAILED" {
			t.Fatalf("expected SW_DEV_SYNC_FAILED, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(repoDir, ".git", devHashManifestFileName)); !os.IsNotExist(statErr) {
			t.Fatalf("hash manifest must not exist after dev up rollback (statErr=%v)", statErr)
		}
	})
}

func TestDevSyncRenamesAndBranchSwitches(t *testing.T) {
	repoDir, _ := initDevTestRepo(t)
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if err := os.WriteFile(filepath.Join(repoDir, name), []byte("body-"+name+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGitInRepo(t, repoDir, "add", "-A")
	runGitInRepo(t, repoDir, "commit", "-qm", "seed")
	t.Chdir(repoDir)

	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	guestRepo := filepath.Join(guestHome, "workspace", "rename-repo")
	f, execLog := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

	if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "rename-box", "--repo-dir", "~/workspace/rename-repo"); err != nil {
		t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
	}

	// 1. Uncommitted git mv removes old path and uploads new path.
	runGitInRepo(t, repoDir, "mv", "a.txt", "a_moved.txt")
	out, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("uncommitted rename sync failed: %v\nstderr=%s", err, stderr)
	}
	var syncRes devSyncResult
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Deleted != 1 || syncRes.Files != 1 {
		t.Fatalf("uncommitted rename sync = %+v (err=%v), want Deleted=1 Files=1", syncRes, err)
	}
	if _, err := os.Lstat(filepath.Join(guestRepo, "a.txt")); !os.IsNotExist(err) {
		t.Fatalf("guest old path a.txt must be deleted after git mv, err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "a_moved.txt")); err != nil || string(got) != "body-a.txt\n" {
		t.Fatalf("guest a_moved.txt = %q (err=%v)", string(got), err)
	}
	beforeExecs := len(*execLog)
	if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
		t.Fatalf("post-rename no-op sync failed: %v", err)
	}
	if len(*execLog)-beforeExecs != 0 {
		t.Fatalf("post-rename no-op sync made %d RPCs, want 0", len(*execLog)-beforeExecs)
	}

	// 2. Committed git mv removes old path and uploads new path.
	runGitInRepo(t, repoDir, "commit", "-qm", "commit first mv")
	runGitInRepo(t, repoDir, "mv", "b.txt", "b_moved.txt")
	runGitInRepo(t, repoDir, "commit", "-qm", "commit second mv")
	out, stderr, err = runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "-o", "json")
	if err != nil {
		t.Fatalf("committed rename sync failed: %v\nstderr=%s", err, stderr)
	}
	syncRes = devSyncResult{}
	if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Deleted != 1 || syncRes.Files != 1 {
		t.Fatalf("committed rename sync = %+v (err=%v), want Deleted=1 Files=1", syncRes, err)
	}
	if _, err := os.Lstat(filepath.Join(guestRepo, "b.txt")); !os.IsNotExist(err) {
		t.Fatalf("guest old path b.txt must be deleted after committed git mv, err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "b_moved.txt")); err != nil || string(got) != "body-b.txt\n" {
		t.Fatalf("guest b_moved.txt = %q (err=%v)", string(got), err)
	}

	// 3. Branch switch back and forth converges additions, modifications, and deletions.
	origBranch := runGitInRepo(t, repoDir, "symbolic-ref", "--short", "HEAD")
	runGitInRepo(t, repoDir, "checkout", "-qb", "feature-x")
	if err := os.WriteFile(filepath.Join(repoDir, "feat.txt"), []byte("only-on-feature\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("feature-readme\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitInRepo(t, repoDir, "rm", "-q", "c.txt")
	runGitInRepo(t, repoDir, "add", "-A")
	runGitInRepo(t, repoDir, "commit", "-qm", "feature changes")

	if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
		t.Fatalf("feature branch sync failed: %v\nstderr=%s", err, stderr)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "feat.txt")); err != nil || string(got) != "only-on-feature\n" {
		t.Fatalf("guest feat.txt = %q (err=%v)", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "README.md")); err != nil || string(got) != "feature-readme\n" {
		t.Fatalf("guest README.md on feature = %q (err=%v)", string(got), err)
	}
	if _, err := os.Lstat(filepath.Join(guestRepo, "c.txt")); !os.IsNotExist(err) {
		t.Fatalf("guest c.txt should be deleted on feature branch, err=%v", err)
	}

	// Switch back to original branch: feat.txt deleted, c.txt restored, README.md reverted!
	runGitInRepo(t, repoDir, "checkout", "-q", origBranch)
	if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
		t.Fatalf("switch-back branch sync failed: %v\nstderr=%s", err, stderr)
	}
	if _, err := os.Lstat(filepath.Join(guestRepo, "feat.txt")); !os.IsNotExist(err) {
		t.Fatalf("guest feat.txt must be removed after switching back, err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "c.txt")); err != nil || string(got) != "body-c.txt\n" {
		t.Fatalf("guest c.txt must be restored after switching back: %q (err=%v)", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "README.md")); err != nil || string(got) != "hello\n" {
		t.Fatalf("guest README.md must match orig branch: %q (err=%v)", string(got), err)
	}
}

func TestDevSyncDirectoryFileTransitions(t *testing.T) {
	repoDir, _ := initDevTestRepo(t)
	if err := os.MkdirAll(filepath.Join(repoDir, "dir1", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "dir1", "nested", "leaf.txt"), []byte("leaf1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "dir2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "dir2", "child.txt"), []byte("child2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "file1"), []byte("plain-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitInRepo(t, repoDir, "add", "-A")
	runGitInRepo(t, repoDir, "commit", "-qm", "seed dirs and files")
	t.Chdir(repoDir)

	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	guestRepo := filepath.Join(guestHome, "workspace", "trans-repo")
	f, execLog := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

	if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "trans-box", "--repo-dir", "~/workspace/trans-repo"); err != nil {
		t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
	}

	// Simulate an untracked guest build artifact inside dir1 so rmdir alone would fail.
	if err := os.WriteFile(filepath.Join(guestRepo, "dir1", "guest-artifact.o"), []byte("obj"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Uncommitted dir -> file transition (triggers ENOTDIR on old child paths locally!).
	if err := os.RemoveAll(filepath.Join(repoDir, "dir1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "dir1"), []byte("now-a-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
		t.Fatalf("uncommitted dir->file sync failed: %v\nstderr=%s", err, stderr)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "dir1")); err != nil || string(got) != "now-a-file\n" {
		t.Fatalf("guest dir1 = %q (err=%v), want now-a-file", string(got), err)
	}

	// 2. Committed dir -> file transition.
	runGitInRepo(t, repoDir, "rm", "-rq", "dir2")
	if err := os.WriteFile(filepath.Join(repoDir, "dir2"), []byte("committed-file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitInRepo(t, repoDir, "add", "dir2")
	runGitInRepo(t, repoDir, "commit", "-qm", "dir2 to file")
	if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
		t.Fatalf("committed dir->file sync failed: %v\nstderr=%s", err, stderr)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "dir2")); err != nil || string(got) != "committed-file\n" {
		t.Fatalf("guest dir2 = %q (err=%v), want committed-file", string(got), err)
	}

	// 3. Tracked file -> dir transition.
	if err := os.Remove(filepath.Join(repoDir, "file1")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "file1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "file1", "inside.txt"), []byte("inside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
		t.Fatalf("file->dir sync failed: %v\nstderr=%s", err, stderr)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "file1", "inside.txt")); err != nil || string(got) != "inside\n" {
		t.Fatalf("guest file1/inside.txt = %q (err=%v), want inside", string(got), err)
	}

	// 4. Untracked file -> dir transition, then repeat no-op sync makes 0 RPCs.
	if err := os.WriteFile(filepath.Join(repoDir, "ufile"), []byte("u\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
		t.Fatalf("sync ufile failed: %v", err)
	}
	if err := os.Remove(filepath.Join(repoDir, "ufile")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "ufile"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "ufile", "child.txt"), []byte("uchild\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
		t.Fatalf("untracked file->dir sync failed: %v\nstderr=%s", err, stderr)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "ufile", "child.txt")); err != nil || string(got) != "uchild\n" {
		t.Fatalf("guest ufile/child.txt = %q (err=%v), want uchild", string(got), err)
	}
	beforeExecs := len(*execLog)
	if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
		t.Fatalf("repeat sync after transitions failed: %v", err)
	}
	if len(*execLog)-beforeExecs != 0 {
		t.Fatalf("repeat sync after transitions made %d RPCs, want 0", len(*execLog)-beforeExecs)
	}

	// 5. Conflict dir removal never follows symlinks at target or intermediate segments.
	outside := t.TempDir()
	keepFile := filepath.Join(outside, "do-not-delete.txt")
	if err := os.WriteFile(keepFile, []byte("safe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(guestRepo, "symdir")); err != nil {
		t.Fatal(err)
	}
	shellFake := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	access := newDaemonAccess(shellFake.socket, t.TempDir(), io.Discard)
	if err := prepareRemoteUploadTargetsOverDaemon(t.Context(), access, "maybe", "boat/trans-box", "~/workspace/trans-repo", []string{"symdir", "symdir/sub"}); err != nil {
		t.Fatalf("prepareRemoteUploadTargetsOverDaemon: %v", err)
	}
	if got, err := os.ReadFile(keepFile); err != nil || string(got) != "safe\n" {
		t.Fatalf("outside dir behind symlink was harmed: got=%q err=%v", string(got), err)
	}

	// 6. Surviving guest directory with missing manifest (B4+B5): replace tracked file with
	// dir + untracked child, sync, restore tracked file, delete manifest, sync -> succeeds!
	t.Run("surviving guest directory with missing manifest is cleared before restoring tracked file", func(t *testing.T) {
		rDir, _ := initDevTestRepo(t)
		if err := os.WriteFile(filepath.Join(rDir, "item"), []byte("original-tracked-file\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, rDir, "add", "item")
		runGitInRepo(t, rDir, "commit", "-qm", "add item file")
		t.Chdir(rDir)

		gHome := t.TempDir()
		gTmp := t.TempDir()
		gRepo := filepath.Join(gHome, "workspace", "surviving-dir")
		ff, _ := setupDevGuestShellFakeForged(t, gHome, gTmp)

		if _, stderr, err := runCLIWithFake(t, ff, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "surv-box", "--repo-dir", "~/workspace/surviving-dir"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}
		// Replace tracked file `item` with directory containing untracked child, and sync.
		if err := os.Remove(filepath.Join(rDir, "item")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(rDir, "item"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rDir, "item", "untracked.txt"), []byte("child\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, stderr, err := runCLIWithFake(t, ff, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("sync dir replacement failed: %v\nstderr=%s", err, stderr)
		}
		if st, err := os.Stat(filepath.Join(gRepo, "item")); err != nil || !st.IsDir() {
			t.Fatalf("expected guest item to be a directory after sync, st=%v err=%v", st, err)
		}

		// Restore original tracked file locally AND delete the manifest!
		if err := os.RemoveAll(filepath.Join(rDir, "item")); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, rDir, "checkout", "--", "item")
		if err := os.Remove(filepath.Join(rDir, ".git", devHashManifestFileName)); err != nil {
			t.Fatal(err)
		}

		// Sync must clear the surviving guest directory and restore regular file `item`.
		if _, stderr, err := runCLIWithFake(t, ff, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("sync after restoring tracked file with missing manifest failed: %v\nstderr=%s", err, stderr)
		}
		st, err := os.Lstat(filepath.Join(gRepo, "item"))
		if err != nil || !st.Mode().IsRegular() {
			t.Fatalf("expected guest item to be a regular file, st=%v err=%v", st, err)
		}
		if got, err := os.ReadFile(filepath.Join(gRepo, "item")); err != nil || string(got) != "original-tracked-file\n" {
			t.Fatalf("guest item = %q (err=%v), want original-tracked-file", string(got), err)
		}
	})

	// 7. Replacing a synced directory with a symlink does not trigger git check-ignore exit 128 (B5 part 2).
	t.Run("replacing synced directory with symlink succeeds without git check-ignore exit 128", func(t *testing.T) {
		rDir, _ := initDevTestRepo(t)
		if err := os.MkdirAll(filepath.Join(rDir, "other"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rDir, "other", "child.txt"), []byte("other-child\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, rDir, "add", "-A")
		runGitInRepo(t, rDir, "commit", "-qm", "add other dir")
		t.Chdir(rDir)

		gHome := t.TempDir()
		gTmp := t.TempDir()
		gRepo := filepath.Join(gHome, "workspace", "sym-replace")
		ff, execs := setupDevGuestShellFakeForged(t, gHome, gTmp)

		if _, stderr, err := runCLIWithFake(t, ff, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "sym-box", "--repo-dir", "~/workspace/sym-replace"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}
		// Sync untracked sub/child.txt so it lives in manifest.TrackedDirty.
		if err := os.MkdirAll(filepath.Join(rDir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rDir, "sub", "child.txt"), []byte("sub-child\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, stderr, err := runCLIWithFake(t, ff, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("sync sub/child.txt failed: %v\nstderr=%s", err, stderr)
		}

		// Replace sub/ locally with a symlink `sub -> other` (whose child.txt also exists!).
		if err := os.RemoveAll(filepath.Join(rDir, "sub")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other", filepath.Join(rDir, "sub")); err != nil {
			t.Fatal(err)
		}
		if _, stderr, err := runCLIWithFake(t, ff, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("sync after replacing sub/ with symlink failed: %v\nstderr=%s", err, stderr)
		}
		linkTarget, err := os.Readlink(filepath.Join(gRepo, "sub"))
		if err != nil || linkTarget != "other" {
			t.Fatalf("guest sub = %q (err=%v), want symlink -> other", linkTarget, err)
		}
		// Immediate repeat sync makes 0 RPCs.
		before := len(*execs)
		if _, _, err := runCLIWithFake(t, ff, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("repeat sync after symlink replace failed: %v", err)
		}
		if len(*execs)-before != 0 {
			t.Fatalf("repeat sync after symlink replace made %d RPCs, want 0", len(*execs)-before)
		}
	})
}

func TestDevSyncIgnoredFilesWarmUpSpecialNamesAndLargeDeleteBatch(t *testing.T) {
	t.Run("previously synced untracked file becoming gitignored is deleted and never re-uploaded", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		// Isolate from the host user's global core.excludesFile so test ignore patterns are hermetic.
		emptyExcludes := filepath.Join(t.TempDir(), "empty-excludes")
		if err := os.WriteFile(emptyExcludes, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, repoDir, "config", "core.excludesFile", emptyExcludes)
		t.Chdir(repoDir)

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		guestRepo := filepath.Join(guestHome, "workspace", "ignore-repo")
		f, _ := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "ignore-box", "--repo-dir", "~/workspace/ignore-repo"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "scratch.tmpext"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("sync scratch.tmpext failed: %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(guestRepo, "scratch.tmpext")); err != nil || string(got) != "v1\n" {
			t.Fatalf("guest scratch.tmpext = %q (err=%v)", string(got), err)
		}

		// Add *.tmpext to .gitignore and also modify scratch.tmpext locally!
		if err := os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte("*.tmpext\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "scratch.tmpext"), []byte("v2-ignored\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "-o", "json")
		if err != nil {
			t.Fatalf("post-gitignore sync failed: %v\nstderr=%s", err, stderr)
		}
		var syncRes devSyncResult
		if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Deleted != 1 || syncRes.Files != 1 {
			t.Fatalf("post-gitignore sync = %+v (err=%v), want Deleted=1 Files=1 (.gitignore only)", syncRes, err)
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, "scratch.tmpext")); !os.IsNotExist(err) {
			t.Fatalf("guest scratch.tmpext must be removed once ignored, err=%v", err)
		}

		// Even --full must NOT re-upload ignored scratch.tmpext!
		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "--full"); err != nil {
			t.Fatalf("full sync after gitignore failed: %v\nstderr=%s", err, stderr)
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, "scratch.tmpext")); !os.IsNotExist(err) {
			t.Fatalf("--full must not re-upload ignored scratch.tmpext, err=%v", err)
		}
	})

	t.Run("sw dev up deletes locally deleted tracked files from a warm snapshot guest", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		if err := os.WriteFile(filepath.Join(repoDir, "stale.txt"), []byte("old-tracked\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, repoDir, "add", "stale.txt")
		runGitInRepo(t, repoDir, "commit", "-qm", "add stale")
		t.Chdir(repoDir)

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		guestRepo := filepath.Join(guestHome, "workspace", "warm-repo")
		// Simulate warm snapshot already containing stale.txt before dev up runs.
		if err := os.MkdirAll(guestRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(guestRepo, "stale.txt"), []byte("old-tracked\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Delete stale.txt locally before running sw dev up.
		if err := os.Remove(filepath.Join(repoDir, "stale.txt")); err != nil {
			t.Fatal(err)
		}
		f, execLog := setupDevGuestShellFakeForged(t, guestHome, guestTmp)
		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "warm-box", "--repo-dir", "~/workspace/warm-repo"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, "stale.txt")); !os.IsNotExist(err) {
			t.Fatalf("sw dev up must delete locally deleted tracked file stale.txt from warm guest, err=%v", err)
		}
		beforeExecs := len(*execLog)
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("repeat sync after warm dev up failed: %v", err)
		}
		if len(*execLog)-beforeExecs != 0 {
			t.Fatalf("repeat sync after warm dev up made %d RPCs, want 0", len(*execLog)-beforeExecs)
		}
	})

	t.Run("handles leading/trailing spaces, dashes, quotes, non-ASCII, and newlines in upload and delete", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		t.Chdir(repoDir)

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		guestRepo := filepath.Join(guestHome, "workspace", "special-repo")
		f, execLog := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "special-box", "--repo-dir", "~/workspace/special-repo"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}

		weirdNames := []string{
			" leading.txt",
			"trailing.txt ",
			"-dash.txt",
			"q'u\"o$(id).txt",
			"ünïcode café.txt",
			"line1\nline2.txt",
		}
		for _, name := range weirdNames {
			if err := os.WriteFile(filepath.Join(repoDir, name), []byte("data:"+name), 0o644); err != nil {
				t.Fatalf("write %q: %v", name, err)
			}
		}
		out, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "-o", "json")
		if err != nil {
			t.Fatalf("weird filenames sync failed: %v\nstderr=%s", err, stderr)
		}
		var syncRes devSyncResult
		if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Files != len(weirdNames) {
			t.Fatalf("weird filenames sync = %+v (err=%v), want Files=%d", syncRes, err, len(weirdNames))
		}
		for _, name := range weirdNames {
			got, readErr := os.ReadFile(filepath.Join(guestRepo, name))
			if readErr != nil || string(got) != "data:"+name {
				t.Fatalf("guest %q = %q (err=%v)", name, string(got), readErr)
			}
		}

		// Repeat sync skips all weird filenames (0 RPCs).
		beforeExecs := len(*execLog)
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("repeat weird filenames sync failed: %v", err)
		}
		if len(*execLog)-beforeExecs != 0 {
			t.Fatalf("repeat weird filenames sync made %d RPCs, want 0", len(*execLog)-beforeExecs)
		}

		// Delete all weird filenames and confirm remote removal.
		for _, name := range weirdNames {
			if err := os.Remove(filepath.Join(repoDir, name)); err != nil {
				t.Fatalf("remove %q: %v", name, err)
			}
		}
		out, stderr, err = runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "-o", "json")
		if err != nil {
			t.Fatalf("weird filenames delete sync failed: %v\nstderr=%s", err, stderr)
		}
		syncRes = devSyncResult{}
		if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Deleted != len(weirdNames) {
			t.Fatalf("weird filenames delete sync = %+v (err=%v), want Deleted=%d", syncRes, err, len(weirdNames))
		}
		for _, name := range weirdNames {
			if _, err := os.Lstat(filepath.Join(guestRepo, name)); !os.IsNotExist(err) {
				t.Fatalf("guest %q should have been deleted, err=%v", name, err)
			}
		}
	})

	t.Run("failed --full sync preserves pending untracked deletion for both normal and --full retry", func(t *testing.T) {
		for _, retryWithFull := range []bool{false, true} {
			name := "retry_normal"
			if retryWithFull {
				name = "retry_full"
			}
			t.Run(name, func(t *testing.T) {
				repoDir, _ := initDevTestRepo(t)
				t.Chdir(repoDir)

				guestHome := t.TempDir()
				guestTmp := t.TempDir()
				guestRepo := filepath.Join(guestHome, "workspace", "full-fail-repo")
				f, execLog := setupDevGuestShellFakeForged(t, guestHome, guestTmp)
				baseHandler := f.flatResult
				failDeletes := false
				f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
					if op.Capability == capability.MachineExecV1 && failDeletes {
						args := opArgsMap(op)
						rawArgv, _ := args["argv"].([]any)
						if len(rawArgv) >= 4 && rawArgv[3] == "sw-dev-sync-delete" {
							return map[string]any{"machine": args["machine"], "status": 1, "stderr": "transient delete failure\n"}, true
						}
					}
					return baseHandler(op)
				}

				if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "full-fail-box", "--repo-dir", "~/workspace/full-fail-repo"); err != nil {
					t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
				}
				if err := os.WriteFile(filepath.Join(repoDir, "ephemeral.txt"), []byte("untracked\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
					t.Fatalf("initial sync failed: %v", err)
				}
				if _, err := os.Stat(filepath.Join(guestRepo, "ephemeral.txt")); err != nil {
					t.Fatalf("expected guest ephemeral.txt before delete: %v", err)
				}

				// Delete untracked file locally, then fail remote deletion during `sw dev sync --full`.
				if err := os.Remove(filepath.Join(repoDir, "ephemeral.txt")); err != nil {
					t.Fatal(err)
				}
				failDeletes = true
				if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "--full"); errorCode(err) != "SW_DEV_SYNC_FAILED" {
					t.Fatalf("expected SW_DEV_SYNC_FAILED when --full delete fails, got %v", err)
				}
				// Verify ephemeral.txt is still on guest and manifest persisted ForceFull + pending delete.
				if _, err := os.Stat(filepath.Join(guestRepo, "ephemeral.txt")); err != nil {
					t.Fatalf("expected guest ephemeral.txt still present after failed delete: %v", err)
				}
				manifest, ok := loadDevHashManifest(filepath.Join(repoDir, ".git", devHashManifestFileName))
				if !ok || !manifest.ForceFull || manifest.Files["ephemeral.txt"].Kind != devSyncedKindUnknown {
					t.Fatalf("pre-mutation --full manifest = %+v (ok=%v), want ForceFull=true and ephemeral.txt=unknown", manifest, ok)
				}

				// Retry (either normal `dev sync` or `dev sync --full`): must still delete guest ephemeral.txt!
				failDeletes = false
				retryArgs := []string{"dev", "sync", "-o", "json"}
				if retryWithFull {
					retryArgs = []string{"dev", "sync", "--full", "-o", "json"}
				}
				out, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, retryArgs...)
				if err != nil {
					t.Fatalf("retry %v failed: %v\nstderr=%s", retryArgs, err, stderr)
				}
				var syncRes devSyncResult
				if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Deleted != 1 {
					t.Fatalf("retry sync = %+v (err=%v), want Deleted=1", syncRes, err)
				}
				if _, err := os.Lstat(filepath.Join(guestRepo, "ephemeral.txt")); !os.IsNotExist(err) {
					t.Fatalf("guest ephemeral.txt must be deleted after retry, err=%v", err)
				}
				manifest, ok = loadDevHashManifest(filepath.Join(repoDir, ".git", devHashManifestFileName))
				if !ok || manifest.ForceFull {
					t.Fatalf("converged manifest after retry = %+v (ok=%v), want ForceFull=false", manifest, ok)
				}
				before := len(*execLog)
				if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
					t.Fatalf("post-retry no-op sync failed: %v", err)
				}
				if len(*execLog)-before != 0 {
					t.Fatalf("post-retry no-op sync made %d RPCs, want 0", len(*execLog)-before)
				}
			})
		}
	})

	t.Run("git rm --cached plus gitignore deletes remote file and never re-uploads on delta or --full", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		emptyExcludes := filepath.Join(t.TempDir(), "empty-excludes")
		if err := os.WriteFile(emptyExcludes, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, repoDir, "config", "core.excludesFile", emptyExcludes)
		if err := os.WriteFile(filepath.Join(repoDir, "secret.txt"), []byte("keep-local-only\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, repoDir, "add", "secret.txt")
		runGitInRepo(t, repoDir, "commit", "-qm", "track secret.txt initially")
		t.Chdir(repoDir)

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		guestRepo := filepath.Join(guestHome, "workspace", "rm-cached-repo")
		f, execLog := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "rm-cached-box", "--repo-dir", "~/workspace/rm-cached-repo"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}
		if _, err := os.Stat(filepath.Join(guestRepo, "secret.txt")); err != nil {
			t.Fatalf("expected guest secret.txt after dev up: %v", err)
		}

		// Untrack secret.txt while keeping it on disk AND ignore it in .gitignore.
		runGitInRepo(t, repoDir, "rm", "--cached", "-q", "secret.txt")
		if err := os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte("secret.txt\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Normal delta sync must delete secret.txt remotely and only upload .gitignore.
		out, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "-o", "json")
		if err != nil {
			t.Fatalf("delta sync after git rm --cached failed: %v\nstderr=%s", err, stderr)
		}
		var syncRes devSyncResult
		if err := json.Unmarshal([]byte(out), &syncRes); err != nil || syncRes.Deleted != 1 || syncRes.Files != 1 {
			t.Fatalf("delta sync after git rm --cached = %+v (err=%v), want Deleted=1 Files=1 (.gitignore only)", syncRes, err)
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, "secret.txt")); !os.IsNotExist(err) {
			t.Fatalf("guest secret.txt must be deleted after git rm --cached + .gitignore, err=%v", err)
		}
		// Local secret.txt must still exist untouched.
		if got, err := os.ReadFile(filepath.Join(repoDir, "secret.txt")); err != nil || string(got) != "keep-local-only\n" {
			t.Fatalf("local secret.txt was altered: %q err=%v", string(got), err)
		}

		// Immediate repeat sync makes 0 RPCs.
		before := len(*execLog)
		if _, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("repeat sync after git rm --cached failed: %v", err)
		}
		if len(*execLog)-before != 0 {
			t.Fatalf("repeat sync after git rm --cached made %d RPCs, want 0", len(*execLog)-before)
		}

		// --full must ALSO never re-upload secret.txt!
		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "--full"); err != nil {
			t.Fatalf("--full sync after git rm --cached failed: %v\nstderr=%s", err, stderr)
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, "secret.txt")); !os.IsNotExist(err) {
			t.Fatalf("--full must never re-upload git rm --cached + gitignored secret.txt, err=%v", err)
		}
	})

	t.Run("pathspec-like filenames (glob brackets and :(glob) prefix) follow exact git ignore membership", func(t *testing.T) {
		repoDir, _ := initDevTestRepo(t)
		emptyExcludes := filepath.Join(t.TempDir(), "empty-excludes")
		if err := os.WriteFile(emptyExcludes, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, repoDir, "config", "core.excludesFile", emptyExcludes)

		// Track AGENTS.md and literal AGENT[S].md initially.
		if err := os.WriteFile(filepath.Join(repoDir, "AGENTS.md"), []byte("tracked-agents\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "AGENT[S].md"), []byte("bracket-file\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitInRepo(t, repoDir, "--literal-pathspecs", "add", "--", "AGENTS.md", "AGENT[S].md")
		runGitInRepo(t, repoDir, "commit", "-qm", "track AGENTS.md and literal AGENT[S].md")
		t.Chdir(repoDir)

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		guestRepo := filepath.Join(guestHome, "workspace", "pathspec-repo")
		f, _ := setupDevGuestShellFakeForged(t, guestHome, guestTmp)

		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "up", "--provider", "boat", "--name", "pathspec-box", "--repo-dir", "~/workspace/pathspec-repo"); err != nil {
			t.Fatalf("dev up failed: %v\nstderr=%s", err, stderr)
		}

		// Sync untracked :(glob) files first before ignoring one of them.
		if err := os.WriteFile(filepath.Join(repoDir, ":(glob)ignored.txt"), []byte("glob-ignored\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, ":(glob)kept.txt"), []byte("glob-kept\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("initial :(glob) sync failed: %v\nstderr=%s", err, stderr)
		}
		if _, err := os.Stat(filepath.Join(guestRepo, ":(glob)ignored.txt")); err != nil {
			t.Fatalf("expected :(glob)ignored.txt on guest before gitignore: %v", err)
		}
		if _, err := os.Stat(filepath.Join(guestRepo, ":(glob)kept.txt")); err != nil {
			t.Fatalf("expected :(glob)kept.txt on guest before gitignore: %v", err)
		}

		// Now `git rm --cached AGENT[S].md`, add `*` + `!:(*kept*)` (actually explicit un-ignore
		// for `:(glob)kept.txt` and `.gitignore`) so AGENT[S].md and :(glob)ignored.txt are ignored
		// while AGENTS.md remains tracked and :(glob)kept.txt stays non-ignored!
		runGitInRepo(t, repoDir, "--literal-pathspecs", "rm", "--cached", "-q", "--", "AGENT[S].md")
		gitignoreBody := "*\n!.gitignore\n!:(glob)kept.txt\n"
		if err := os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte(gitignoreBody), 0o644); err != nil {
			t.Fatal(err)
		}

		// Normal delta sync must NOT fail with exit 128, must delete AGENT[S].md and :(glob)ignored.txt,
		// and must keep AGENTS.md and :(glob)kept.txt!
		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync"); err != nil {
			t.Fatalf("delta sync with pathspec filenames failed: %v\nstderr=%s", err, stderr)
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, "AGENT[S].md")); !os.IsNotExist(err) {
			t.Fatalf("guest AGENT[S].md must be deleted after git rm --cached + wildcard gitignore, err=%v", err)
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, ":(glob)ignored.txt")); !os.IsNotExist(err) {
			t.Fatalf("guest :(glob)ignored.txt must be deleted once ignored, err=%v", err)
		}
		if got, err := os.ReadFile(filepath.Join(guestRepo, "AGENTS.md")); err != nil || string(got) != "tracked-agents\n" {
			t.Fatalf("guest tracked AGENTS.md = %q (err=%v), want tracked-agents", string(got), err)
		}
		if got, err := os.ReadFile(filepath.Join(guestRepo, ":(glob)kept.txt")); err != nil || string(got) != "glob-kept\n" {
			t.Fatalf("guest non-ignored :(glob)kept.txt = %q (err=%v), want glob-kept", string(got), err)
		}

		// --full must ALSO never re-upload AGENT[S].md or :(glob)ignored.txt, while keeping AGENTS.md and :(glob)kept.txt!
		if _, stderr, err := runCLIWithFake(t, f, &devHybridRunner{}, "dev", "sync", "--full"); err != nil {
			t.Fatalf("--full sync with pathspec filenames failed: %v\nstderr=%s", err, stderr)
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, "AGENT[S].md")); !os.IsNotExist(err) {
			t.Fatalf("--full must never re-upload ignored AGENT[S].md, err=%v", err)
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, ":(glob)ignored.txt")); !os.IsNotExist(err) {
			t.Fatalf("--full must never re-upload ignored :(glob)ignored.txt, err=%v", err)
		}
		if got, err := os.ReadFile(filepath.Join(guestRepo, ":(glob)kept.txt")); err != nil || string(got) != "glob-kept\n" {
			t.Fatalf("guest :(glob)kept.txt after --full = %q (err=%v), want glob-kept", string(got), err)
		}
	})

	t.Run("large deletion batches split across multiple guest exec calls", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		guestRepo := filepath.Join(guestHome, "work")
		if err := os.MkdirAll(filepath.Join(guestRepo, "many"), 0o755); err != nil {
			t.Fatal(err)
		}
		count := devDeleteBatchMaxArgs + 15
		paths := make([]string, 0, count)
		for i := range count {
			rel := fmt.Sprintf("many/file_%04d.txt", i)
			paths = append(paths, rel)
			if err := os.WriteFile(filepath.Join(guestRepo, filepath.FromSlash(rel)), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		access := newDaemonAccess(f.socket, t.TempDir(), io.Discard)
		if err := deleteRemoteFilesOverDaemon(t.Context(), access, "maybe", "boat/box", "~/work", paths); err != nil {
			t.Fatalf("large batch delete failed: %v", err)
		}
		if len(f.sent) < 2 {
			t.Fatalf("expected >= 2 batched exec intents for %d files, got %d", count, len(f.sent))
		}
		for _, rel := range paths {
			if _, err := os.Lstat(filepath.Join(guestRepo, filepath.FromSlash(rel))); !os.IsNotExist(err) {
				t.Fatalf("guest %s was not deleted in large batch (err=%v)", rel, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(guestRepo, "many")); !os.IsNotExist(err) {
			t.Fatalf("expected empty parent dir many/ to be pruned (err=%v)", err)
		}
	})
}
