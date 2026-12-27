package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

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
	for _, k := range []string{"machine", "host", "cwd", "dir", "stdin", "env", "tty", "cols", "rows", "instance", "provider", "name"} {
		props[k] = map[string]any{"type": "string"}
	}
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
