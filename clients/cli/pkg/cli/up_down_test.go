package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestDownResidualRateAndDirtyRemoteGuard(t *testing.T) {
	shortenAskPendingGraceForTest(t)
	remoteMachineRows := []map[string]any{
		{"source": "boat", "current": map[string]any{
			"host": "local", "machine": "boat/demo", "provider_instance": "boat", "observed": "running",
			"fleet": map[string]any{"name": "demo", "provider": "boat", "state": "running"},
		}},
	}

	t.Run("down prints post-stop residual rate from provider economics", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["machines"] = remoteMachineRows
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{
				"instance": "boat", "kind": "boat", "health": "ok",
				"capabilities": []any{capability.MachineStopV1, capability.MachineDeleteV1},
				"economics": map[string]any{
					"billing_model": "payg",
					"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.15, "stopped_usd_per_day": 0.48}},
				},
			}},
		}
		stdout, _, err := f.run(nil, "down", "demo")
		if err != nil {
			t.Fatalf("down demo failed: %v", err)
		}
		if !strings.Contains(stdout, "$0.02/hr") || !strings.Contains(stdout, "$0.48/day") {
			t.Fatalf("expected residual rate in stdout, got:\n%s", stdout)
		}
		if len(f.submitted) != 1 || f.submitted[0].Capability != capability.MachineStopV1 {
			t.Fatalf("expected machine.stop.v1, got %+v", f.submitted)
		}
	})

	t.Run("ephemeral provider without stop exits non-zero naming down --destroy without destroying", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["machines"] = []map[string]any{
			{"source": "modal", "current": map[string]any{
				"host": "local", "machine": "modal/demo", "provider_instance": "modal", "observed": "running",
				"fleet": map[string]any{"name": "demo", "provider": "modal", "state": "running"},
			}},
		}
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{
				"instance": "modal", "kind": "modal", "health": "ok",
				"capabilities": []any{capability.MachineDeleteV1},
				"constraints":  map[string]any{"persistence": "ephemeral"},
			}},
		}
		_, _, err := f.run(nil, "down", "demo")
		if err == nil || !strings.Contains(err.Error(), "SW_DOWN_STOP_UNSUPPORTED") || !strings.Contains(err.Error(), "down demo --destroy") {
			t.Fatalf("expected SW_DOWN_STOP_UNSUPPORTED naming down --destroy, got %v", err)
		}
		if len(f.submitted) != 0 {
			t.Fatalf("must NEVER destroy implicitly without --destroy: %+v", f.submitted)
		}
	})

	t.Run("down --destroy requires live workspace.git.observe.v1 exact-machine clean+pushed proof", func(t *testing.T) {
		// 1. workspace.git.observe.v1 absent -> MUST fail closed even if facts has checkout.changed=0!
		fNoObserve := startTwelveVerbFakeDaemon(t)
		fNoObserve.views["machines"] = remoteMachineRows
		fNoObserve.views["facts"] = []map[string]any{
			{"current": map[string]any{"source": "guest:boat/demo", "field": "checkout.changed", "value": 0, "status": "checked"}},
		}
		if _, _, err := fNoObserve.run(nil, "down", "demo", "--destroy"); err == nil || !strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
			t.Fatalf("missing workspace.git.observe.v1 must fail closed even with facts checkout.changed=0, got %v", err)
		}

		// 2. Empty provider machine is STILL guarded when --force is omitted.
		fEmptyProv := startTwelveVerbFakeDaemon(t)
		fEmptyProv.views["machines"] = []map[string]any{
			{"current": map[string]any{
				"host": "local", "machine": "demo", "observed": "running",
				"fleet": map[string]any{"name": "demo", "state": "running"},
			}},
		}
		if _, _, err := fEmptyProv.run(nil, "down", "demo", "--destroy"); err == nil || !strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
			t.Fatalf("machine with empty provider must still fail closed on --destroy without --force, got %v", err)
		}

		// 3. Rejects: empty claims (non-git workspace), substring-only machine match (demo-other),
		//    empty machine identity, stale claims, dirty>0, ahead>0, detached HEAD.
		expiredAt := time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339)
		refuseCases := []struct {
			name   string
			result map[string]any
		}{
			{
				name:   "non-git workspace (0 checkouts)",
				result: map[string]any{"machines_observed": 1, "claims": []any{}, "probe_errors": []any{}},
			},
			{
				name: "substring machine mismatch (demo-other vs demo)",
				result: map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/demo-other/repo/app/checkout/main", "resource": "machine/demo-other", "type": "dirty", "object": map[string]any{"kind": "value", "value": 0}},
						map[string]any{"subject": "machine/demo-other/repo/app/checkout/main", "resource": "machine/demo-other", "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				},
			},
			{
				name: "empty machine identity rejected",
				result: map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"type": "dirty", "object": map[string]any{"kind": "value", "value": 0}},
						map[string]any{"type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				},
			},
			{
				name: "stale expired claims ignored",
				result: map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "dirty", "stale_at": expiredAt, "object": map[string]any{"kind": "value", "value": 0}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "ahead", "stale_at": expiredAt, "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				},
			},
			{
				name: "dirty > 0 rejected",
				result: map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "dirty", "object": map[string]any{"kind": "value", "value": 2}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				},
			},
			{
				name: "ahead > 0 (unpushed commits) rejected",
				result: map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "dirty", "object": map[string]any{"kind": "value", "value": 0}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "ahead", "object": map[string]any{"kind": "value", "value": 1}},
					},
					"probe_errors": []any{},
				},
			},
			{
				name: "negative dirty (-1) rejected",
				result: map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "checked_out", "object": map[string]any{"subject": "machine/demo/repo/app/branch/main"}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "dirty", "object": map[string]any{"kind": "value", "value": -1}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				},
			},
			{
				name: "fractional dirty (0.5) rejected",
				result: map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "checked_out", "object": map[string]any{"subject": "machine/demo/repo/app/branch/main"}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "dirty", "object": map[string]any{"kind": "value", "value": 0.5}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				},
			},
			{
				name: "missing checked_out branch claim rejected",
				result: map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "dirty", "object": map[string]any{"kind": "value", "value": 0}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				},
			},
			{
				name: "detached HEAD rejected",
				result: map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "checked_out", "object": map[string]any{"subject": "machine/demo/repo/app/commit/abc123"}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "dirty", "object": map[string]any{"kind": "value", "value": 0}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				},
			},
		}

		for _, tc := range refuseCases {
			t.Run(tc.name, func(t *testing.T) {
				f := startTwelveVerbFakeDaemon(t)
				f.views["machines"] = remoteMachineRows
				f.enableCapability(capability.WorkspaceGitObserveV1)
				f.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
					if in.Capability == capability.WorkspaceGitObserveV1 {
						return contract.OperationStateSucceeded, tc.result
					}
					return contract.OperationStateSucceeded, map[string]any{"ok": true}
				}
				if _, _, err := f.run(nil, "down", "demo", "--destroy"); err == nil || !strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
					t.Fatalf("%s: expected SW_DOWN_DIRTY_WORKSPACE, got %v", tc.name, err)
				}
				if len(f.submitted) != 1 || f.submitted[0].Capability != capability.WorkspaceGitObserveV1 {
					t.Fatalf("%s: must not call machine.delete.v1: %+v", tc.name, f.submitted)
				}
			})
		}

		// 4. --force succeeds and lists active billing offloads.
		fForce := startTwelveVerbFakeDaemon(t)
		fForce.views["machines"] = remoteMachineRows
		fForce.operations = []contract.Operation{
			{ID: "op_01JOFFLOADRUNNING00000001", Capability: capability.OffloadRunV1, State: contract.OperationStateRunning},
		}
		stdout, _, err := fForce.run(nil, "down", "demo", "--destroy", "--force", "--yes")
		if err != nil {
			t.Fatalf("down --destroy --force failed: %v", err)
		}
		if !strings.Contains(stdout, "op_01JOFFLOADRUNNING00000001") {
			t.Fatalf("expected active billing offload listed in output, got:\n%s", stdout)
		}
		if len(fForce.submitted) != 1 || fForce.submitted[0].Capability != capability.MachineDeleteV1 || fForce.submitted[0].Arguments["force"] != true {
			t.Fatalf("expected machine.delete.v1 with force=true, got %+v", fForce.submitted)
		}

		// 5. Exact-machine affirmative clean (dirty=0, ahead=0, AND live checked_out branch) succeeds without --force.
		fClean := startTwelveVerbFakeDaemon(t)
		fClean.views["machines"] = remoteMachineRows
		fClean.enableCapability(capability.WorkspaceGitObserveV1)
		fClean.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			if in.Capability == capability.WorkspaceGitObserveV1 {
				return contract.OperationStateSucceeded, map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "checked_out", "object": map[string]any{"subject": "machine/demo/repo/app/branch/main"}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "dirty", "object": map[string]any{"kind": "value", "value": 0}},
						map[string]any{"subject": "machine/demo/repo/app/checkout/main", "resource": "machine/demo", "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				}
			}
			return contract.OperationStateSucceeded, map[string]any{"ok": true}
		}
		if _, _, err := fClean.run(nil, "down", "demo", "--destroy", "--yes"); err != nil {
			t.Fatalf("exact-machine clean workspace should destroy without --force, got %v", err)
		}
		if len(fClean.submitted) != 2 || fClean.submitted[0].Capability != capability.WorkspaceGitObserveV1 || fClean.submitted[1].Capability != capability.MachineDeleteV1 {
			t.Fatalf("expected workspace.git.observe.v1 followed by machine.delete.v1, got %+v", fClean.submitted)
		}
		if roots, _ := fClean.submitted[0].Arguments["roots"].([]any); len(roots) == 0 || roots[0] != "/workspace" {
			t.Fatalf("workspace.git.observe.v1 must pass explicit /workspace root, got %+v", fClean.submitted[0].Arguments)
		}

		// 6. Project workspace --destroy passes /workspace/<slug> in roots and refuses if only an unrelated clean repo ($HOME/src/other) is observed.
		projDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(projDir, "somewhere.toml"), []byte("[workspace]\nname = \"my-proj\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		projMachine := resolveProjectMachineName(projDir, nil)
		// Compute with parsed manifest so name matches "my-proj-<hash>".
		projManifest, err := os.ReadFile(filepath.Join(projDir, "somewhere.toml"))
		if err != nil || len(projManifest) == 0 {
			t.Fatal(err)
		}
		_ = projMachine
		projMachineSlug := inferProjectWorkspaceTarget(projDir)
		projRows := []map[string]any{
			{"source": "boat", "current": map[string]any{
				"host": "local", "machine": "boat/" + projMachineSlug, "provider_instance": "boat", "observed": "running",
				"fleet": map[string]any{"name": projMachineSlug, "provider": "boat", "state": "running"},
			}},
		}

		// Unrelated clean repo under $HOME/src/other while /workspace/my-proj is absent -> MUST REFUSE!
		fWrongRepo := startTwelveVerbFakeDaemon(t)
		fWrongRepo.views["machines"] = projRows
		fWrongRepo.enableCapability(capability.WorkspaceGitObserveV1)
		fWrongRepo.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			if in.Capability == capability.WorkspaceGitObserveV1 {
				return contract.OperationStateSucceeded, map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/" + projMachineSlug + "/repo/other/checkout/main", "resource": "machine/" + projMachineSlug, "type": "path", "object": map[string]any{"kind": "value", "value": "/home/dev/src/other"}},
						map[string]any{"subject": "machine/" + projMachineSlug + "/repo/other/checkout/main", "resource": "machine/" + projMachineSlug, "type": "checked_out", "object": map[string]any{"subject": "machine/" + projMachineSlug + "/repo/other/branch/main"}},
						map[string]any{"subject": "machine/" + projMachineSlug + "/repo/other/checkout/main", "resource": "machine/" + projMachineSlug, "type": "dirty", "object": map[string]any{"kind": "value", "value": 0}},
						map[string]any{"subject": "machine/" + projMachineSlug + "/repo/other/checkout/main", "resource": "machine/" + projMachineSlug, "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				}
			}
			return contract.OperationStateSucceeded, map[string]any{"ok": true}
		}
		if _, _, err := fWrongRepo.run(nil, "down", "--dir", projDir, "--destroy"); err == nil || !strings.Contains(err.Error(), "SW_DOWN_DIRTY_WORKSPACE") {
			t.Fatalf("clean $HOME/src/other without /workspace/my-proj must refuse destroy, got %v", err)
		}
		if len(fWrongRepo.submitted) != 1 || fWrongRepo.submitted[0].Capability != capability.WorkspaceGitObserveV1 {
			t.Fatalf("must not delete when project checkout missing: %+v", fWrongRepo.submitted)
		}
		rootsGot, _ := fWrongRepo.submitted[0].Arguments["roots"].([]any)
		if len(rootsGot) != 1 || rootsGot[0] != "/workspace" {
			t.Fatalf("workspace.git.observe.v1 roots must collapse to non-overlapping [/workspace], got %+v", rootsGot)
		}

		// Clean project checkout at /workspace/my-proj -> succeeds without --force.
		fProjClean := startTwelveVerbFakeDaemon(t)
		fProjClean.views["machines"] = projRows
		fProjClean.enableCapability(capability.WorkspaceGitObserveV1)
		fProjClean.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			if in.Capability == capability.WorkspaceGitObserveV1 {
				return contract.OperationStateSucceeded, map[string]any{
					"machines_observed": 1,
					"claims": []any{
						map[string]any{"subject": "machine/" + projMachineSlug + "/repo/my-proj/checkout/main", "resource": "machine/" + projMachineSlug, "type": "path", "object": map[string]any{"kind": "value", "value": "/workspace/my-proj"}},
						map[string]any{"subject": "machine/" + projMachineSlug + "/repo/my-proj/checkout/main", "resource": "machine/" + projMachineSlug, "type": "checked_out", "object": map[string]any{"subject": "machine/" + projMachineSlug + "/repo/my-proj/branch/main"}},
						map[string]any{"subject": "machine/" + projMachineSlug + "/repo/my-proj/checkout/main", "resource": "machine/" + projMachineSlug, "type": "dirty", "object": map[string]any{"kind": "value", "value": 0}},
						map[string]any{"subject": "machine/" + projMachineSlug + "/repo/my-proj/checkout/main", "resource": "machine/" + projMachineSlug, "type": "ahead", "object": map[string]any{"kind": "value", "value": 0}},
					},
					"probe_errors": []any{},
				}
			}
			return contract.OperationStateSucceeded, map[string]any{"ok": true}
		}
		if _, _, err := fProjClean.run(nil, "down", "--dir", projDir, "--destroy", "--yes"); err != nil {
			t.Fatalf("clean project checkout /workspace/my-proj should destroy without --force, got %v", err)
		}
	})
}

type recordingRunner struct {
	calls    []runner.Command
	exitCode int
	runErr   error
}

func (r *recordingRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	r.calls = append(r.calls, cmd)
	if cmd.Stdout != nil {
		_, _ = cmd.Stdout.Write([]byte("hi\n"))
	}
	return runner.Result{ExitCode: r.exitCode}, r.runErr
}

func (r *recordingRunner) Replace(_ runner.Command) error {
	return nil
}

func TestRunStrictNonFallthroughGrammar(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	dir := t.TempDir()
	tomlText := "[workloads.test]\nrun = \"go test ./...\"\nwhere = \"auto\"\n"
	if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &recordingRunner{}

	_, _, err := f.run(rec, "run", "--dir", dir, "undeclared")
	if err == nil || !strings.Contains(err.Error(), "SW_RUN_WORKLOAD_UNKNOWN") || !strings.Contains(err.Error(), "test") {
		t.Fatalf("expected SW_RUN_WORKLOAD_UNKNOWN naming declared workloads, got %v", err)
	}
	if len(rec.calls) != 0 || len(f.submitted) != 0 {
		t.Fatalf("undeclared workload must not execute anything: runner=%d intents=%d", len(rec.calls), len(f.submitted))
	}

	stdout, _, err := f.run(rec, "run", "--dir", dir, "--", "echo", "hi")
	if err != nil {
		t.Fatalf("run -- echo hi failed: %v", err)
	}
	if len(rec.calls) != 1 || rec.calls[0].Name != "echo" || !strings.Contains(stdout, "mutations=in-place") {
		t.Fatalf("unexpected raw run: calls=%+v stdout=%q", rec.calls, stdout)
	}

	_, _, err = f.run(rec, "run", "--dir", dir, "--shards", "4", "--", "echo", "hi")
	if err == nil || !strings.Contains(err.Error(), "SW_RUN_SHARDS_INPLACE") {
		t.Fatalf("expected SW_RUN_SHARDS_INPLACE, got %v", err)
	}

	_, _, err = f.run(rec, "run", "--dir", dir, "test", "--", "echo", "hi")
	if err == nil || !strings.Contains(err.Error(), "SW_USAGE") {
		t.Fatalf("expected SW_USAGE for workload + -- argv, got %v", err)
	}

	f.opResult = map[string]any{"decision": "remote", "instance": "boat"}
	stdout, _, err = f.run(rec, "run", "--dir", dir, "test")
	if err != nil {
		t.Fatalf("run test failed: %v", err)
	}
	if !strings.Contains(stdout, "isolated") {
		t.Fatalf("expected isolated mutation receipt, got:\n%s", stdout)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.OffloadRunV1 || f.submitted[0].Arguments["workload"] != "test" {
		t.Fatalf("expected offload.run.v1 for workload 'test', got %+v", f.submitted)
	}
}
