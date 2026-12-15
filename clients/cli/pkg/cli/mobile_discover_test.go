package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func newMobileDiscoveryFake(t *testing.T, providers []map[string]any) *mobileFake {
	t.Helper()
	f := mobileDaemon(t)
	var createdTargets []string
	prevExtra := f.extraHandler
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/views/providers" {
			rows := make([]any, 0, len(providers))
			for _, p := range providers {
				rows = append(rows, map[string]any{"current": p})
			}
			f.write(w, http.StatusOK, map[string]any{"cursor": f.authority + ":1:1", "coverage": []any{}, "rows": rows})
			return true
		}
		if r.URL.Path == "/v1/views/machines" {
			rows := make([]any, 0, len(createdTargets))
			coverage := make([]any, 0, len(providers))
			for _, p := range providers {
				if inst, _ := p["instance"].(string); inst != "" {
					coverage = append(coverage, map[string]any{"source": inst, "status": "checked", "freshness": "current"})
				}
			}
			for _, target := range createdTargets {
				provider, name := splitTargetProvider(target)
				rows = append(rows, map[string]any{"current": map[string]any{
					"machine":           "boat/" + name,
					"provider_instance": provider,
					"observed":          f.state,
					"external_id":       "id-" + name,
					"resource":          map[string]any{"id": "resource-" + name, "generation": f.generation},
					"fleet":             map[string]any{"name": name, "provider": "boat"},
				}})
			}
			f.write(w, http.StatusOK, map[string]any{"cursor": f.authority + ":1:1", "coverage": coverage, "rows": rows})
			return true
		}
		return prevExtra(w, r)
	}
	prevFlat := f.flatResult
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		args := opArgsMap(op)
		switch op.Capability {
		case capability.MachineCreateV1:
			if target, _ := args["machine"].(string); target != "" {
				createdTargets = append(createdTargets, target)
			}
		case capability.MachineDeleteV1:
			if target, _ := args["machine"].(string); target != "" {
				next := createdTargets[:0]
				for _, existing := range createdTargets {
					if existing != target {
						next = append(next, existing)
					}
				}
				createdTargets = next
			}
		}
		return prevFlat(op)
	}
	return f
}

func TestMobileUpAutoDiscoversBoatSnapshotFromBaseProvider(t *testing.T) {
	f := newMobileDiscoveryFake(t, []map[string]any{
		{"instance": "boat", "kind": "boat", "health": "ok", "economics": map[string]string{"billing_model": "included_pool"}},
		{"instance": "boat-android-emu", "kind": "boat", "health": "ok", "economics": map[string]string{"billing_model": "included_pool"}},
	})
	root, _ := initDevTestRepo(t)
	t.Chdir(root)

	out := f.run(t, "up", "--provider", "boat", "--count", "2", "--name-prefix", "auto")
	var res mobileResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out)
	}
	if len(res.Sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(res.Sessions))
	}
	for _, s := range res.Sessions {
		if s.Provider != "boat-android-emu" || !strings.HasPrefix(s.Target, "boat-android-emu/auto-") {
			t.Fatalf("expected auto-upgraded boat-android-emu target, got provider=%q target=%q", s.Provider, s.Target)
		}
	}
}

func TestMobileUpOmittingProviderFallsBackToBaseKVM(t *testing.T) {
	f := newMobileDiscoveryFake(t, []map[string]any{
		{"instance": "daytona", "kind": "daytona", "health": "ok", "economics": map[string]string{"billing_model": "included_pool"}},
		{"instance": "boat", "kind": "boat", "health": "ok", "economics": map[string]string{"billing_model": "included_pool"}},
	})
	root, _ := initDevTestRepo(t)
	t.Chdir(root)

	out := f.run(t, "up", "--name-prefix", "fallback")
	var res mobileResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out)
	}
	if len(res.Sessions) != 1 || res.Sessions[0].Provider != "boat" || !strings.HasPrefix(res.Sessions[0].Target, "boat/fallback-") {
		t.Fatalf("expected fallback to boat, got %+v", res.Sessions)
	}
}

func TestMobileUpAutoProvisionsMissingGuestHelper(t *testing.T) {
	f := newMobileDiscoveryFake(t, []map[string]any{
		{"instance": "boat", "kind": "boat", "health": "ok", "economics": map[string]string{"billing_model": "included_pool"}},
	})
	provisioned := false
	startCalls := 0
	prevFlat := f.flatResult
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		if op.Capability == capability.MachineExecV1 {
			args := opArgsMap(op)
			argv, _ := args["argv"].([]any)
			if len(argv) >= 2 && argv[0] == mobileHelper && argv[1] == "start" {
				startCalls++
				if !provisioned {
					return map[string]any{"machine": args["machine"], "status": 127, "stderr": "/usr/local/bin/sw-android-emu.sh: No such file or directory"}, true
				}
				return map[string]any{"machine": args["machine"], "status": 0, "stdout": f.ready}, true
			}
			if len(argv) >= 3 && argv[0] == "bash" && argv[1] == "-c" {
				if script, _ := argv[2].(string); strings.Contains(script, "sw-android-provision.sh") && strings.Contains(script, "--seal-disposable") {
					provisioned = true
					return map[string]any{"machine": args["machine"], "status": 0, "stdout": "provisioned"}, true
				}
			}
		}
		return prevFlat(op)
	}
	root, _ := initDevTestRepo(t)
	t.Chdir(root)

	out := f.run(t, "up", "--provider", "boat", "--name-prefix", "fresh")
	var res mobileResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode result: %v\n%s", err, out)
	}
	if !provisioned || startCalls != 2 || len(res.Sessions) != 1 || res.Sessions[0].Emulators[0].State != "ready" {
		t.Fatalf("expected on-the-fly provisioning then start retry: provisioned=%t startCalls=%d sessions=%+v", provisioned, startCalls, res.Sessions)
	}
}

func TestMobileWorksOutsideGitRepository(t *testing.T) {
	f := newMobileDiscoveryFake(t, []map[string]any{
		{"instance": "boat-android-emu", "kind": "boat", "health": "ok", "economics": map[string]string{"billing_model": "included_pool"}},
	})
	scratch := t.TempDir()
	stateDir := t.TempDir()
	t.Setenv("SW_STATE_DIR", stateDir)
	t.Chdir(scratch)

	// Git-only flags must still fail clearly outside a Git repository.
	_, _, err := runCLIWithFake(t, f.fakeForged, &devHybridRunner{}, "mobile", "--non-interactive", "up", "--branch", "main")
	if err == nil || cliErrorCode(err) != "SW_DEV_NOT_GIT" {
		t.Fatalf("expected SW_DEV_NOT_GIT for --branch outside git, got %v", err)
	}

	out := f.run(t, "up", "--name-prefix", "nogit")
	var upRes mobileResult
	if err := json.Unmarshal([]byte(out), &upRes); err != nil {
		t.Fatalf("decode up: %v\n%s", err, out)
	}
	wantState := filepath.Join(stateDir, mobileStateFile)
	if upRes.StateFile != wantState || len(upRes.Sessions) != 1 || upRes.Sessions[0].SourceSHA != "" {
		t.Fatalf("expected user state file %s with empty source_sha, got %+v", wantState, upRes)
	}
	if _, err := os.Stat(wantState); err != nil {
		t.Fatalf("expected manifest at %s: %v", wantState, err)
	}

	// Status and down should work from another non-Git directory using the same user state file.
	otherScratch := t.TempDir()
	t.Chdir(otherScratch)
	statusOut := f.run(t, "status")
	var stRes mobileResult
	if err := json.Unmarshal([]byte(statusOut), &stRes); err != nil || len(stRes.Sessions) != 1 {
		t.Fatalf("status from another non-git dir: %v\n%s", err, statusOut)
	}
	downOut := f.run(t, "down")
	var downRes mobileResult
	if err := json.Unmarshal([]byte(downOut), &downRes); err != nil || len(downRes.Sessions) != 1 {
		t.Fatalf("down from another non-git dir: %v\n%s", err, downOut)
	}
	if _, err := os.Stat(wantState); !os.IsNotExist(err) {
		t.Fatalf("expected state file removed after down, got %v", err)
	}
}
