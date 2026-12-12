package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestMachineWakeSubmitsStartIntentThroughForged(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "machine", "wake", "int-9299")
	if err != nil {
		t.Fatalf("machine wake: %v\n%s", err, stdout)
	}
	if !strings.Contains(stdout, "machine.start.v1") || !strings.Contains(stdout, "wake int-9299") {
		t.Fatalf("unexpected stdout:\n%s", stdout)
	}
	stdout, _, err = f.run(t, "machine", "wake", "int-9299", "--output", "json")
	if err != nil {
		t.Fatalf("machine wake -o json: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil || decoded["capability"] != "machine.start.v1" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	if _, _, err := f.run(t, "machine", "wake"); err == nil {
		t.Fatal("wake without a machine was accepted")
	}
}

func TestMachineResizeNeedsTheSizeAndReportsTheRestart(t *testing.T) {
	f := startExecFakeDaemon(t)
	if _, _, err := f.run("", "machine", "resize", "int-9054"); err == nil || len(f.resizeCalls) != 0 {
		t.Fatalf("resize without --memory-mib ran: err=%v resized=%v", err, f.resizeCalls)
	}
	stdout, _, err := f.run("", "machine", "resize", "int-9054", "--memory-mib", "8192")
	if err != nil || stdout != "capped int-9054 at 8192 MiB and restarted it\n" || len(f.resizeCalls) != 1 || f.resizeCalls[0]["machine"] != "firecracker/int-9054" {
		t.Fatalf("stdout=%q err=%v resized=%v", stdout, err, f.resizeCalls)
	}
}

func TestMachineTitleSetsTitleThroughForged(t *testing.T) {
	f := startExecFakeDaemon(t)
	stdout, _, err := f.run("", "machine", "title", "int-9054", "Fix login redirect")
	if err != nil || stdout != "int-9054: Fix login redirect\n" || len(f.claimCalls) != 1 ||
		f.claimCalls[0].Capability != capabilityClaimsAssert ||
		f.claimCalls[0].Arguments["type"] != "label" {
		t.Fatalf("stdout=%q err=%v calls=%v", stdout, err, f.claimCalls)
	}
	stdout, _, err = f.run("", "machine", "title", "int-9054", "")
	if err != nil || stdout != "int-9054: \n" || len(f.claimCalls) != 2 ||
		f.claimCalls[1].Capability != capabilityClaimsRetract ||
		f.claimCalls[1].Arguments["type"] != "label" {
		t.Fatalf("clear stdout=%q err=%v calls=%v", stdout, err, f.claimCalls)
	}
}

func TestMachineSyncRepoNeedsFromAndReportsTheSync(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	home := t.TempDir()
	f := runGuestShellFake(t, home, nil, nil)
	var gotFrom, gotGuestDir string
	prev := syncRepoRunner
	syncRepoRunner = func(_ context.Context, _ runner.Runner, from, guestDir, _ string, _ func(context.Context, runner.Command) (runner.Result, error), _ func(context.Context, string, string, os.FileMode) error) (cliRepoSyncResult, error) {
		gotFrom, gotGuestDir = from, guestDir
		return cliRepoSyncResult{Branch: "INT-9054", Commit: "0123456789abcdef", Bundled: true, Copied: 2, Deleted: 1}, nil
	}
	t.Cleanup(func() { syncRepoRunner = prev })
	if _, _, err := f.run("", "machine", "sync-repo", "int-9054", "frontend"); err == nil || gotFrom != "" {
		t.Fatalf("sync without --from ran: err=%v from=%q", err, gotFrom)
	}
	stdout, _, err := f.run("", "machine", "sync-repo", "int-9054", "frontend", "--from", "/tmp/worktree")
	if err != nil || stdout != "int-9054 frontends/frontend: INT-9054 at 0123456789 (new commits bundled); 2 files copied, 1 deleted\n" || gotFrom != "/tmp/worktree" || gotGuestDir != home+"/stack/frontends/frontend" {
		t.Fatalf("stdout=%q err=%v from=%q guestDir=%q", stdout, err, gotFrom, gotGuestDir)
	}
}
