package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type compactFakeRunner struct {
	mu         sync.Mutex
	calls      []string
	handler    func(cmd runner.Command) (runner.Result, error)
	ctxHandler func(ctx context.Context, cmd runner.Command) (runner.Result, error)
}

func (r *compactFakeRunner) Run(ctx context.Context, cmd runner.Command) (runner.Result, error) {
	r.mu.Lock()
	r.calls = append(r.calls, cmd.Name+" "+strings.Join(cmd.Args, " "))
	ctxFn := r.ctxHandler
	fn := r.handler
	r.mu.Unlock()
	if ctxFn != nil {
		return ctxFn(ctx, cmd)
	}
	return fn(cmd)
}

func (r *compactFakeRunner) Replace(cmd runner.Command) error {
	return errors.New("unexpected Replace: " + cmd.Name)
}

func (r *compactFakeRunner) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

func seedCompactHome(t *testing.T, goos string) (*daemonHome, *launchdClock) {
	t.Helper()
	var h *daemonHome
	if goos == "darwin" {
		h = newLaunchdHome(t, "v1.5.0")
	} else {
		h = newDaemonHome(t, "v1.5.0")
	}
	clock := &launchdClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	h.setup.now = clock.Now
	h.setup.after = clock.After
	h.setup.poll = 250 * time.Millisecond
	h.setup.wait = 10 * time.Second

	if err := os.MkdirAll(filepath.Dir(h.setup.link()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.setup.link(), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.setup.stateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.setup.store(), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	row := kernel.DaemonRow{Daemon: "dmn_test", Build: "v1.5.0", Epoch: 1, API: kernel.APIRange{Min: 1, Max: 9}}
	h.serve(row, row)
	return h, clock
}

func TestDaemonCompactLinuxStopsRestartsAndRetriesLock(t *testing.T) {
	h, clock := seedCompactHome(t, "linux")
	reclaimAttempts := 0
	var gotReclaimArgs []string
	fake := &compactFakeRunner{handler: func(cmd runner.Command) (runner.Result, error) {
		switch cmd.Name {
		case "systemctl":
			if len(cmd.Args) >= 3 && cmd.Args[1] == "is-active" {
				return runner.Result{Stdout: []byte("active\n")}, nil
			}
			return runner.Result{}, nil
		case h.setup.link():
			reclaimAttempts++
			gotReclaimArgs = slices.Clone(cmd.Args)
			if reclaimAttempts == 1 {
				return runner.Result{Stderr: []byte("SW_STORE_LOCKED: the store is locked by another process")}, errors.New("exit 1")
			}
			return runner.Result{Stdout: []byte(`{"store":"` + h.setup.store() + `","artifacts_deleted":3,"artifact_bytes_deleted":4096,"outbox_pruned":12,"auto_vacuum_before":0,"auto_vacuum_after":2,"bytes_before":10000,"bytes_after":4000,"reclaimed_bytes":6000}`)}, nil
		default:
			t.Fatalf("unexpected command: %s %v", cmd.Name, cmd.Args)
			return runner.Result{}, nil
		}
	}}
	h.setup.run = fake

	res, err := h.setup.compact(t.Context(), DaemonCompactOptions{MaxAgeDays: 14, MaxMB: 0})
	if err != nil {
		t.Fatalf("compact failed: %v", err)
	}
	if res.ArtifactsDeleted != 3 || res.ArtifactBytesDeleted != 4096 || res.OutboxPruned != 12 {
		t.Fatalf("unexpected counts: %+v", res)
	}
	if res.AutoVacuumBefore != 0 || res.AutoVacuumAfter != 2 || res.ReclaimedBytes != 6000 || !res.Restarted {
		t.Fatalf("unexpected reclaim/restart fields: %+v", res)
	}
	if reclaimAttempts != 2 || clock.waited() != 1 {
		t.Fatalf("expected 1 lock retry with fake clock, got attempts=%d waits=%d", reclaimAttempts, clock.waited())
	}
	wantArgs := []string{"--reclaim-store", "--store", h.setup.store(), "--artifact-max-age-days", "14", "--artifact-max-mb", "0"}
	if !slices.Equal(gotReclaimArgs, wantArgs) {
		t.Fatalf("reclaim args = %v, want %v", gotReclaimArgs, wantArgs)
	}
	calls := fake.seen()
	stopIdx := slices.Index(calls, "systemctl --user stop swd.socket swd.service")
	startIdx := slices.Index(calls, "systemctl --user start swd.socket swd.service")
	if stopIdx < 0 || startIdx <= stopIdx {
		t.Fatalf("expected stop before start, got calls: %v", calls)
	}
	var out bytes.Buffer
	if err := writeDaemonCompact(&out, res); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "reclaimed 6000 bytes") || !strings.Contains(out.String(), "0 -> 2") {
		t.Fatalf("unexpected formatted output: %s", out.String())
	}
}

func TestDaemonCompactLaunchdBootoutReclaimBootstrapKickstart(t *testing.T) {
	h, _ := seedCompactHome(t, "darwin")
	agent := launchdAgent{h.setup}
	if err := os.MkdirAll(filepath.Dir(agent.plistPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent.plistPath(), []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded := true
	fake := &compactFakeRunner{handler: func(cmd runner.Command) (runner.Result, error) {
		switch cmd.Name {
		case "launchctl":
			switch cmd.Args[0] {
			case "print":
				if loaded {
					return runner.Result{Stdout: []byte("state = running\n")}, nil
				}
				return runner.Result{Stderr: []byte("Could not find service")}, errors.New("exit 113")
			case "bootout":
				loaded = false
				return runner.Result{}, nil
			case "bootstrap":
				loaded = true
				return runner.Result{}, nil
			case "kickstart":
				return runner.Result{}, nil
			}
		case h.setup.link():
			if loaded {
				t.Fatalf("reclaim ran while launchd agent was still loaded")
			}
			return runner.Result{Stdout: []byte(`{"store":"` + h.setup.store() + `","artifacts_deleted":1,"artifact_bytes_deleted":512,"outbox_pruned":0,"auto_vacuum_before":2,"auto_vacuum_after":2,"bytes_before":8000,"bytes_after":7000,"reclaimed_bytes":1000}`)}, nil
		}
		t.Fatalf("unexpected command: %s %v", cmd.Name, cmd.Args)
		return runner.Result{}, nil
	}}
	h.setup.run = fake

	res, err := h.setup.compact(t.Context(), DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -1})
	if err != nil {
		t.Fatalf("launchd compact failed: %v", err)
	}
	if !res.Restarted || !loaded || res.ReclaimedBytes != 1000 {
		t.Fatalf("unexpected result: %+v loaded=%t", res, loaded)
	}
	calls := fake.seen()
	bootoutIdx := slices.Index(calls, "launchctl bootout "+agent.service())
	reclaimIdx := slices.Index(calls, h.setup.link()+" --reclaim-store --store "+h.setup.store())
	bootstrapIdx := slices.Index(calls, "launchctl bootstrap "+agent.domain()+" "+agent.plistPath())
	kickstartIdx := slices.Index(calls, "launchctl kickstart "+agent.service())
	if bootoutIdx < 0 || reclaimIdx <= bootoutIdx || bootstrapIdx <= reclaimIdx || kickstartIdx <= bootstrapIdx {
		t.Fatalf("wrong call order: %v", calls)
	}
}

func TestDaemonCompactRestartsSupervisorOnReclaimError(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			h, _ := seedCompactHome(t, goos)
			agent := launchdAgent{h.setup}
			loaded := true
			if goos == "darwin" {
				if err := os.MkdirAll(filepath.Dir(agent.plistPath()), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(agent.plistPath(), []byte("<plist/>"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			restarted := false
			h.setup.run = &compactFakeRunner{handler: func(cmd runner.Command) (runner.Result, error) {
				switch cmd.Name {
				case "systemctl":
					if len(cmd.Args) >= 3 && cmd.Args[1] == "is-active" {
						return runner.Result{Stdout: []byte("active\n")}, nil
					}
					if len(cmd.Args) >= 2 && cmd.Args[1] == "start" {
						restarted = true
					}
					return runner.Result{}, nil
				case "launchctl":
					switch cmd.Args[0] {
					case "print":
						if loaded {
							return runner.Result{Stdout: []byte("state = running\n")}, nil
						}
						return runner.Result{}, errors.New("not loaded")
					case "bootout":
						loaded = false
						return runner.Result{}, nil
					case "bootstrap":
						loaded = true
						return runner.Result{}, nil
					case "kickstart":
						restarted = true
						return runner.Result{}, nil
					}
				case h.setup.link():
					return runner.Result{Stderr: []byte("SW_STORE_FAILED: disk full")}, errors.New("exit 1")
				}
				return runner.Result{}, nil
			}}

			_, err := h.setup.compact(t.Context(), DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -1})
			if err == nil {
				t.Fatal("expected error from failing --reclaim-store")
			}
			if !restarted {
				t.Fatalf("supervisor was NOT restarted after reclaim error on %s", goos)
			}
		})
	}
}

func TestDaemonCompactValidatesArgsAndPaths(t *testing.T) {
	h, _ := seedCompactHome(t, "linux")
	if _, err := h.setup.compact(t.Context(), DaemonCompactOptions{MaxAgeDays: -2, MaxMB: -1}); err == nil {
		t.Fatal("expected error for negative max age < -1")
	}
	if _, err := h.setup.compact(t.Context(), DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -2}); err == nil {
		t.Fatal("expected error for negative max mb < -1")
	}
	_ = os.Remove(h.setup.store())
	if _, err := h.setup.compact(t.Context(), DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -1}); err == nil {
		t.Fatal("expected error for missing store")
	}
	_ = os.Remove(h.setup.link())
	if _, err := h.setup.compact(t.Context(), DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -1}); err == nil {
		t.Fatal("expected error for missing swd binary")
	}
}

func TestDaemonCompactLaunchdRecoversWhenUnloadWaitTimesOutOrCtxCancels(t *testing.T) {
	h, clock := seedCompactHome(t, "darwin")
	agent := launchdAgent{h.setup}
	if err := os.MkdirAll(filepath.Dir(agent.plistPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent.plistPath(), []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bootstrapped := false
	kickstarted := false
	bootoutDone := false
	h.setup.run = &compactFakeRunner{handler: func(cmd runner.Command) (runner.Result, error) {
		if cmd.Name == "launchctl" {
			switch cmd.Args[0] {
			case "print":
				// Keep reporting loaded after bootout so unloaded() stalls until ctx cancels.
				return runner.Result{Stdout: []byte("state = running\n")}, nil
			case "bootout":
				bootoutDone = true
				cancel()
				return runner.Result{}, nil
			case "bootstrap":
				bootstrapped = true
				return runner.Result{}, nil
			case "kickstart":
				kickstarted = true
				return runner.Result{}, nil
			}
		}
		t.Fatalf("reclaim must not run after unload cancelled: %s %v", cmd.Name, cmd.Args)
		return runner.Result{}, nil
	}}
	_ = clock

	_, err := h.setup.compact(ctx, DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -1})
	if err == nil {
		t.Fatal("expected error when ctx cancelled during unload wait")
	}
	if !bootoutDone || !bootstrapped || !kickstarted {
		t.Fatalf("expected bootout+bootstrap+kickstart recovery, got bootout=%t bootstrap=%t kickstart=%t", bootoutDone, bootstrapped, kickstarted)
	}
}

func TestDaemonCompactLinuxRestoresActiveUnitsOnPartialStopFailure(t *testing.T) {
	h, _ := seedCompactHome(t, "linux")
	fake := &compactFakeRunner{handler: func(cmd runner.Command) (runner.Result, error) {
		switch cmd.Name {
		case "systemctl":
			if len(cmd.Args) >= 3 && cmd.Args[1] == "is-active" {
				return runner.Result{Stdout: []byte("active\n")}, nil
			}
			if len(cmd.Args) >= 2 && cmd.Args[1] == "stop" {
				return runner.Result{Stderr: []byte("partial stop failure")}, errors.New("exit 1")
			}
			return runner.Result{}, nil
		default:
			t.Fatalf("unexpected command after stop failure: %s %v", cmd.Name, cmd.Args)
			return runner.Result{}, nil
		}
	}}
	h.setup.run = fake

	_, err := h.setup.compact(t.Context(), DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -1})
	if err == nil {
		t.Fatal("expected error from partial systemctl stop failure")
	}
	calls := fake.seen()
	if !slices.Contains(calls, "systemctl --user start swd.socket swd.service") {
		t.Fatalf("expected deferred restore of original active units, got calls: %v", calls)
	}
}

func TestDaemonCompactLinuxRestoresOnlySocketWhenServiceWasInactive(t *testing.T) {
	h, _ := seedCompactHome(t, "linux")
	fake := &compactFakeRunner{handler: func(cmd runner.Command) (runner.Result, error) {
		switch cmd.Name {
		case "systemctl":
			if len(cmd.Args) >= 3 && cmd.Args[1] == "is-active" {
				if cmd.Args[2] == daemonSocketUnit {
					return runner.Result{Stdout: []byte("active\n")}, nil
				}
				return runner.Result{Stdout: []byte("inactive\n")}, errors.New("exit 3")
			}
			return runner.Result{}, nil
		case h.setup.link():
			return runner.Result{Stdout: []byte(`{"store":"` + h.setup.store() + `","artifacts_deleted":0,"artifact_bytes_deleted":0,"outbox_pruned":0,"auto_vacuum_before":2,"auto_vacuum_after":2,"bytes_before":4096,"bytes_after":4096,"reclaimed_bytes":0}`)}, nil
		default:
			t.Fatalf("unexpected command: %s %v", cmd.Name, cmd.Args)
			return runner.Result{}, nil
		}
	}}
	h.setup.run = fake

	res, err := h.setup.compact(t.Context(), DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -1})
	if err != nil {
		t.Fatalf("compact failed: %v", err)
	}
	if !res.Restarted {
		t.Fatalf("expected restarted=true, got %+v", res)
	}
	calls := fake.seen()
	if !slices.Contains(calls, "systemctl --user start swd.socket") {
		t.Fatalf("expected restore of swd.socket only, got calls: %v", calls)
	}
	if slices.Contains(calls, "systemctl --user start swd.socket swd.service") {
		t.Fatalf("must not start swd.service when it was inactive, got calls: %v", calls)
	}
}

func TestDaemonCompactLaunchdRecoveryWaitsForUnloadBeforeBootstrap(t *testing.T) {
	h, _ := seedCompactHome(t, "darwin")
	agent := launchdAgent{h.setup}
	if err := os.MkdirAll(filepath.Dir(agent.plistPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent.plistPath(), []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bootoutDone := false
	recoveryPrintCalls := 0
	unloadedSeenAtCall := -1
	bootstrapAtCall := -1
	kickstarted := false
	var mu sync.Mutex
	step := 0
	h.setup.run = &compactFakeRunner{handler: func(cmd runner.Command) (runner.Result, error) {
		mu.Lock()
		step++
		idx := step
		mu.Unlock()
		if cmd.Name == "launchctl" {
			switch cmd.Args[0] {
			case "print":
				if !bootoutDone {
					return runner.Result{Stdout: []byte("state = running\n")}, nil
				}
				recoveryPrintCalls++
				if recoveryPrintCalls < 3 {
					return runner.Result{Stdout: []byte("state = running\n")}, nil
				}
				if unloadedSeenAtCall < 0 {
					unloadedSeenAtCall = idx
				}
				return runner.Result{Stderr: []byte("Could not find service")}, errors.New("exit 113")
			case "bootout":
				bootoutDone = true
				cancel()
				return runner.Result{}, nil
			case "bootstrap":
				bootstrapAtCall = idx
				if unloadedSeenAtCall < 0 {
					t.Fatalf("launchctl bootstrap ran before launchctl print confirmed unload")
				}
				return runner.Result{}, nil
			case "kickstart":
				kickstarted = true
				return runner.Result{}, nil
			}
		}
		t.Fatalf("reclaim must not run after unload cancelled: %s %v", cmd.Name, cmd.Args)
		return runner.Result{}, nil
	}}

	_, err := h.setup.compact(ctx, DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -1})
	if err == nil {
		t.Fatal("expected error when ctx cancelled during unload wait")
	}
	if !bootoutDone || recoveryPrintCalls < 3 || !kickstarted {
		t.Fatalf("expected bootout + >=3 recovery print polls + kickstart, got bootout=%t prints=%d kickstart=%t", bootoutDone, recoveryPrintCalls, kickstarted)
	}
	if unloadedSeenAtCall < 0 || bootstrapAtCall <= unloadedSeenAtCall {
		t.Fatalf("expected unloaded (step %d) before bootstrap (step %d)", unloadedSeenAtCall, bootstrapAtCall)
	}
}

func TestDaemonCompactLaunchdRecoveryWaitsWhenCancelledPrintErrors(t *testing.T) {
	h, _ := seedCompactHome(t, "darwin")
	agent := launchdAgent{h.setup}
	if err := os.MkdirAll(filepath.Dir(agent.plistPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent.plistPath(), []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bootoutDone := false
	recoveryPrintCalls := 0
	unloadedSeenAtCall := -1
	bootstrapAtCall := -1
	kickstarted := false
	var mu sync.Mutex
	step := 0
	h.setup.run = &compactFakeRunner{ctxHandler: func(rctx context.Context, cmd runner.Command) (runner.Result, error) {
		mu.Lock()
		step++
		idx := step
		mu.Unlock()
		if err := rctx.Err(); err != nil {
			// Real exec.CommandContext fails immediately when its context is cancelled,
			// which causes launchdAgent.managed(sctx) to return false.
			return runner.Result{}, err
		}
		if cmd.Name == "launchctl" {
			switch cmd.Args[0] {
			case "print":
				if !bootoutDone {
					return runner.Result{Stdout: []byte("state = running\n")}, nil
				}
				recoveryPrintCalls++
				if recoveryPrintCalls < 3 {
					return runner.Result{Stdout: []byte("state = running\n")}, nil
				}
				if unloadedSeenAtCall < 0 {
					unloadedSeenAtCall = idx
				}
				return runner.Result{Stderr: []byte("Could not find service")}, errors.New("exit 113")
			case "bootout":
				bootoutDone = true
				cancel()
				return runner.Result{}, nil
			case "bootstrap":
				bootstrapAtCall = idx
				if unloadedSeenAtCall < 0 {
					t.Fatalf("launchctl bootstrap ran before recovery launchctl print confirmed unload")
				}
				return runner.Result{}, nil
			case "kickstart":
				kickstarted = true
				return runner.Result{}, nil
			}
		}
		t.Fatalf("reclaim must not run after unload cancelled: %s %v", cmd.Name, cmd.Args)
		return runner.Result{}, nil
	}}

	_, err := h.setup.compact(ctx, DaemonCompactOptions{MaxAgeDays: -1, MaxMB: -1})
	if err == nil {
		t.Fatal("expected error when ctx cancelled during unload print")
	}
	if !bootoutDone || recoveryPrintCalls != 3 || !kickstarted {
		t.Fatalf("expected bootout + 3 live recovery print polls + kickstart, got bootout=%t prints=%d kickstart=%t", bootoutDone, recoveryPrintCalls, kickstarted)
	}
	if unloadedSeenAtCall < 0 || bootstrapAtCall <= unloadedSeenAtCall {
		t.Fatalf("expected unloaded (step %d) before bootstrap (step %d)", unloadedSeenAtCall, bootstrapAtCall)
	}
}
