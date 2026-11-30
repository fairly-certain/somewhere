package updater

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The old forged finishes its effects before it exits, so while it still answers at its own
// epoch the health gate waits on, and the new forged's 15 s count from when it is gone. On 28
// November 2026 the gate failed at 15 s while the old daemon gave way for 90 s, and the update
// rolled back a healthy build.
func TestHealthGateWaitsWhileTheOldDaemonGivesWay(t *testing.T) {
	before := &DaemonRunning{Daemon: "dmn_A", Build: "old", Epoch: 7, Serving: 7}
	clk := &steppingClock{now: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC), step: 5 * time.Second}
	start := clk.Now()
	mgr := &Manager{Clock: clk, HealthGateTimeout: 15 * time.Second, HealthGatePoll: 5 * time.Second}
	mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
		if clk.Now().Sub(start) < 90*time.Second {
			return before, nil
		}
		return &DaemonRunning{Daemon: "dmn_A", Build: "new", Epoch: 8, Serving: 8}, nil
	}
	if err := mgr.waitForDaemonHealth(context.Background(), before, "new"); err != nil {
		t.Fatalf("the gate failed while the old daemon gave way: %v", err)
	}
}

// A daemon that never finishes giving way fails the gate at the give-way bound, saying so.
func TestHealthGateFailsWhenTheOldDaemonNeverExits(t *testing.T) {
	before := &DaemonRunning{Daemon: "dmn_A", Build: "old", Epoch: 7, Serving: 7}
	clk := &steppingClock{now: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC), step: 5 * time.Second}
	mgr := &Manager{Clock: clk, HealthGateTimeout: 15 * time.Second, HealthGatePoll: 5 * time.Second, GiveWayWait: time.Minute}
	mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) { return before, nil }
	err := mgr.waitForDaemonHealth(context.Background(), before, "new")
	if err == nil || !strings.Contains(err.Error(), "still giving way after 1m0s") {
		t.Fatalf("want the give-way bound's failure, got %v", err)
	}
}

// Once the old daemon is gone, a new one that never answers healthy still fails at 15 s.
func TestHealthGateStillFailsAnUnhealthyNewDaemon(t *testing.T) {
	before := &DaemonRunning{Daemon: "dmn_A", Build: "old", Epoch: 7, Serving: 7}
	clk := &steppingClock{now: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC), step: 5 * time.Second}
	start := clk.Now()
	mgr := &Manager{Clock: clk, HealthGateTimeout: 15 * time.Second, HealthGatePoll: 5 * time.Second}
	mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) { return nil, context.DeadlineExceeded }
	err := mgr.waitForDaemonHealth(context.Background(), before, "new")
	if err == nil || !strings.Contains(err.Error(), "within 15s") {
		t.Fatalf("want the 15 s failure, got %v", err)
	}
	if took := clk.Now().Sub(start); took > 30*time.Second {
		t.Fatalf("an unhealthy new daemon took %s to fail", took)
	}
}
