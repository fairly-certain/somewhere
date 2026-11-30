package gateway

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// TestEnsureProbesOnceBeforeStartingTheGateway pins that machine creation's
// Ensure, finding the direct route down, starts the gateway from that probe
// instead of probing every route again first: with the network down each
// probe waits out its timeout. It probes once more to confirm the new route.
func TestEnsureProbesOnceBeforeStartingTheGateway(t *testing.T) {
	reachable := map[string]bool{
		"dial:10.232.1.1:54321": true, "http:https://registry.tools.example.com/probe.pom|socks5://10.232.1.1:1080": true,
	}
	service := testService(t, reachable, &runner.Fake{})
	service.Runner = &stagedRunner{}
	var directProbes atomic.Int32
	dial := service.Dial
	service.Dial = func(ctx context.Context, address string) error {
		if address == "db.corp.example.com:54321" {
			directProbes.Add(1)
		}
		return dial(ctx, address)
	}
	status, err := service.Ensure(context.Background())
	if err != nil || status.Mode != ModeForward {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	if got := directProbes.Load(); got != 2 {
		t.Fatalf("direct route probed %d times, want 2 (before and after starting)", got)
	}
}

// TestStopClosesForgesMasterAndForgetsTheRoute pins stop: Forge's own SSH
// master is closed through its socket, and the socket and saved mode are
// removed; a failed close keeps both so the next stop can retry.
func TestStopClosesForgesMasterAndForgetsTheRoute(t *testing.T) {
	service := testService(t, nil, &runner.Fake{})
	fake := &stagedRunner{started: true}
	service.Runner = fake
	for _, path := range []string{service.socket(), service.stateFile()} {
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	status, err := service.Stop(context.Background())
	if err != nil || status.Mode != ModeDown {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	last := fake.Calls[len(fake.Calls)-1]
	if last.Name != "ssh" || strings.Join(last.Args, " ") != "-S "+service.socket()+" -O exit mac" {
		t.Fatalf("stop call %v", last.Args)
	}
	for _, path := range []string{service.socket(), service.stateFile()} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s survived stop: %v", filepath.Base(path), err)
		}
	}

	failing := testService(t, nil, &runner.Fake{})
	failing.Runner = &runner.Fake{Responses: []runner.FakeResult{{}, {Err: errors.New("exit status 255")}}}
	if err := os.WriteFile(failing.socket(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := failing.Stop(context.Background()); err == nil || !strings.Contains(err.Error(), "SW_GATEWAY_STOP_FAILED") {
		t.Fatalf("failed stop: %v", err)
	}
	if _, err := os.Stat(failing.socket()); err != nil {
		t.Fatalf("a failed stop must keep the socket: %v", err)
	}
}
