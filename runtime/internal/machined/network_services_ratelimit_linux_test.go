package machined

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// systemdStartLimit models the part of systemd that broke concurrent starts on
// 17 November 2026: every start, manual ones included, counts against the
// unit's StartLimitBurst, and only reset-failed flushes the counter.
type systemdStartLimit struct {
	mu     sync.Mutex
	unit   string
	burst  int
	starts int
	loaded bool
	failed bool
}

func (s *systemdStartLimit) Run(_ context.Context, command runner.Command) (runner.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if command.Name != "/usr/bin/systemctl" || len(command.Args) != 3 || command.Args[1] != "--" || command.Args[2] != s.unit {
		return runner.Result{}, errors.New("unexpected command")
	}
	switch command.Args[0] {
	case "reset-failed":
		if !s.loaded {
			return runner.Result{
				ExitCode: 1,
				Stderr:   []byte("Failed to reset failed state of unit " + s.unit + ": Unit " + s.unit + " not loaded.\n"),
			}, errors.New("exit status 1")
		}
		s.starts, s.failed = 0, false
	case "restart":
		s.loaded = true
		if s.starts >= s.burst {
			s.failed = true
			return runner.Result{ExitCode: 1}, errors.New("exit status 1")
		}
		s.starts++
	default:
		return runner.Result{}, errors.New("unexpected systemctl verb")
	}
	return runner.Result{}, nil
}

func (s *systemdStartLimit) Replace(runner.Command) error { return errors.New("unexpected replace") }

func TestNetworkServiceGenerationBurstDoesNotExhaustStartLimit(t *testing.T) {
	t.Parallel()
	r, machine, _, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	r.network = &networkHostDouble{boot: testNetworkBoot}
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	plan, err := r.NetworkServicePlan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Read the limit from the rendered unit, so the model follows the unit.
	match := regexp.MustCompile(`(?m)^StartLimitBurst=(\d+)$`).FindStringSubmatch(plan.Unit)
	if match == nil {
		t.Fatal("the rendered unit sets no start limit")
	}
	burst, err := strconv.Atoi(match[1])
	if err != nil || burst < 1 {
		t.Fatal(match, err)
	}
	systemd := &systemdStartLimit{unit: plan.UnitName, burst: burst}
	host := nativeNetworkServiceHost{runner: systemd}
	// Generation 1 models the first start after a host reboot where the runtime
	// unit is not yet loaded in systemd (reset-failed reports "not loaded"),
	// followed by a burst of lease generations that must each flush StartLimitBurst.
	for generation := range burst + 2 {
		if err := host.activate(t.Context(), plan); err != nil {
			t.Fatalf("generation %d of a burst of %d was refused: %v", generation+1, burst+2, err)
		}
	}
	if !systemd.loaded || systemd.failed {
		t.Fatal("the unit was left unloaded or at its start limit")
	}
}
