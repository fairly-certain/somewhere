package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// TestParseClockOffsetSecondsZeroAllocs enforces the zero-allocation inline scanner in
// parseClockOffsetSeconds across single and compound time spans.
func TestParseClockOffsetSecondsZeroAllocs(t *testing.T) {
	inputs := []string{"-5.880ms", "0.0013s", "1min 4.5s", "120µs", "2d 3h", "+0.042123s"}
	for _, in := range inputs {
		allocs := testing.AllocsPerRun(100, func() {
			if _, ok := parseClockOffsetSeconds(in); !ok {
				t.Fatalf("parse failed for %q", in)
			}
		})
		if allocs != 0 {
			t.Fatalf("parseClockOffsetSeconds(%q) allocated %.1f times, want 0", in, allocs)
		}
	}
}

// TestEvaluateHostDiagFactsAllocBudget guards the allocation budget of the pure host
// diagnostic evaluator (baseline: 12 allocs/op across all 6 Linux checks).
func TestEvaluateHostDiagFactsAllocBudget(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	exp := now.Add(14 * 24 * time.Hour)
	facts := hostDiagFacts{
		OS:                    "linux",
		TailscalePresent:      true,
		TailscaleStatusRead:   true,
		TailscaleHasSelf:      true,
		TailscaleBackendState: "Running",
		TailscaleKeyExpiry:    &exp,
		TailscaleVersion:      "1.104.4-t1",
		LANRouteInterface:     "tailscale0",
		ClockProbed:           true,
		TimeSynced:            "yes",
		ChronyLeapStatus:      "Normal",
		TimeOffset:            "-5.880ms",
		PowerProbed:           true,
		SleepTargets:          map[string]string{"sleep.target": "masked", "suspend.target": "masked", "hibernate.target": "masked", "hybrid-sleep.target": "masked"},
		LogindIdleAct:         "ignore",
	}
	allocs := testing.AllocsPerRun(50, func() {
		if checks := evaluateHostDiagFacts(facts, true, now); len(checks) != 6 {
			t.Fatalf("expected 6 checks, got %d", len(checks))
		}
	})
	const maxAllocs = 20
	if allocs > maxAllocs {
		t.Fatalf("evaluateHostDiagFacts allocated %.1f times, budget <= %d", allocs, maxAllocs)
	}
}

func BenchmarkCollectHostDiagFactsFake(b *testing.B) {
	deps := hostDiagDeps{
		goos: "linux",
		lookPath: func(bin string) (string, error) {
			switch bin {
			case "tailscale", "ip", "timedatectl", "chronyc", "systemctl", "systemd-analyze":
				return "/usr/bin/" + bin, nil
			default:
				return "", errors.New("not found")
			}
		},
		stat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		run: func(_ context.Context, _ map[string]string, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			switch cmd {
			case "/usr/bin/tailscale status --json --peers=false":
				return []byte(`{"Version":"1.104.4-t9382","BackendState":"Running","TailscaleIPs":["100.64.0.2"],"Self":{"HostName":"host-linux","TailscaleIPs":["100.64.0.2"]}}`), nil
			case "/usr/bin/ip -4 route show default":
				return []byte("default via 192.168.1.1 dev enp3s0 proto dhcp\n"), nil
			case "/usr/bin/ip -4 route get 192.168.1.1":
				return []byte("192.168.1.1 dev enp3s0 src 192.168.1.42\n"), nil
			case "/usr/bin/timedatectl show -p NTPSynchronized --value":
				return []byte("yes\n"), nil
			case "/usr/bin/chronyc -n tracking":
				return []byte("System time     : 0.000421000 seconds slow of NTP time\nLeap status     : Normal\n"), nil
			case "/usr/bin/systemctl is-enabled sleep.target",
				"/usr/bin/systemctl is-enabled suspend.target",
				"/usr/bin/systemctl is-enabled hibernate.target",
				"/usr/bin/systemctl is-enabled hybrid-sleep.target":
				return []byte("masked\n"), nil
			case "/usr/bin/systemd-analyze cat-config systemd/logind.conf":
				return []byte("[Login]\nIdleAction=ignore\n"), nil
			default:
				return nil, errors.New("unexpected: " + cmd)
			}
		},
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		facts := collectHostDiagFacts(ctx, deps)
		if !facts.TailscalePresent || !facts.ClockProbed || !facts.PowerProbed {
			b.Fatalf("incomplete facts: %+v", facts)
		}
	}
}
