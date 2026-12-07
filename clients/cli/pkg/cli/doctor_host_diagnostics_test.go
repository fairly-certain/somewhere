package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
)

func init() {
	// Keep unit tests hermetic and fast by default; tests covering host diagnostics
	// inject fakes via daemonAccess.hostDiagCollect or call collectHostDiagFacts directly.
	defaultHostDiagCollector = func(context.Context) hostDiagFacts { return hostDiagFacts{} }
}

func diagBoolPtr(v bool) *bool { return &v }
func diagIntPtr(v int) *int    { return &v }

func TestEvaluateTailscaleStateAndKeyExpiry(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	expired := now.Add(-24 * time.Hour)
	soon := now.Add(10 * 24 * time.Hour)
	later := now.Add(90 * 24 * time.Hour)

	cases := []struct {
		name       string
		facts      hostDiagFacts
		unattended bool
		wantLevel  string
		wantSubstr string
	}{
		{
			name:       "unreadable status is unknown",
			facts:      hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: false},
			wantLevel:  "unknown",
			wantSubstr: "did not report active key expiry",
		},
		{
			name:       "self present while NeedsLogin is unknown (not ok)",
			facts:      hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: true, TailscaleHasSelf: true, TailscaleBackendState: "NeedsLogin", TailscaleKeyExpiry: nil},
			unattended: true,
			wantLevel:  "unknown",
			wantSubstr: "did not report active key expiry",
		},
		{
			name:       "disabled key expiry while Running is ok",
			facts:      hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: true, TailscaleHasSelf: true, TailscaleBackendState: "Running", TailscaleKeyExpiry: nil},
			unattended: true,
			wantLevel:  "ok",
			wantSubstr: "key expiry disabled",
		},
		{
			name:       "expired key warns",
			facts:      hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: true, TailscaleHasSelf: true, TailscaleBackendState: "Running", TailscaleKeyExpiry: &expired},
			wantLevel:  "warn",
			wantSubstr: "expired",
		},
		{
			name:       "expiring within 30 days warns",
			facts:      hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: true, TailscaleHasSelf: true, TailscaleBackendState: "Running", TailscaleKeyExpiry: &soon},
			wantLevel:  "warn",
			wantSubstr: "expires in 10 day(s)",
		},
		{
			name:       "expiring later on VPN gateway host warns",
			facts:      hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: true, TailscaleHasSelf: true, TailscaleBackendState: "Running", TailscaleKeyExpiry: &later},
			unattended: true,
			wantLevel:  "warn",
			wantSubstr: "VPN gateway host",
		},
		{
			name:       "expiring later on laptop is info",
			facts:      hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: true, TailscaleHasSelf: true, TailscaleBackendState: "Running", TailscaleKeyExpiry: &later},
			unattended: false,
			wantLevel:  "info",
			wantSubstr: "2027-03-07",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateTailscaleKeyExpiry(tc.facts, tc.unattended, now)
			if got.Level != tc.wantLevel || !strings.Contains(got.Message, tc.wantSubstr) {
				t.Fatalf("got %+v, want level=%q substr=%q", got, tc.wantLevel, tc.wantSubstr)
			}
		})
	}

	if st := evaluateTailscaleState(hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: true, TailscaleBackendState: "NeedsLogin"}); st.Level != "warn" || st.Fix != "tailscale up" {
		t.Fatalf("expected NeedsLogin state warn, got %+v", st)
	}
	if st := evaluateTailscaleState(hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: true, TailscaleBackendState: "Running"}); st.Level != "ok" {
		t.Fatalf("expected Running state ok, got %+v", st)
	}
}

func TestEvaluateTailscaleVersionAndSubnetRoutes(t *testing.T) {
	if got := evaluateTailscaleVersion(hostDiagFacts{TailscalePresent: true, TailscaleStatusRead: true, TailscaleVersion: "1.92.1-t123"}); got.Level != "info" || !strings.Contains(got.Message, "1.92.1-t123") {
		t.Fatalf("expected info local version, got %+v", got)
	}
	if got := evaluateTailscaleVersion(hostDiagFacts{TailscalePresent: true}); got.Level != "unknown" {
		t.Fatalf("expected unknown missing version, got %+v", got)
	}

	rCases := []struct {
		name      string
		os        string
		iface     string
		lanIsTS   *bool
		wantLevel string
		wantFix   string
	}{
		{"unreadable gateway", "linux", "", nil, "unknown", ""},
		{"linux direct LAN", "linux", "enp3s0", nil, "ok", ""},
		{"linux hijacked via tailscale0", "linux", "tailscale0", nil, "warn", "tailscale set --accept-routes=false"},
		{"macos hijacked via confirmed Tailscale utun", "darwin", "utun4", diagBoolPtr(true), "warn", "tailscale set --accept-routes=false"},
		{"macos corporate VPN utun not owned by Tailscale is info", "darwin", "utun4", diagBoolPtr(false), "info", ""},
		{"macos unconfirmed utun is unknown", "darwin", "utun4", nil, "unknown", ""},
		{"macos direct LAN", "darwin", "en0", nil, "ok", ""},
	}
	for _, tc := range rCases {
		t.Run("routes/"+tc.name, func(t *testing.T) {
			got := evaluateTailscaleSubnetRoutes(hostDiagFacts{
				OS:                  tc.os,
				TailscalePresent:    true,
				LANRouteInterface:   tc.iface,
				LANRouteIsTailscale: tc.lanIsTS,
			})
			if got.Level != tc.wantLevel || got.Fix != tc.wantFix {
				t.Fatalf("got %+v, want level=%q fix=%q", got, tc.wantLevel, tc.wantFix)
			}
		})
	}
}

func TestEvaluateHostClockAndPowerPolicy(t *testing.T) {
	clockCases := []struct {
		name      string
		facts     hostDiagFacts
		wantLevel string
	}{
		{"linux synced small offset", hostDiagFacts{OS: "linux", ClockProbed: true, TimeSynced: "yes", TimeOffset: "-5.880ms"}, "ok"},
		{"linux chrony normal leap without timedatectl", hostDiagFacts{OS: "linux", ClockProbed: true, ChronyLeapStatus: "Normal", TimeOffset: "0.002s"}, "ok"},
		{"linux chrony unsynced without timedatectl warns", hostDiagFacts{OS: "linux", ClockProbed: true, ChronyLeapStatus: "Not synchronised", TimeOffset: "0.002s"}, "warn"},
		{"linux bare chrony offset without sync status is unknown", hostDiagFacts{OS: "linux", ClockProbed: true, TimeOffset: "0.002s"}, "unknown"},
		{"linux not synced", hostDiagFacts{OS: "linux", ClockProbed: true, TimeSynced: "no", TimeOffset: "0.002s"}, "warn"},
		{"linux compound offset over 1s", hostDiagFacts{OS: "linux", ClockProbed: true, TimeSynced: "yes", TimeOffset: "1min 4.5s"}, "warn"},
		{"linux large day offset warns", hostDiagFacts{OS: "linux", ClockProbed: true, TimeSynced: "yes", TimeOffset: "2d 3h"}, "warn"},
		{"linux unparseable offset is unknown", hostDiagFacts{OS: "linux", ClockProbed: true, TimeSynced: "yes", TimeOffset: "3y 2month"}, "unknown"},
		{"linux unreadable", hostDiagFacts{OS: "linux", ClockProbed: true}, "unknown"},
		{"darwin accurate", hostDiagFacts{OS: "darwin", ClockProbed: true, TimeOffset: "+0.042s"}, "ok"},
		{"darwin drifted", hostDiagFacts{OS: "darwin", ClockProbed: true, TimeOffset: "-2.500s"}, "warn"},
		{"darwin timeout", hostDiagFacts{OS: "darwin", ClockProbed: true}, "unknown"},
	}
	for _, tc := range clockCases {
		t.Run("clock/"+tc.name, func(t *testing.T) {
			got := evaluateHostClock(tc.facts)
			if got.Level != tc.wantLevel {
				t.Fatalf("got %+v, want level=%q", got, tc.wantLevel)
			}
		})
	}

	powerCases := []struct {
		name       string
		facts      hostDiagFacts
		unattended bool
		wantLevel  string
	}{
		{"darwin sleep 0 ok", hostDiagFacts{OS: "darwin", PowerProbed: true, ACSleep: diagIntPtr(0)}, true, "ok"},
		{"darwin sleep 10 unattended warns", hostDiagFacts{OS: "darwin", PowerProbed: true, ACSleep: diagIntPtr(10)}, true, "warn"},
		{"darwin sleep 10 laptop info", hostDiagFacts{OS: "darwin", PowerProbed: true, ACSleep: diagIntPtr(10)}, false, "info"},
		{"darwin unreadable unknown", hostDiagFacts{OS: "darwin", PowerProbed: true}, true, "unknown"},
		{
			name: "linux all four masked and ignore ok",
			facts: hostDiagFacts{
				OS:            "linux",
				PowerProbed:   true,
				SleepTargets:  map[string]string{"sleep.target": "masked", "suspend.target": "masked", "hibernate.target": "masked", "hybrid-sleep.target": "masked"},
				LogindIdleAct: "ignore",
			},
			unattended: true,
			wantLevel:  "ok",
		},
		{
			name: "linux partial masked targets is unknown (not ok)",
			facts: hostDiagFacts{
				OS:           "linux",
				PowerProbed:  true,
				SleepTargets: map[string]string{"sleep.target": "masked"},
			},
			unattended: true,
			wantLevel:  "unknown",
		},
		{
			name: "linux unmasked static targets with IdleAction=ignore is info (no nag)",
			facts: hostDiagFacts{
				OS:            "linux",
				PowerProbed:   true,
				SleepTargets:  map[string]string{"sleep.target": "static", "suspend.target": "static"},
				LogindIdleAct: "ignore",
			},
			unattended: true,
			wantLevel:  "info",
		},
		{
			name: "linux unmasked targets with active IdleAction=suspend warns",
			facts: hostDiagFacts{
				OS:            "linux",
				PowerProbed:   true,
				SleepTargets:  map[string]string{"sleep.target": "static"},
				LogindIdleAct: "suspend",
			},
			unattended: false,
			wantLevel:  "warn",
		},
		{
			name:       "linux container unreadable unknown",
			facts:      hostDiagFacts{OS: "linux", PowerProbed: true},
			unattended: true,
			wantLevel:  "unknown",
		},
	}
	for _, tc := range powerCases {
		t.Run("power/"+tc.name, func(t *testing.T) {
			got := evaluateHostPowerPolicy(tc.facts, tc.unattended)
			if got.Level != tc.wantLevel {
				t.Fatalf("got %+v, want level=%q", got, tc.wantLevel)
			}
		})
	}
}

func TestCollectHostDiagFactsWithUpstreamShapedFixtures(t *testing.T) {
	t.Run("linux", func(t *testing.T) {
		now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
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
					// Real upstream ipnstate.Status shape (with --peers=false).
					return []byte(`{"Version":"1.104.4-t9382","BackendState":"Running","TailscaleIPs":["100.64.0.2"],"Self":{"HostName":"host-linux","TailscaleIPs":["100.64.0.2"],"KeyExpiry":"2026-12-20T00:00:00Z"}}`), nil
				case "/usr/bin/ip -4 route show default":
					return []byte("default via 192.168.1.1 dev enp3s0 proto dhcp\n"), nil
				case "/usr/bin/ip -4 route get 192.168.1.1":
					return []byte("192.168.1.1 dev tailscale0 src 100.64.0.1\n"), nil
				case "/usr/bin/timedatectl show -p NTPSynchronized --value":
					return []byte("yes\n"), nil
				case "/usr/bin/chronyc -n tracking":
					return []byte("Reference ID    : A9FEA97B\nSystem time     : 0.000421000 seconds slow of NTP time\nLeap status     : Normal\n"), nil
				case "/usr/bin/systemctl is-enabled sleep.target",
					"/usr/bin/systemctl is-enabled suspend.target",
					"/usr/bin/systemctl is-enabled hibernate.target",
					"/usr/bin/systemctl is-enabled hybrid-sleep.target":
					return []byte("masked\n"), nil
				case "/usr/bin/systemd-analyze cat-config systemd/logind.conf":
					return []byte("[Login]\n#IdleAction=suspend\nIdleAction=ignore\n"), nil
				default:
					// Also proves `tailscale debug prefs` (which contains private keys) is never invoked.
					return nil, errors.New("unexpected command: " + cmd)
				}
			},
		}

		facts := collectHostDiagFacts(context.Background(), deps)
		checks := evaluateHostDiagFacts(facts, true, now)
		byName := make(map[string]cliHostCheck, len(checks))
		for _, c := range checks {
			byName[c.Name] = c
		}

		if byName["tailscale-state"].Level != "ok" {
			t.Fatalf("expected tailscale-state ok, got %+v", byName["tailscale-state"])
		}
		if byName["tailscale-key-expiry"].Level != "warn" {
			t.Fatalf("expected key-expiry warn, got %+v", byName["tailscale-key-expiry"])
		}
		if byName["tailscale-version"].Level != "info" {
			t.Fatalf("expected tailscale-version info, got %+v", byName["tailscale-version"])
		}
		if byName["tailscale-routes"].Level != "warn" || byName["tailscale-routes"].Fix != "tailscale set --accept-routes=false" {
			t.Fatalf("expected tailscale-routes warn with fix, got %+v", byName["tailscale-routes"])
		}
		if byName["clock"].Level != "ok" {
			t.Fatalf("expected clock ok, got %+v", byName["clock"])
		}
		if byName["power-policy"].Level != "ok" {
			t.Fatalf("expected power-policy ok, got %+v", byName["power-policy"])
		}
		raw, _ := json.Marshal(checks)
		if strings.Contains(string(raw), "must-not-leak") {
			t.Fatalf("raw tailscale prefs leaked into host checks: %s", raw)
		}
	})

	t.Run("darwin corporate utun does not falsely blame Tailscale", func(t *testing.T) {
		deps := hostDiagDeps{
			goos: "darwin",
			lookPath: func(bin string) (string, error) {
				switch bin {
				case "tailscale", "route", "ifconfig":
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
					return []byte(`{"Version":"1.104.4","BackendState":"Running","TailscaleIPs":["100.64.0.9"],"Self":{"TailscaleIPs":["100.64.0.9"]}}`), nil
				case "/usr/bin/route -n get default":
					return []byte("   gateway: 192.168.1.1\n interface: en0\n"), nil
				case "/usr/bin/route -n get 192.168.1.1":
					return []byte(" interface: utun4\n"), nil
				case "/usr/bin/ifconfig utun4":
					// Corporate VPN address, NOT Tailscale's 100.64.0.9.
					return []byte("utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST>\n\tinet 10.99.0.4 --> 10.99.0.1 netmask 0xffffffff\n"), nil
				default:
					return nil, errors.New("unexpected command: " + cmd)
				}
			},
		}

		facts := collectHostDiagFacts(context.Background(), deps)
		got := evaluateTailscaleSubnetRoutes(facts)
		if got.Level != "info" || got.Fix != "" {
			t.Fatalf("corporate utun must not falsely warn about Tailscale: %+v", got)
		}
	})

	t.Run("linux exit node advises exit-node-allow-lan-access", func(t *testing.T) {
		got := evaluateTailscaleSubnetRoutes(hostDiagFacts{
			OS:                "linux",
			TailscalePresent:  true,
			TailscaleExitNode: true,
			LANRouteInterface: "tailscale0",
		})
		if got.Level != "warn" || got.Fix != "tailscale set --exit-node-allow-lan-access=true" {
			t.Fatalf("expected exit-node LAN access hint, got %+v", got)
		}
	})
}

func TestDoctorEndToEndIncludesHostDiagnostics(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{
			"key":    "firecracker/dev-1",
			"source": "local",
			"current": map[string]any{
				"host": "local", "machine": "firecracker/dev-1", "provider_instance": "local",
				"observed": "running", "guestd_version": "dev",
				"fleet": map[string]any{"name": "dev-1", "provider": "firecracker", "state": "running"},
			},
		},
	}

	fakeFacts := hostDiagFacts{
		OS:                    "linux",
		TailscalePresent:      true,
		TailscaleStatusRead:   true,
		TailscaleHasSelf:      true,
		TailscaleBackendState: "Running",
		TailscaleVersion:      "1.104.4",
		LANRouteInterface:     "tailscale0",
		ClockProbed:           true,
		TimeSynced:            "yes",
		TimeOffset:            "0.004s",
		PowerProbed:           true,
	}

	deps := Dependencies{
		Role:            role.Host,
		hostDiagCollect: func(context.Context) hostDiagFacts { return fakeFacts },
	}
	out, _, err := f.runWithDeps(deps, "doctor")
	if err != nil {
		t.Fatalf("doctor failed: %v", err)
	}
	for _, want := range []string{
		"host/tailscale-routes",
		"tailscale set --accept-routes=false",
		"host check(s) passed",
		"host check(s) unknown",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, out)
		}
	}

	jsonOut, _, err := f.runWithDeps(deps, "doctor", "-o", "json")
	if err != nil {
		t.Fatalf("doctor -o json failed: %v", err)
	}
	var parsed cliVersionDriftResult
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("invalid doctor JSON: %v\n%s", err, jsonOut)
	}
	if len(parsed.HostChecks) < 6 {
		t.Fatalf("expected >=6 host checks, got %d: %+v", len(parsed.HostChecks), parsed.HostChecks)
	}
}

func BenchmarkEvaluateHostDiagFacts(b *testing.B) {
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
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		checks := evaluateHostDiagFacts(facts, true, now)
		if len(checks) != 6 {
			b.Fatalf("unexpected count %d", len(checks))
		}
	}
}

func BenchmarkParseClockOffsetSeconds(b *testing.B) {
	inputs := []string{"-5.880ms", "0.0013s", "1min 4.5s", "120µs", "+0.042123s"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		if _, ok := parseClockOffsetSeconds(inputs[i%len(inputs)]); !ok {
			b.Fatal("parse failed")
		}
	}
}
