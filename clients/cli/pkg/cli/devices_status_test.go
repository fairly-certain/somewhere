package cli

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// devicesStatusFixture is a GET /v1/devices/status answer with one peer on each of the six
// canonical routes: a DERP-relayed peer with swd's ordered hints, an idle peer with none, a
// draining peer, and an unreachable peer with its error.
const devicesStatusFixture = `{
  "contract_version": 9,
  "scope": "diagnostics:read",
  "delegated": false,
  "policy": { "allow_router_portmapping_hints": false },
  "local": {
    "daemon": "dmn_local",
    "sources": [{"mode":"display","readiness":"ready","token_persisted":false},{"mode":"virtual","readiness":"ready","token_persisted":false}],
    "draining": false,
    "agent_running": true,
    "readiness": "ready",
    "os": "macos",
    "form_factor": "desktop",
    "roles": ["input_source", "input_sink"],
    "os_permissions": { "accessibility": "granted", "screen_recording": "denied" },
    "tailscale": { "reachable": true, "backend_state": "Running", "health_warnings": ["Some peers are relayed"] }
  },
  "peers": [
    {
      "daemon": "dmn_lan", "display_name": "desk", "reachable": true, "draining": false, "agent_running": true,
      "sources": [{"mode":"display","readiness":"ready","token_persisted":true},{"mode":"virtual","readiness":"needs_consent","token_persisted":false}],
      "readiness": "ready", "os": "linux", "form_factor": "desktop", "roles": ["input_sink"],
      "network_path": { "kind": "direct_lan" }, "network_path_kind": "direct_lan", "remediation_hints": []
    },
    {
      "daemon": "dmn_direct", "display_name": "studio", "reachable": true, "draining": false, "agent_running": true,
      "sources": [],
      "readiness": "ready", "os": "macos", "form_factor": "laptop", "roles": ["input_sink"],
      "network_path": { "kind": "tailscale_direct" }, "network_path_kind": "tailscale_direct", "remediation_hints": []
    },
    {
      "daemon": "dmn_relay", "display_name": "office", "reachable": true, "draining": false, "agent_running": true,
      "sources": [{"mode":"display"},{"mode":"virtual","readiness":"unknown"}],
      "readiness": "ready", "os": "windows", "form_factor": "desktop", "roles": ["input_sink"],
      "network_path": { "kind": "tailscale_peer_relay" }, "network_path_kind": "tailscale_peer_relay", "remediation_hints": []
    },
    {
      "daemon": "dmn_derp", "display_name": "maybe", "reachable": true, "draining": false, "agent_running": true,
      "readiness": "needs_consent", "os": "linux", "form_factor": "desktop", "roles": ["input_source", "input_sink", "screen_source"],
      "os_permissions": { "input": "granted" },
      "network_path": { "kind": "tailscale_derp", "region": "lhr" }, "network_path_kind": "tailscale_derp",
      "remediation_hints": [
        { "id": "check_ipv6_reachability", "priority": 3, "title": "Check native IPv6 reachability", "detail": "Verify native IPv6 reachability on both hosts." },
        { "id": "bypass_local_proxy_tun", "priority": 1, "title": "Bypass local proxy or VPN TUN for Tailscale", "detail": "Exclude the Tailscale ranges from any local proxy." },
        { "id": "allow_tailscale_udp", "priority": 2, "title": "Allow Tailscale WireGuard UDP through the host firewall", "detail": "Permit WireGuard UDP for tailscaled." }
      ]
    },
    {
      "daemon": "dmn_idle", "display_name": "attic", "reachable": true, "draining": false, "agent_running": true,
      "readiness": "ready", "os": "linux", "form_factor": "desktop", "roles": ["input_sink"],
      "network_path": { "kind": "idle" }, "network_path_kind": "idle", "remediation_hints": []
    },
    {
      "daemon": "dmn_asleep", "display_name": "travel", "reachable": false, "draining": true, "agent_running": false,
      "readiness": "unavailable", "os": "macos", "form_factor": "laptop", "roles": [],
      "network_path": { "kind": "unavailable" }, "network_path_kind": "unavailable",
      "remediation_hints": [
        { "id": "peer_sleeping_or_draining", "priority": 1, "title": "Wait for the peer to wake", "detail": "The remote peer signalled a pre-sleep drain." }
      ],
      "error": "timed out probing peer seat status"
    }
  ]
}`

// serveDevicesStatus answers GET /v1/devices/status on f with body at status, recording
// each request's headers.
func serveDevicesStatus(f *fakeForged, status int, body string) func() []http.Header {
	var (
		mu   sync.Mutex
		seen []http.Header
	)
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet || r.URL.Path != devicesStatusPath {
			return false
		}
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
		return true
	}
	return func() []http.Header {
		mu.Lock()
		defer mu.Unlock()
		return append([]http.Header(nil), seen...)
	}
}

func TestDevicesStatusJSONPreservesCanonicalProjection(t *testing.T) {
	for _, args := range [][]string{
		{"devices", "status", "-o", "json"},
		{"admin", "devices", "status", "-o", "json"},
	} {
		t.Run(strings.Join(args[:len(args)-2], " "), func(t *testing.T) {
			f := newFakeForged(t)
			requests := serveDevicesStatus(f, http.StatusOK, devicesStatusFixture)
			stdout, stderr, err := runCLIWithFake(t, f, nil, args...)
			if err != nil {
				t.Fatalf("sw %s: %v\nstderr: %s", strings.Join(args, " "), err, stderr)
			}
			var got, want map[string]any
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("output is not JSON: %v\n%s", err, stdout)
			}
			if err := json.Unmarshal([]byte(devicesStatusFixture), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("-o json changed the projection:\ngot  %s\nwant %s", stdout, devicesStatusFixture)
			}
			kinds := []string{}
			for _, p := range got["peers"].([]any) {
				kinds = append(kinds, p.(map[string]any)["network_path"].(map[string]any)["kind"].(string))
			}
			wantKinds := []string{"direct_lan", "tailscale_direct", "tailscale_peer_relay", "tailscale_derp", "idle", "unavailable"}
			if !reflect.DeepEqual(kinds, wantKinds) {
				t.Errorf("network_path kinds = %v, want %v", kinds, wantKinds)
			}
			for _, h := range requests() {
				if h.Get(contract.DelegationHeader) != "" || h.Get(deviceScopeHeader) != "" {
					t.Errorf("a local read sent delegation headers: %v", h)
				}
			}
		})
	}
}

func TestDevicesStatusHumanFormatsEveryRouteTruthfully(t *testing.T) {
	f := newFakeForged(t)
	serveDevicesStatus(f, http.StatusOK, devicesStatusFixture)
	stdout, stderr, err := runCLIWithFake(t, f, nil, "devices", "status")
	if err != nil {
		t.Fatalf("sw devices status: %v\nstderr: %s", err, stderr)
	}
	for _, want := range []string{
		"Local: dmn_local (macos/desktop) readiness=ready agent=running draining=no tailscale=Running",
		"Missing OS permissions: screen_recording=denied",
		"Tailscale health: Some peers are relayed",
		"Reported sources: display=ready (saved token=no), virtual=ready (saved token=no)",
		"Reported sources for desk: display=ready (saved token=yes) [capture unverified], virtual=needs_consent (saved token=no)",
		"Reported sources for studio: none reported",
		"Reported sources for office: display=unknown (saved token=unknown), virtual=unknown (saved token=unknown)",
		"Reported sources for attic: unknown",
		"PEER", "DAEMON", "ROUTE", "READINESS", "DRAINING", "OS",
		"direct_lan", "tailscale_direct", "tailscale_peer_relay", "tailscale_derp (lhr)", "idle", "unavailable",
		"Remediation for maybe (tailscale_derp (lhr)):",
		"travel is unreachable: timed out probing peer seat status",
		"Remediation for travel (unavailable):",
		"1. Wait for the peer to wake",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	// The DERP hints print in priority order.
	first := strings.Index(stdout, "1. Bypass local proxy or VPN TUN for Tailscale")
	second := strings.Index(stdout, "2. Allow Tailscale WireGuard UDP through the host firewall")
	third := strings.Index(stdout, "3. Check native IPv6 reachability")
	if first < 0 || second < first || third < second {
		t.Errorf("DERP hints are not in priority order:\n%s", stdout)
	}
	// The draining peer is marked; the others are not.
	for _, line := range strings.Split(stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 6 || !strings.HasPrefix(fields[1], "dmn_") {
			continue
		}
		wantDraining := "no"
		if fields[0] == "travel" {
			wantDraining = "yes"
		}
		if fields[4] != wantDraining {
			t.Errorf("peer %s DRAINING = %s, want %s", fields[0], fields[4], wantDraining)
		}
	}
	// Only the DERP and unavailable peers have remediation; an idle or healthy route has none.
	if got := strings.Count(stdout, "Remediation for "); got != 2 {
		t.Errorf("remediation sections = %d, want 2:\n%s", got, stdout)
	}
	for _, name := range []string{"desk", "studio", "office", "attic"} {
		if strings.Contains(stdout, "Remediation for "+name) {
			t.Errorf("%s shows remediation it does not have:\n%s", name, stdout)
		}
	}
	if strings.Count(stdout, "Bypass local proxy") != 1 {
		t.Errorf("DERP hints printed for a peer that is not DERP-relayed:\n%s", stdout)
	}
}

func TestDevicesStatusIdlePeerNeverShowsDERPHints(t *testing.T) {
	// Even a hint swd should never send for an idle route stays out of the human view.
	p := devicesPeer{NetworkPathKind: networkPathIdle, NetworkPath: devicesNetworkPath{Kind: networkPathIdle},
		RemediationHints: []devicesRemediation{{ID: "bypass_local_proxy_tun", Priority: 1, Title: "Bypass"}}}
	if hints := peerHints(p); len(hints) != 0 {
		t.Errorf("idle peer hints = %v, want none", hints)
	}
	derp := devicesPeer{NetworkPathKind: networkPathTailscaleDERP, NetworkPath: devicesNetworkPath{Kind: networkPathTailscaleDERP}}
	if got := formatNetworkPath(derp); got != "tailscale_derp" {
		t.Errorf("DERP route without a region = %q, want tailscale_derp", got)
	}
}

func TestDevicesStatusQuietPrintsOneLinePerPeer(t *testing.T) {
	f := newFakeForged(t)
	serveDevicesStatus(f, http.StatusOK, devicesStatusFixture)
	stdout, _, err := runCLIWithFake(t, f, nil, "devices", "status", "-o", "quiet")
	if err != nil {
		t.Fatal(err)
	}
	want := "dmn_lan\tdirect_lan\tready\n" +
		"dmn_direct\ttailscale_direct\tready\n" +
		"dmn_relay\ttailscale_peer_relay\tready\n" +
		"dmn_derp\ttailscale_derp\tneeds_consent\n" +
		"dmn_idle\tidle\tready\n" +
		"dmn_asleep\tunavailable\tunavailable\n"
	if stdout != want {
		t.Errorf("-o quiet =\n%q\nwant\n%q", stdout, want)
	}
}

func TestDevicesStatusDelegationSendsDiagnosticsScope(t *testing.T) {
	f := newFakeForged(t)
	delegated := strings.Replace(devicesStatusFixture, `"delegated": false`, `"delegated": true`, 1)
	requests := serveDevicesStatus(f, http.StatusOK, delegated)
	stdout, stderr, err := runCLIWithFake(t, f, nil, "devices", "status", "--delegation", "dec_diag1", "-o", "json")
	if err != nil {
		t.Fatalf("sw devices status --delegation: %v\nstderr: %s", err, stderr)
	}
	seen := requests()
	if len(seen) != 1 {
		t.Fatalf("GET %s requests = %d, want 1", devicesStatusPath, len(seen))
	}
	if got := seen[0].Get("Sw-Delegation"); got != "dec_diag1" {
		t.Errorf("Sw-Delegation = %q, want dec_diag1", got)
	}
	if got := seen[0].Get("Sw-Device-Scope"); got != "diagnostics:read" {
		t.Errorf("Sw-Device-Scope = %q, want diagnostics:read", got)
	}
	if got := seen[0].Get(contract.APIHeader); got != "1" {
		t.Errorf("%s = %q, want 1", contract.APIHeader, got)
	}
	var got devicesStatus
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Delegated || got.Scope != "diagnostics:read" {
		t.Errorf("delegated read = %+v", got)
	}
}

func TestDevicesStatusRefusalSurfacesCodeAndHint(t *testing.T) {
	refusal := `{"contract_version": 9, "error": {"code": "forbidden", "reason": "SW_DEVICE_DELEGATION_FORBIDDEN",
		"message": "a delegated run may read device status only under the read-only diagnostics scope",
		"hint": "Send Sw-Device-Scope: diagnostics:read with the delegated request."}}`
	for _, format := range []string{"json", "table"} {
		t.Run(format, func(t *testing.T) {
			f := newFakeForged(t)
			serveDevicesStatus(f, http.StatusForbidden, refusal)
			stdout, _, err := runCLIWithFake(t, f, nil, "devices", "status", "--delegation", "dec_nodiag", "-o", format)
			if err == nil {
				t.Fatal("a 403 refusal succeeded")
			}
			if !strings.Contains(err.Error(), "SW_DEVICE_DELEGATION_FORBIDDEN") {
				t.Errorf("error %q lacks the refusal code", err)
			}
			if format == "table" {
				if stdout != "" {
					t.Errorf("table refusal printed to stdout: %q", stdout)
				}
				return
			}
			var doc struct {
				Error struct {
					Reason string `json:"reason"`
					Hint   string `json:"hint"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatalf("-o json refusal is not JSON: %v\n%s", err, stdout)
			}
			if doc.Error.Reason != "SW_DEVICE_DELEGATION_FORBIDDEN" {
				t.Errorf("reason = %q", doc.Error.Reason)
			}
			if !strings.Contains(doc.Error.Hint, "diagnostics:read") {
				t.Errorf("hint = %q", doc.Error.Hint)
			}
		})
	}
}

func TestDevicesStatusHumanDistinguishesReachablePeerWithStoppedAgent(t *testing.T) {
	fixture := `{
  "contract_version": 9,
  "scope": "diagnostics:read",
  "delegated": false,
  "policy": { "allow_router_portmapping_hints": false },
  "local": {
    "daemon": "dmn_local", "draining": false, "agent_running": true,
    "readiness": "ready", "os": "macos", "form_factor": "laptop", "roles": ["input_source"],
    "tailscale": { "reachable": true, "backend_state": "Running", "health_warnings": [] }
  },
  "peers": [
    {
      "daemon": "dmn_linux", "display_name": "actuallymaybe-linux", "reachable": true, "draining": false,
      "agent_running": false, "readiness": "no_gui_session", "os": "linux", "form_factor": "desktop", "roles": [],
      "network_path": { "kind": "tailscale_direct" }, "network_path_kind": "tailscale_direct",
      "remediation_hints": [],
      "error": "desktop session is not signed in yet; sign in on this computer to start plugged-in-agent"
    }
  ]
}`
	f := newFakeForged(t)
	serveDevicesStatus(f, http.StatusOK, fixture)
	stdout, stderr, err := runCLIWithFake(t, f, nil, "devices", "status")
	if err != nil {
		t.Fatalf("sw devices status: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stdout, "actuallymaybe-linux agent is not running: desktop session is not signed in yet") {
		t.Errorf("expected agent-stopped message, got:\n%s", stdout)
	}
	if strings.Contains(stdout, "actuallymaybe-linux is unreachable:") {
		t.Errorf("reachable peer with stopped agent must not be printed as unreachable:\n%s", stdout)
	}
}

func TestDevicesStatusHumanParsesStructuredPermissionReportWithoutMetadataFalseAlarms(t *testing.T) {
	fixture := `{
  "contract_version": 9,
  "scope": "diagnostics:read",
  "delegated": false,
  "policy": { "allow_router_portmapping_hints": false },
  "local": {
    "daemon": "dmn_mac", "draining": false, "agent_running": true,
    "readiness": "ready", "os": "macos", "form_factor": "desktop", "roles": ["input_source"],
    "os_permissions": {
      "app_bundle_path": "/Applications/Plugged-In Agent.app",
      "os_label": "macOS 27.3 (Privacy & Security)",
      "responsible_app": "Plugged-In Agent.app",
      "entries": [
        {"kind": "accessibility", "display_title": "Device Control and Data Access (Accessibility)", "status": "granted", "detail": "Granted"},
        {"kind": "screen_recording", "display_title": "Screen & System Audio Recording", "status": "granted", "detail": "Granted"},
        {"kind": "full_disk_access", "display_title": "Full Disk Access", "status": "missing", "detail": "Optional for now"}
      ]
    },
    "tailscale": { "reachable": true, "backend_state": "Running", "health_warnings": [] }
  },
  "peers": [
    {
      "daemon": "dmn_linux", "display_name": "actuallymaybe-linux", "reachable": true, "draining": false,
      "agent_running": true, "readiness": "ready", "os": "linux", "form_factor": "desktop", "roles": ["input_sink"],
      "os_permissions": {
        "app_bundle_path": null,
        "os_label": "Linux (Wayland Portals + uinput/VA-API)",
        "responsible_app": "plugged-in-agent",
        "entries": [
          {"kind": "accessibility", "status": "granted"},
          {"kind": "screen_recording", "status": "granted"},
          {"kind": "full_disk_access", "status": "not_applicable"}
        ]
      },
      "network_path": { "kind": "tailscale_direct" }, "network_path_kind": "tailscale_direct", "remediation_hints": []
    }
  ]
}`
	f := newFakeForged(t)
	serveDevicesStatus(f, http.StatusOK, fixture)
	stdout, stderr, err := runCLIWithFake(t, f, nil, "devices", "status")
	if err != nil {
		t.Fatalf("sw devices status: %v\nstderr: %s", err, stderr)
	}
	for _, forbidden := range []string{
		"Missing OS permissions:",
		"missing OS permissions:",
		"app_bundle_path=",
		"os_label=",
		"responsible_app=",
	} {
		if strings.Contains(stdout, forbidden) {
			t.Errorf("output must not contain %q:\n%s", forbidden, stdout)
		}
	}
	if !strings.Contains(stdout, "Optional OS permissions not granted: full_disk_access") {
		t.Errorf("expected optional full_disk_access note, got:\n%s", stdout)
	}
}

func TestDevicesStatusHumanSurfacesRequiredStructuredPermissionWithRemediation(t *testing.T) {
	fixture := `{
  "contract_version": 9,
  "scope": "diagnostics:read",
  "delegated": false,
  "policy": { "allow_router_portmapping_hints": false },
  "local": {
    "daemon": "dmn_mac", "draining": false, "agent_running": true,
    "readiness": "needs_consent", "os": "macos", "form_factor": "desktop", "roles": ["screen_source"],
    "os_permissions": {
      "app_bundle_path": "/Applications/Plugged-In Agent.app",
      "os_label": "macOS 27.3 (Privacy & Security)",
      "responsible_app": "Plugged-In Agent.app",
      "entries": [
        {"kind": "accessibility", "display_title": "Accessibility", "status": "granted"},
        {"kind": "screen_recording", "display_title": "Screen & System Audio Recording", "status": "missing", "detail": "Enable Plugged-In Agent.app in System Settings -> Privacy & Security -> Screen & System Audio Recording, then click Relaunch."}
      ]
    },
    "tailscale": { "reachable": true, "backend_state": "Running", "health_warnings": [] }
  },
  "peers": []
}`
	f := newFakeForged(t)
	serveDevicesStatus(f, http.StatusOK, fixture)
	stdout, stderr, err := runCLIWithFake(t, f, nil, "devices", "status")
	if err != nil {
		t.Fatalf("sw devices status: %v\nstderr: %s", err, stderr)
	}
	for _, want := range []string{
		"Missing OS permissions: screen_recording=missing (for Plugged-In Agent.app)",
		"Screen & System Audio Recording: Enable Plugged-In Agent.app in System Settings",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
}

func TestEvaluateDoctorDeviceSeatChecks(t *testing.T) {
	// 1. Agent stopped -> warn with actionable fix mentioning agent.log & codesign.
	stopped := evaluateDoctorDeviceSeatChecks(devicesLocal{
		AgentRunning: false,
		Error:        "Plugged-In Agent is not running",
	})
	if len(stopped) != 1 || stopped[0].Level != "warn" || stopped[0].Subject != "seat" {
		t.Fatalf("stopped checks = %+v, want 1 warn", stopped)
	}
	if !strings.Contains(stopped[0].Fix, "code-signature") {
		t.Errorf("stopped fix should mention code-signature troubleshooting: %q", stopped[0].Fix)
	}

	// 2. Agent running, required permission missing -> warn with fix.
	missingReq := evaluateDoctorDeviceSeatChecks(devicesLocal{
		AgentRunning: true,
		OSPermissions: map[string]any{
			"responsible_app": "Plugged-In Agent.app",
			"entries": []any{
				map[string]any{"kind": "accessibility", "display_title": "Accessibility", "status": "missing", "detail": "Enable Plugged-In Agent.app in Privacy & Security."},
				map[string]any{"kind": "screen_recording", "display_title": "Screen Recording", "status": "granted"},
			},
		},
	})
	if len(missingReq) != 1 || missingReq[0].Level != "warn" || missingReq[0].Name != "os-permissions" {
		t.Fatalf("missingReq checks = %+v, want 1 os-permissions warn", missingReq)
	}
	if !strings.Contains(missingReq[0].Message, "Plugged-In Agent.app") || !strings.Contains(missingReq[0].Fix, "Privacy & Security") {
		t.Errorf("unexpected missingReq check: %+v", missingReq[0])
	}

	// 3. Agent running, required permissions granted, optional full_disk_access missing -> ok.
	healthy := evaluateDoctorDeviceSeatChecks(devicesLocal{
		AgentRunning: true,
		OSPermissions: map[string]any{
			"responsible_app": "Plugged-In Agent.app",
			"entries": []any{
				map[string]any{"kind": "accessibility", "status": "granted"},
				map[string]any{"kind": "screen_recording", "status": "granted"},
				map[string]any{"kind": "full_disk_access", "status": "missing"},
			},
		},
	})
	if len(healthy) != 1 || healthy[0].Level != "ok" {
		t.Fatalf("healthy checks = %+v, want 1 ok", healthy)
	}
	if !strings.Contains(healthy[0].Message, "full_disk_access") {
		t.Errorf("healthy message should note optional full_disk_access: %q", healthy[0].Message)
	}
}
