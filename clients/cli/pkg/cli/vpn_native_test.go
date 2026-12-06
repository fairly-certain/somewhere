package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func TestVPNLoginRoutesThroughSwd(t *testing.T) {
	t.Setenv("SOMEWHERE_ROLE", "host")
	fake := startExecFakeDaemon(t)
	var stdout, stderr bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		Out: &stdout, ErrOut: &stderr,
		DaemonSocket: fake.socket, IntentDir: fake.intents,
	})
	cmd.SetArgs([]string{"vpn", "login"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("vpn login: %v: %s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Logged in to Google Cloud") {
		t.Fatalf("login output: %q", stdout.String())
	}
	if len(fake.hostOps) != 1 || fake.hostOps[0].Capability != capability.GcloudLoginV1 {
		t.Fatalf("ops = %+v, want [gcloud.login.v1]", fake.hostOps)
	}
}

func TestVPNStatusReadsMultiVPNView(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)

	// Case 1: no VPN profiles configured -> clean "unconfigured" output, exit 0.
	f.views["vpn"] = []map[string]any{}
	stdout, _, err := f.run(nil, "vpn", "status")
	if err != nil {
		t.Fatalf("vpn status with empty view failed: %v", err)
	}
	if !strings.Contains(stdout, "unconfigured") {
		t.Fatalf("expected unconfigured status, got:\n%s", stdout)
	}

	jsonOut, _, err := f.run(nil, "vpn", "status", "-o", "json")
	if err != nil {
		t.Fatalf("vpn status -o json failed: %v", err)
	}
	var unconf vpnStatusOutput
	if err := json.Unmarshal([]byte(jsonOut), &unconf); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonOut)
	}
	if unconf.State != "unconfigured" {
		t.Fatalf("unexpected unconfigured json status: %+v", unconf)
	}

	// Case 2: configured OpenVPN/WireGuard profile + Split-Tunnel Gateway row -> renders cleanly.
	f.views["vpn"] = []map[string]any{
		{
			"current": map[string]any{
				"kind": "gateway_split_dns",
				"gateway_split_dns": map[string]any{
					"placement": "local-linux",
					"healthy":   true,
				},
			},
		},
		{
			"current": map[string]any{
				"kind": "profile:corp",
				"profile": map[string]any{
					"id":      "corp",
					"driver":  "wireguard",
					"state":   "connected",
					"default": true,
					"domains": []string{"corp.internal"},
				},
			},
		},
	}
	stdout, _, err = f.run(nil, "vpn", "status")
	if err != nil {
		t.Fatalf("vpn status with vpn view profile failed: %v", err)
	}
	for _, want := range []string{"Split-Tunnel Gateway: local-linux", "corp*", "wireguard", "connected", "corp.internal"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("vpn status output missing %q:\n%s", want, stdout)
		}
	}

	jsonOut, _, err = f.run(nil, "vpn", "status", "-o", "json")
	if err != nil {
		t.Fatalf("vpn status -o json with profile failed: %v", err)
	}
	var withProf vpnStatusOutput
	if err := json.Unmarshal([]byte(jsonOut), &withProf); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonOut)
	}
	if withProf.GatewayPlacement != "local-linux" || withProf.State != "connected" || len(withProf.Profiles) != 1 || withProf.Profiles[0].ID != "corp" {
		t.Fatalf("unexpected profile json status: %+v", withProf)
	}
}

func TestVPNStatusMissingDaemonSocketDoesNotReportUnconfigured(t *testing.T) {
	missingSocket := filepath.Join(t.TempDir(), "missing-swd.sock")
	var stdout, stderr bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		Out: &stdout, ErrOut: &stderr,
		DaemonSocket: missingSocket,
		IntentDir:    t.TempDir(),
	})
	cmd.SetArgs([]string{"vpn", "status"})
	err := cmd.Execute()
	code := errorCode(err)
	if code != "SW_DAEMON_NOT_INSTALLED" && code != "SW_DAEMON_UNAVAILABLE" {
		t.Fatalf("vpn status with missing daemon socket returned %v (code=%q), want SW_DAEMON_NOT_INSTALLED or SW_DAEMON_UNAVAILABLE", err, code)
	}
	if strings.Contains(stdout.String(), "unconfigured") {
		t.Fatalf("vpn status with missing daemon socket must not report unconfigured:\n%s", stdout.String())
	}
}
