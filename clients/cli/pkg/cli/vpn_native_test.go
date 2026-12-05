package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func runVPN(t *testing.T, placement string, args ...string) (string, error) {
	t.Helper()
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{
		Out: &stdout, ErrOut: &stdout,
		LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{VPN: config.VPN{Placement: placement}}, nil
		},
	})
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), err
}

func TestVPNCommandsRefuseAPlacementThatIsNotAvailable(t *testing.T) {
	for _, args := range [][]string{{"vpn", "status"}, {"vpn", "connect"}, {"vpn", "rules"}} {
		if _, err := runVPN(t, "local", args...); err == nil || !strings.Contains(err.Error(), "local VPN placement is not available yet") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestVPNCommandsRouteThroughForged(t *testing.T) {
	t.Setenv("SOMEWHERE_ROLE", "host")
	fake := startExecFakeDaemon(t)
	run := func(args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		cmd := NewRootCommand(Dependencies{
			Out: &stdout, ErrOut: &stderr,
			DaemonSocket: fake.socket, IntentDir: fake.intents,
		})
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, stderr.String())
		}
		return stdout.String()
	}

	if out := run("vpn", "control-status"); !strings.Contains(out, `"connected"`) {
		t.Fatalf("control-status: %q", out)
	}
	if out := run("vpn", "disconnect"); !strings.Contains(out, `"disconnected"`) {
		t.Fatalf("disconnect: %q", out)
	}
	if out := run("vpn", "up"); !strings.Contains(out, "up ok") {
		t.Fatalf("up: %q", out)
	}
	if out := run("vpn", "down"); !strings.Contains(out, "down ok") {
		t.Fatalf("down: %q", out)
	}
	if out := run("vpn", "status"); !strings.Contains(out, "status ok") {
		t.Fatalf("status: %q", out)
	}
	if out := run("vpn", "close-bootstrap"); !strings.Contains(out, "close-bootstrap ok") {
		t.Fatalf("close-bootstrap: %q", out)
	}
	if out := run("vpn", "install"); !strings.Contains(out, "Gateway installed") {
		t.Fatalf("install: %q", out)
	}
	if out := run("vpn", "login"); !strings.Contains(out, "Logged in to Google Cloud") {
		t.Fatalf("login: %q", out)
	}
	if out := run("vpn", "use", "remote"); !strings.Contains(out, "Now using the remote gateway") {
		t.Fatalf("use: %q", out)
	}
	if out := run("vpn", "client", "guard", "--remove"); !strings.Contains(out, "Removed resolver guards") {
		t.Fatalf("client guard: %q", out)
	}

	want := []string{
		capability.VpnControlStatusV1,
		capability.VpnDisconnectV1,
		capability.VpnGatewayUpV1,
		capability.VpnGatewayDownV1,
		capability.VpnGatewayStatusV1,
		capability.VpnGatewayCloseBootstrapV1,
		capability.VpnInstallV1,
		capability.GcloudLoginV1,
		capability.VpnUseV1,
		capability.VpnClientGuardV1,
	}
	if len(fake.hostOps) != len(want) {
		t.Fatalf("got %d ops, want %d: %+v", len(fake.hostOps), len(want), fake.hostOps)
	}
	for i, w := range want {
		if fake.hostOps[i].Capability != w {
			t.Fatalf("op[%d] = %s, want %s", i, fake.hostOps[i].Capability, w)
		}
	}
}

func TestVPNStatusFallsBackToVPNViewWhenGCPGatewayRecordMissing(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.registerStrictSchema(t, capability.VpnGatewayStatusV1, "repeatable-read", map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"structured":      map[string]any{"type": "boolean"},
			"record":          map[string]any{"type": "string"},
			"project":         map[string]any{"type": "string"},
			"target":          map[string]any{"type": "string"},
			"native_settings": map[string]any{"type": "string"},
			"config_path":     map[string]any{"type": "string"},
		},
	})
	f.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
		if in.Capability == capability.VpnGatewayStatusV1 {
			return contract.OperationStateFailed, map[string]any{
				"message": "load gateway record: open /Users/dev/.config/somewhere/work-vpn/gcp.json: no such file or directory; provide --project for the first command",
			}
		}
		return contract.OperationStateSucceeded, map[string]any{}
	}

	// Case 1: no VPN profiles configured -> clean "unconfigured" output, exit 0.
	f.views["vpn"] = []map[string]any{}
	stdout, _, err := f.run(nil, "vpn", "status")
	if err != nil {
		t.Fatalf("vpn status with missing gcp.json failed: %v", err)
	}
	if !strings.Contains(stdout, "unconfigured") {
		t.Fatalf("expected unconfigured status, got:\n%s", stdout)
	}

	jsonOut, _, err := f.run(nil, "vpn", "status", "-o", "json")
	if err != nil {
		t.Fatalf("vpn status -o json with missing gcp.json failed: %v", err)
	}
	var unconf vpnFallbackStatus
	if err := json.Unmarshal([]byte(jsonOut), &unconf); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonOut)
	}
	if unconf.Gateway != "unconfigured" || unconf.State != "unconfigured" {
		t.Fatalf("unexpected unconfigured json status: %+v", unconf)
	}

	// Case 2: configured OpenVPN/WireGuard profile in vpn View -> renders profiles cleanly.
	f.views["vpn"] = []map[string]any{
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
	for _, want := range []string{"work-vpn gateway: unconfigured", "corp*", "wireguard", "connected", "corp.internal"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("vpn status output missing %q:\n%s", want, stdout)
		}
	}

	jsonOut, _, err = f.run(nil, "vpn", "status", "-o", "json")
	if err != nil {
		t.Fatalf("vpn status -o json with profile failed: %v", err)
	}
	var withProf vpnFallbackStatus
	if err := json.Unmarshal([]byte(jsonOut), &withProf); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, jsonOut)
	}
	if withProf.Gateway != "unconfigured" || withProf.State != "connected" || len(withProf.Profiles) != 1 || withProf.Profiles[0].ID != "corp" {
		t.Fatalf("unexpected profile json status: %+v", withProf)
	}
}

func TestVPNStatusMissingDaemonSocketDoesNotReportUnconfigured(t *testing.T) {
	if isMissingVPNGatewayRecordErr(fmt.Errorf("dial unix /tmp/swd.sock: %w", os.ErrNotExist)) {
		t.Fatal("bare ENOENT must not be treated as a missing VPN gateway record")
	}
	if isMissingVPNGatewayRecordErr(clierror.New("SW_DAEMON_NOT_INSTALLED", "load gateway record: gcp.json: no such file or directory").WithCause(os.ErrNotExist)) {
		t.Fatal("SW_DAEMON_NOT_INSTALLED must never be treated as a missing VPN gateway record")
	}
	if isMissingVPNGatewayRecordErr(clierror.New("SW_DAEMON_UNAVAILABLE", "load gateway record: gcp.json: no such file or directory")) {
		t.Fatal("SW_DAEMON_UNAVAILABLE must never be treated as a missing VPN gateway record")
	}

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
