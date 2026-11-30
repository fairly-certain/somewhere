package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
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
