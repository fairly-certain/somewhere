package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func TestVPNWebCommandsRouteThroughForged(t *testing.T) {
	t.Setenv("SOMEWHERE_ROLE", "host")
	fake := startExecFakeDaemon(t)
	run := func(args ...string) string {
		t.Helper()
		var out, stderr bytes.Buffer
		cmd := NewRootCommand(Dependencies{
			Out: &out, ErrOut: &stderr,
			DaemonSocket: fake.socket, IntentDir: fake.intents,
		})
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, stderr.String())
		}
		return out.String()
	}

	pairOut := run("vpn", "web", "pair", "--name", "oneplus")
	if !strings.Contains(pairOut, "PAIR-1234") {
		t.Fatalf("pair output: %q", pairOut)
	}
	devOut := run("vpn", "web", "devices")
	if !strings.Contains(devOut, "dev-1") || !strings.Contains(devOut, "oneplus") {
		t.Fatalf("devices output: %q", devOut)
	}
	revOut := run("vpn", "web", "revoke", "dev-1")
	if !strings.Contains(revOut, "Revoked dev-1") {
		t.Fatalf("revoke output: %q", revOut)
	}
	alertsOut := run("vpn", "web", "alerts", "enable")
	if !strings.Contains(alertsOut, "ntfy-topic-1") {
		t.Fatalf("alerts output: %q", alertsOut)
	}
	if len(fake.hostOps) != 4 ||
		fake.hostOps[0].Capability != capability.VpnWebPairV1 ||
		fake.hostOps[1].Capability != capability.VpnWebDevicesV1 ||
		fake.hostOps[2].Capability != capability.VpnWebRevokeV1 ||
		fake.hostOps[3].Capability != capability.VpnWebAlertsV1 {
		t.Fatalf("unexpected vpn web ops: %+v", fake.hostOps)
	}
}
