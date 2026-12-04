package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
)

func TestVPNBoatCommandsRouteThroughForged(t *testing.T) {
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

	if out := run("vpn", "boat", "enrol", "bx_example1"); !strings.Contains(out, "enrolled_for=bx_example1") {
		t.Fatalf("enrol: %q", out)
	}
	if out := run("vpn", "boat", "status", "bx_example1"); !strings.Contains(out, "enrolled_for=bx_example1") {
		t.Fatalf("status: %q", out)
	}
	if out := run("vpn", "boat", "remove", "bx_example1"); !strings.Contains(out, "Deleted") {
		t.Fatalf("remove: %q", out)
	}
	if out := run("vpn", "boat", "prune", "--dry-run"); !strings.Contains(out, "No stale Boat devices") {
		t.Fatalf("prune: %q", out)
	}

	want := []string{
		capability.VpnBoatEnrolV1,
		capability.VpnBoatStatusV1,
		capability.VpnBoatRemoveV1,
		capability.VpnBoatPruneV1,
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

func TestVPNBoatHelpUsesForgeBoatTag(t *testing.T) {
	t.Parallel()
	root := NewRootCommand(Dependencies{})
	vpnCmd := findDirectChild(root, "vpn")
	if vpnCmd == nil {
		t.Fatal("missing vpn command")
	}
	boatCmd := findDirectChild(vpnCmd, "boat")
	if boatCmd == nil {
		t.Fatal("missing vpn boat command")
	}
	for _, name := range []string{"key", "enrol"} {
		sub := findDirectChild(boatCmd, name)
		if sub == nil {
			t.Fatalf("missing vpn boat %s command", name)
		}
		if !strings.Contains(sub.Short, "tag:forge-boat") || strings.Contains(sub.Short, "tag:sw-boat") {
			t.Fatalf("vpn boat %s Short = %q, want tag:forge-boat", name, sub.Short)
		}
	}
}
