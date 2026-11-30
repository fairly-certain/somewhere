package machined

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Opt-in qualification runs only inside the diskless diagnostic VM. The normal
// gate never creates host links. The guest init checks resolver behaviour after
// this test leaves the owned bridge and carrier ready.
func TestNativeNetworkCarrierInIsolatedKernel(t *testing.T) {
	commandLine, err := os.ReadFile("/proc/cmdline")
	if err != nil || !strings.Contains(" "+strings.TrimSpace(string(commandLine))+" ", " forge_qualify_network=1 ") {
		t.Skip("requires isolated network qualification kernel")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated kernel qualification requires guest root")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	native := nativeNetwork{runner: runner.ExecRunner{}}
	snapshot, err := native.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range snapshot.Links {
		if link.Name != "lo" {
			t.Fatal("qualification requires a guest with no external links", link.Name)
		}
	}
	r, err := OpenRegistry(ctx, filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.network = native
	topology, err := r.InitialiseNetwork(ctx, NetworkRequest{Subnet: "172.31.240.0/24", MTU: 1280}, 0)
	if err != nil || topology.CarrierIndex == 0 || topology.Stage != "topology-ready" {
		t.Fatal("native topology did not become ready", topology, err)
	}
	links, err := native.links(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := r.NetworkInventory(ctx)
	if err != nil || !reflect.DeepEqual(*inventory.Topology, topology) {
		t.Fatal("native inventory lost ownership", inventory, err)
	}
	replay, err := r.InitialiseNetwork(ctx, NetworkRequest{}, 0)
	if err != nil || !reflect.DeepEqual(topology, replay) {
		t.Fatal("native replay changed ownership", replay, err)
	}
	after, err := native.links(ctx)
	if err != nil || !reflect.DeepEqual(links, after) {
		t.Fatal("inventory or ready replay changed kernel links", after, err)
	}
	runLink := func(state string) {
		t.Helper()
		if _, err := native.ip(ctx, "link", "set", "dev", carrierName(topology), state); err != nil {
			t.Fatal(err)
		}
	}
	runLink("down")
	if _, err := r.InitialiseNetwork(ctx, NetworkRequest{}, 0); err == nil {
		t.Fatal("ready replay repaired a down carrier")
	}
	down, err := native.links(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range down {
		if link.Name == carrierName(topology) && link.Up {
			t.Fatal("failed observation brought carrier up")
		}
	}
	runLink("up")
	recovered, err := r.InitialiseNetwork(ctx, NetworkRequest{}, 0)
	if err != nil || recovered.CarrierIndex != topology.CarrierIndex || recovered.BridgeIndex != topology.BridgeIndex || recovered.ErrorCode != "" {
		t.Fatal("restored carrier did not recover same identities", recovered, err)
	}
	t.Run("firewall-generations", func(t *testing.T) { qualifyNativeFirewallGenerations(t, ctx, recovered) })
}

func qualifyNativeFirewallGenerations(t *testing.T, ctx context.Context, topology NetworkTopology) {
	t.Helper()
	native := nativeFirewall{runner: runner.ExecRunner{}}
	empty, err := renderNetworkFirewall(topology, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, lease := networkNativeFixtures(t)
	lease.NetworkID, lease.HostBootID = topology.ID, topology.HostBootID
	full, err := renderNetworkFirewall(topology, []NetworkLease{lease})
	if err != nil {
		t.Fatal(err)
	}
	// Stored generations pass through JSON, just as they do in the registry.
	data, err := json.Marshal([]NetworkFirewallPlan{empty, full})
	if err != nil {
		t.Fatal(err)
	}
	var known []NetworkFirewallPlan
	if err := json.Unmarshal(data, &known); err != nil {
		t.Fatal(err)
	}
	for _, plan := range []NetworkFirewallPlan{empty, full, full} {
		if got, err := native.Ensure(ctx, plan, known); err != nil || got != plan.PolicySHA256 {
			state, _ := native.run(ctx, "/usr/sbin/nft", []string{"--json", "list", "ruleset"}, "")
			t.Fatalf("native firewall generation: %s %v\n%s", got, err, state)
		}
	}
	if got, err := native.Inspect(ctx, full); err != nil || got != full.PolicySHA256 {
		t.Fatal("installed policy is not a read-only match", got, err)
	}
}
