package machined

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestNetworkCleanupUnixFencesPolicyAcrossRestartAndReleasesOnlyAfterAbsence(t *testing.T) {
	t.Parallel()
	r, machine, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	addMachine := func(number int) NetworkLease {
		t.Helper()
		spec := machine.Spec
		spec.Name = fmt.Sprintf("network-retirement-%d", number)
		receipt, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: fmt.Sprintf("%032x", number), Spec: spec}, 123)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.PrepareHostIdentity(t.Context(), receipt.Machine.ID, 123); err != nil {
			t.Fatal(err)
		}
		lease, err := r.PrepareNetworkLease(t.Context(), receipt.Machine.ID, 123)
		if err != nil {
			t.Fatal(err)
		}
		return lease
	}
	other := addMachine(22)
	client := registryTestClient(t, r)
	held, err := client.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("c", 32))
	if err != nil {
		t.Fatal(err)
	}
	retired, err := client.RetireMachineProcesses(t.Context(), held.ID, strings.Repeat("d", 32), true)
	if err != nil {
		t.Fatal(err)
	}
	files, err := client.CleanupMachineFiles(t.Context(), retired.ID, strings.Repeat("e", 32))
	if err != nil {
		t.Fatal(err)
	}
	lease := *held.Lease
	before := dns.calls + firewall.calls
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_network_intent BEFORE INSERT ON machine_network_cleanups BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	request := strings.Repeat("f", 32)
	if _, err := client.CleanupMachineNetwork(t.Context(), files.ID, request); err == nil {
		t.Fatal("uncommitted retirement succeeded")
	}
	if dns.calls+firewall.calls != before || network.taps[lease.ID] == 0 {
		t.Fatal("native effect preceded committed exclusion")
	}
	inventory, err := client.NetworkInventory(t.Context())
	if err != nil || len(inventory.ActiveLeases) != 2 {
		t.Fatal("rolled-back intent changed desired leases", inventory, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_network_intent"); err != nil {
		t.Fatal(err)
	}
	allocationHeldDuringPolicy := false
	firewall.before = func(NetworkFirewallPlan, []NetworkFirewallPlan) {
		current, readErr := r.NetworkInventory(t.Context())
		if readErr == nil {
			for _, owned := range current.Leases {
				if owned.ID == lease.ID {
					allocationHeldDuringPolicy = true
				}
			}
		}
	}
	firewall.fail = true
	if _, err := client.CleanupMachineNetwork(t.Context(), files.ID, request); err == nil {
		t.Fatal("failed policy acknowledged")
	}
	if network.taps[lease.ID] == 0 {
		t.Fatal("TAP removed before policy acknowledgement")
	}
	if !allocationHeldDuringPolicy {
		t.Fatal("address released while native TAP still exists")
	}
	firewall.before = nil
	client.Close()
	identities, storage, disks, resolver := r.identities, r.storage, r.diskHost, r.resolver
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.network, r.networkServices, r.firewall, r.identities, r.storage, r.diskHost, r.resolver = physical, network, dns, firewall, identities, storage, disks, resolver
	client = registryTestClient(t, r)
	defer client.Close()
	// Ordinary reconciliation, rather than the cleanup operation, must retain
	// the exclusion after a restart. Unrelated leases remain desired throughout.
	if _, err := r.EnsureNetworkFirewall(t.Context(), 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.EnsureNetworkService(t.Context(), 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.EnsureNetworkResolver(t.Context(), 123); err != nil {
		t.Fatal(err)
	}
	plan, err := r.NetworkServicePlan(t.Context())
	if err != nil || strings.Contains(plan.Config, machine.Spec.Name+".forge.test") || !strings.Contains(plan.Config, other.Name+".forge.test") {
		t.Fatal("ordinary refresh resurrected retiring lease or lost unrelated guest", plan, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_network_ack BEFORE UPDATE ON machine_network_cleanups WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'lost release acknowledgement'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CleanupMachineNetwork(t.Context(), files.ID, request); err == nil {
		t.Fatal("lost acknowledgement reported success")
	}
	if network.taps[lease.ID] != 0 {
		t.Fatal("native TAP removal did not execute")
	}
	pending, err := client.NetworkCleanups(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Stage != "removing" {
		t.Fatal(pending, err)
	}
	third := addMachine(23)
	if third.Address == lease.Address {
		t.Fatal("address reused before release commit")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_network_ack"); err != nil {
		t.Fatal(err)
	}
	ready, err := client.CleanupMachineNetwork(t.Context(), files.ID, request)
	if err != nil || ready.Stage != "ready" {
		t.Fatal(ready, err)
	}
	replacement := addMachine(24)
	if replacement.Address != lease.Address || replacement.MAC == lease.MAC || replacement.MachineID == lease.MachineID || replacement.Tap == lease.Tap {
		t.Fatal("released address unavailable or identity reused", replacement, lease)
	}
	before = dns.calls + firewall.calls
	replay, err := client.CleanupMachineNetwork(t.Context(), files.ID, request)
	if err != nil || replay.ID != ready.ID || dns.calls+firewall.calls != before {
		t.Fatal("ready replay changed shared policy", replay, err)
	}
	if _, err := client.CleanupMachineNetwork(t.Context(), files.ID, strings.Repeat("1", 32)); err == nil {
		t.Fatal("another request adopted existing cleanup")
	}
	if _, err := client.PrepareNetworkLease(t.Context(), machine.ID); err == nil {
		t.Fatal("retired guest reclaimed allocation")
	}
	observed, err := client.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, observation := range observed.Machines {
		if observation.Machine.ID == machine.ID {
			found = true
			if observation.State != "destroying" || observation.Address != "" || observation.NetworkCleanup == nil || observation.NetworkCleanup.Stage != "ready" {
				t.Fatal("released allocation still advertised as current", observation)
			}
		}
	}
	if !found {
		t.Fatal("historical machine disappeared from observations")
	}
	network.taps[lease.ID] = lease.TapIndex + 1
	if _, err := client.CleanupMachineNetwork(t.Context(), files.ID, request); err == nil || network.taps[lease.ID] != lease.TapIndex+1 {
		t.Fatal("ready replay removed replacement TAP")
	}
	inventory, err = client.NetworkInventory(t.Context())
	if err != nil || len(inventory.Leases) != 3 || len(inventory.ActiveLeases) != 3 {
		t.Fatal("released lease remained allocated", inventory, err)
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM network_leases WHERE address=?", lease.Address).Scan(&count); err != nil || count != 2 {
		t.Fatal("history discarded or address not reused", count, err)
	}
}

func TestNativeNetworkCleanupRefusesReplacementAndRecognisesAbsentEarlierBoot(t *testing.T) {
	t.Parallel()
	topology, lease := networkNativeFixtures(t)
	topology.BridgeIndex = 17
	lease.TapIndex = 30
	lease.Stage = "topology-ready"
	foreign := `[{"ifindex":17,"ifname":"swbr0","ifalias":"forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bridge","address":"02:fd:aa:aa:aa:aa","linkinfo":{"info_kind":"bridge"}},{"ifindex":31,"ifname":"fgbbbbbbbbbbbb","master":17,"linkinfo":{"info_kind":"tun"}}]`
	fake := &runner.Fake{Responses: networkReplies(foreign, `[]`, foreign, `[]`)}
	if err := (nativeNetwork{runner: fake}).RemoveTap(t.Context(), topology, lease); err == nil {
		t.Fatal("replacement interface accepted")
	}
	calls, _ := fake.Snapshot()
	for _, call := range calls {
		if call.Name != "/usr/sbin/ip" || call.Args[0] != "-json" {
			t.Fatal("replacement caused native mutation", calls)
		}
	}
	lease.HostBootID = testNetworkBoot
	fake = &runner.Fake{Responses: networkReplies(`[]`, `[]`)}
	if err := (nativeNetwork{runner: fake}).RemoveTap(t.Context(), topology, lease); err != nil {
		t.Fatal("positive earlier-boot absence rejected", err)
	}
}
