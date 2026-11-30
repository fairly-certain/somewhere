package machined

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func networkedCanaryRegistry(t *testing.T) (*Registry, Machine, *launchHostDouble, *networkHostDouble, *networkServicesDouble, *firewallHostDouble, string) {
	t.Helper()
	r, machine, host, _, state := canaryRegistry(t)
	network := &networkHostDouble{boot: "11111111-2222-3333-4444-555555555555"}
	dns := &networkServicesDouble{}
	firewall := &firewallHostDouble{}
	r.network, r.networkServices, r.firewall = network, dns, firewall
	r.resolver = &resolverHostDouble{}
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.EnsureNetworkService(t.Context(), 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.EnsureNetworkFirewall(t.Context(), 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.EnsureNetworkResolver(t.Context(), 123); err != nil {
		t.Fatal(err)
	}
	return r, machine, host, network, dns, firewall, state
}
func TestNetworkedCanaryRetainsNICAndRejectsChangedStartIntent(t *testing.T) {
	t.Parallel()
	r, machine, host, network, dns, firewall, state := networkedCanaryRegistry(t)
	request := strings.Repeat("d", 32)
	dnsCalls, firewallCalls, creates := dns.calls, firewall.calls, network.creates
	review, err := r.ReviewLaunch(t.Context(), machine.ID, true)
	if err != nil || review.Network == nil {
		t.Fatal(review, err)
	}
	if dns.calls != dnsCalls || firewall.calls != firewallCalls || network.creates != creates {
		t.Fatal("launch review repaired prerequisites")
	}
	host.hook = func(phase string, attempt LaunchAttempt) {
		if phase != "prepare" {
			return
		}
		var leaseID string
		if err := r.db.QueryRowContext(t.Context(), "SELECT network_lease_id FROM launch_attempts WHERE id=?", attempt.ID).Scan(&leaseID); err != nil || attempt.Plan.Network == nil || leaseID != attempt.Plan.Network.Lease.ID {
			t.Fatal("network binding was not journalled before jail preparation", leaseID, err)
		}
	}
	client := registryTestClient(t, r)
	defer client.Close()
	first, err := client.StartBootstrapCanary(t.Context(), machine.ID, request, true)
	if err != nil || first.Stage != "running" || first.Plan.Network == nil || first.Plan.Network.Lease.MAC != machine.MAC {
		t.Fatal(first, err)
	}
	nic, ok := first.Plan.BootConfig["network-interfaces"].([]any)
	if !ok || len(nic) != 1 {
		t.Fatal("incorrect NIC contract", first.Plan.BootConfig)
	}
	encoded, _ := json.Marshal(nic[0])
	expected := `{"guest_mac":"` + machine.MAC + `","host_dev_name":"` + first.Plan.Network.Lease.Tap + `","iface_id":"eth0","mtu":1400}`
	if string(encoded) != expected {
		t.Fatal("NIC did not use reserved inputs", string(encoded))
	}
	for range 3 {
		if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, request, uint32(os.Getuid()), true); err != nil {
			t.Fatal(err)
		}
	}
	if host.activations != 1 || dns.calls != dnsCalls || firewall.calls != firewallCalls {
		t.Fatal("replay repaired network or activated another VMM")
	}
	if _, err := client.StartBootstrapCanary(t.Context(), machine.ID, request, false); err == nil {
		t.Fatal("request changed its network choice")
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM network_leases WHERE machine_id=?", machine.ID); err == nil {
		t.Fatal("deleted a lease retained by a launch")
	}
	// Reopen the real journal with the same physical resources and process.
	host.hook = nil
	identities, disks, storage, resolver := r.identities, r.diskHost, r.storage, r.resolver
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.launcher, r.network, r.networkServices, r.firewall, r.identities, r.diskHost, r.storage, r.resolver = host, network, dns, firewall, identities, disks, storage, resolver
	replay, err := r.StartBootstrapCanary(t.Context(), machine.ID, request, uint32(os.Getuid()), true)
	if err != nil || replay.ID != first.ID || !sameLaunchNIC(replay.Plan.Network, first.Plan.Network) || host.activations != 1 {
		t.Fatal("restart changed boot or NIC", replay, err)
	}
}
func TestNetworkedCanaryRefusesLostPrerequisitesBeforeActivation(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"dns-before-plan", "firewall-before-plan", "resolver-before-plan", "stale-dns", "stale-firewall", "stale-resolver", "tap-before-plan", "dns-after-prepare", "resolver-after-prepare", "tap-after-prepare"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			r, machine, host, network, dns, firewall, _ := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			resolver := r.resolver.(*resolverHostDouble)
			lose := func() {
				if failure == "stale-resolver" {
					resolver.observed = strings.Repeat("0", 64)
					return
				}
				if failure == "stale-dns" {
					dns.observed = strings.Repeat("0", 64)
					return
				}
				if failure == "stale-firewall" {
					firewall.observed = strings.Repeat("0", 64)
					return
				}
				switch strings.Split(failure, "-")[0] {
				case "dns":
					dns.wrong = true
				case "firewall":
					firewall.wrong = true
				case "resolver":
					resolver.wrong = true
				case "tap":
					for id := range network.taps {
						network.taps[id]++
					}
				}
			}
			if strings.Contains(failure, "after") {
				host.hook = func(phase string, _ LaunchAttempt) {
					if phase == "prepare" {
						lose()
					}
				}
			} else {
				lose()
			}
			if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("e", 32), 123, true); !errors.Is(err, ErrLaunchUnavailable) {
				t.Fatal("lost prerequisite was accepted", err)
			}
			if host.activations != 0 {
				t.Fatal("activated with an unready network")
			}
		})
	}
}
func TestNetworkedPreparedRetryAcceptsNewSharedPolicyWithoutRetargetingNIC(t *testing.T) {
	t.Parallel()
	r, machine, host, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	host.hook = func(phase string, _ LaunchAttempt) {
		if phase == "prepare" {
			host.denyAdmission = true
		}
	}
	request := strings.Repeat("e", 32)
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, request, 123, true); err == nil {
		t.Fatal("expected lost memory admission")
	}
	attempts, err := r.Launches(t.Context())
	if err != nil || len(attempts) != 1 || attempts[0].Stage != "prepared" {
		t.Fatal(attempts, err)
	}
	retained := attempts[0]
	spec := machine.Spec
	spec.Name = "additional-network-lease"
	receipt, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("f", 32), Spec: spec}, 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), receipt.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareNetworkLease(t.Context(), receipt.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	host.hook = nil
	host.denyAdmission = false
	ready, err := r.StartBootstrapCanary(t.Context(), machine.ID, request, 123, true)
	if err != nil || !sameLaunchNIC(retained.Plan.Network, ready.Plan.Network) || ready.Plan.Network.Firewall.PolicySHA256 == retained.Plan.Network.Firewall.PolicySHA256 || host.activations != 1 || host.preparations != 1 {
		t.Fatal("shared policy advance changed the reserved NIC or rebuilt the jail", ready, err)
	}
}
func TestNetworkedLaunchConfigValidationSurvivesJSONAndRejectsRetargeting(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	plan, err := r.ReviewLaunch(t.Context(), machine.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	attempt := LaunchAttempt{ID: plan.ReviewID, MachineID: machine.ID, HostBootID: plan.Network.Topology.HostBootID, Plan: plan}
	data, err := json.Marshal(attempt)
	if err != nil {
		t.Fatal(err)
	}
	var stored LaunchAttempt
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if err := validateLaunchNIC(stored); err != nil {
		t.Fatal("journal round trip changed NIC types", err)
	}
	stored.Plan.BootConfig["network-interfaces"].([]any)[0].(map[string]any)["host_dev_name"] = "foreign-tap"
	if err := validateLaunchNIC(stored); err == nil {
		t.Fatal("retargeted NIC accepted")
	}
	stored = attempt
	stored.Plan.Network = nil
	if err := validateLaunchNIC(stored); err == nil {
		t.Fatal("unreserved NIC accepted")
	}
}
func TestNetworkInspectorsNeverRepairMissingPolicy(t *testing.T) {
	t.Parallel()
	plan := firewallFixture(t)
	fake := &runner.Fake{Responses: networkReplies("1", `{"nftables":[]}`, firewallEmptyIP)}
	if _, err := (nativeFirewall{runner: fake}).Inspect(t.Context(), plan); err == nil {
		t.Fatal("missing firewall appeared ready")
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 3 || calls[2].Name != "/usr/sbin/iptables-nft-save" {
		t.Fatal("inspection invoked a repair", calls)
	}
	directory := t.TempDir()
	if root, err := openNetworkServiceDirectory(directory, strings.Repeat("a", 32), false); err == nil {
		_ = root.Close()
		t.Fatal("inspection created missing config")
	}
	if _, err := os.Stat(filepath.Join(directory, "network")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("inspection created state", err)
	}
}
