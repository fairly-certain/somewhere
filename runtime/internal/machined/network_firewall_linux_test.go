package machined

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type firewallHostDouble struct {
	observed    string
	before      func(NetworkFirewallPlan, []NetworkFirewallPlan)
	calls       int
	fail, wrong bool
}

func (h *firewallHostDouble) Ensure(_ context.Context, plan NetworkFirewallPlan, known []NetworkFirewallPlan) (string, error) {
	h.calls++
	h.observed = plan.PolicySHA256
	if h.before != nil {
		h.before(plan, known)
	}
	if h.fail {
		h.fail = false
		return "", errors.New("lost firewall readback")
	}
	if h.wrong {
		return strings.Repeat("f", 64), nil
	}
	return h.observed, nil
}
func TestNetworkFirewallJournalRecoveryAndAutomaticLeaseRefresh(t *testing.T) {
	t.Parallel()
	r, machine, identities, state := identityRegistry(t)
	host := &networkHostDouble{boot: testNetworkBoot}
	firewall := &firewallHostDouble{}
	r.network, r.firewall = host, firewall
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	plan, err := r.NetworkFirewallPlan(t.Context())
	if err != nil || firewall.calls != 0 {
		t.Fatal("review changed host", err)
	}
	firewall.before = func(plan NetworkFirewallPlan, known []NetworkFirewallPlan) {
		record, err := r.networkFirewallRecord(t.Context())
		if err != nil || record == nil || record.Stage != "planned" || record.DesiredSHA256 != plan.PolicySHA256 || record.ActorUID != 456 {
			t.Fatal("host effect preceded intent", record, err)
		}
		retained, err := r.firewallGenerations(t.Context(), plan.NetworkID)
		if err != nil || len(retained) != 1 || len(known) != 1 || retained[0].PolicySHA256 != plan.PolicySHA256 {
			t.Fatal("generation was not durable before effects", retained, err)
		}
	}
	firewall.fail = true
	if _, err := r.EnsureNetworkFirewall(t.Context(), 456); !errors.Is(err, ErrNetworkUnavailable) {
		t.Fatal(err)
	}
	firewall.before = nil
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.network, r.firewall, r.identities = host, firewall, identities
	first, err := r.EnsureNetworkFirewall(t.Context(), 789)
	if err != nil || first.Stage != "ready" || first.DesiredSHA256 != plan.PolicySHA256 || first.ObservedSHA256 != plan.PolicySHA256 {
		t.Fatal("recovery changed desired generation", first, err)
	}
	spec := machine.Spec
	spec.Name = "firewall-second"
	receipt, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("e", 32), Spec: spec}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), receipt.Machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	firewall.fail = true
	if _, err := r.PrepareNetworkLease(t.Context(), receipt.Machine.ID, 1); !errors.Is(err, ErrNetworkUnavailable) {
		t.Fatal("failed automatic firewall refresh disappeared", err)
	}
	pending, err := r.NetworkInventory(t.Context())
	if err != nil || len(pending.Leases) != 2 || pending.Firewall.Stage != "planned" || pending.Firewall.ObservedSHA256 != first.ObservedSHA256 {
		t.Fatal("failed refresh lost lease or last observation", pending, err)
	}
	if _, err := r.PrepareNetworkLease(t.Context(), receipt.Machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	current, err := r.NetworkInventory(t.Context())
	if err != nil || current.Firewall.Stage != "ready" || current.Firewall.ObservedSHA256 == first.ObservedSHA256 {
		t.Fatal("lease source guard was not refreshed", err)
	}
	calls := firewall.calls
	if _, err := r.NetworkInventory(t.Context()); err != nil || firewall.calls != calls {
		t.Fatal("passive inventory touched firewall", err)
	}
	firewall.wrong = true
	if _, err := r.EnsureNetworkFirewall(t.Context(), 1); !errors.Is(err, ErrNetworkUnavailable) {
		t.Fatal("accepted wrong readback", err)
	}
	retained, err := r.networkFirewallRecord(t.Context())
	if err != nil || retained.Stage != "planned" || retained.ObservedSHA256 != current.Firewall.ObservedSHA256 {
		t.Fatal("bad readback erased prior observation", retained, err)
	}
}
func TestNetworkFirewallWriteFailureAndUnixAPIBoundary(t *testing.T) {
	t.Parallel()
	r, _, _, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	r.network = &networkHostDouble{boot: testNetworkBoot}
	host := &firewallHostDouble{}
	r.firewall = host
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.InitialiseNetwork(t.Context(), NetworkRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_firewall BEFORE INSERT ON network_firewall BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.EnsureNetworkFirewall(t.Context()); err == nil || host.calls != 0 {
		t.Fatal("host effect without committed intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_firewall"); err != nil {
		t.Fatal(err)
	}
	plan, err := client.NetworkFirewallPlan(t.Context())
	if err != nil || host.calls != 0 {
		t.Fatal(err)
	}
	record, err := client.EnsureNetworkFirewall(t.Context())
	if err != nil || record.DesiredSHA256 != plan.PolicySHA256 || record.ActorUID != uint32(os.Getuid()) {
		t.Fatal("API lost policy or peer identity", record, err)
	}
	if err := client.request(t.Context(), "POST", "/v1/network/firewall", map[string]string{"rules": "flush ruleset"}, new(NetworkFirewall)); err == nil || host.calls != 1 {
		t.Fatal("accepted client firewall instructions", err)
	}
}

// This fixture has the shape of nft's list output, including kernel handles.
// It does not emulate a kernel or certify packet traversal.
func firewallNFTList(t *testing.T, plan NetworkFirewallPlan) []byte {
	t.Helper()
	var envelope struct {
		NFTables []struct {
			Add map[string]map[string]any `json:"add"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(plan.NFTConfig, &envelope); err != nil {
		t.Fatal(err)
	}
	objects := []map[string]map[string]any{}
	for index, command := range envelope.NFTables {
		for _, value := range command.Add {
			value["handle"] = index + 1
		}
		objects = append(objects, command.Add)
	}
	data, err := json.Marshal(map[string]any{"nftables": objects})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (h *firewallHostDouble) Inspect(_ context.Context, plan NetworkFirewallPlan) (string, error) {
	if h.wrong {
		return "", errors.New("firewall unavailable")
	}
	return h.observed, nil
}
