package machined

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

type resolverHostDouble struct {
	before      func(NetworkResolverPlan)
	calls       int
	observed    string
	fail, wrong bool
}

func (h *resolverHostDouble) Ensure(ctx context.Context, plan NetworkResolverPlan, _ NetworkTopology, _ []NetworkLease) (NetworkResolverObservation, error) {
	h.calls++
	if h.before != nil {
		h.before(plan)
	}
	h.observed = plan.DNSGeneration
	if h.fail {
		h.fail = false
		return NetworkResolverObservation{}, errors.New("lost route acknowledgement")
	}
	return h.Inspect(ctx, plan, NetworkTopology{}, nil)
}
func (h *resolverHostDouble) Inspect(_ context.Context, _ NetworkResolverPlan, _ NetworkTopology, _ []NetworkLease) (NetworkResolverObservation, error) {
	if h.wrong {
		return NetworkResolverObservation{}, errors.New("host route unavailable")
	}
	return NetworkResolverObservation{ServiceOwner: ":1.42", ResolverMode: "stub", DNSGeneration: h.observed}, nil
}
func TestNetworkResolverJournalsBeforeEffectsAndRefreshesNewNames(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _, _, state := networkedCanaryRegistry(t)
	resolver := r.resolver.(*resolverHostDouble)
	resolver.before = func(plan NetworkResolverPlan) {
		record, err := r.networkResolverRecord(t.Context())
		if err != nil || record == nil || record.Stage != "planned" || record.Plan != plan || record.ActorUID != 456 {
			t.Fatal("resolver effect preceded committed intent", record, err)
		}
	}
	resolver.fail = true
	if _, err := r.EnsureNetworkResolver(t.Context(), 456); !errors.Is(err, ErrNetworkUnavailable) {
		t.Fatal(err)
	}
	retained, err := r.networkResolverRecord(t.Context())
	if err != nil || retained.Stage != "planned" {
		t.Fatal(retained, err)
	}
	resolver.before = nil
	identities, network, dns, firewall := r.identities, r.network, r.networkServices, r.firewall
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.resolver, r.identities, r.network, r.networkServices, r.firewall = resolver, identities, network, dns, firewall
	ready, err := r.EnsureNetworkResolver(t.Context(), 123)
	if err != nil || ready.Plan != retained.Plan || ready.Stage != "ready" {
		t.Fatal("recovery changed route intent", ready, err)
	}
	spec := machine.Spec
	spec.Name = "additional-host-dns"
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
	next, err := r.NetworkInventory(t.Context())
	if err != nil || next.Resolver.Stage != "ready" || next.Resolver.Plan.DNSGeneration == ready.Plan.DNSGeneration {
		t.Fatal("new name did not refresh route proof", next, err)
	}
	calls := resolver.calls
	if _, err := r.NetworkInventory(t.Context()); err != nil || resolver.calls != calls {
		t.Fatal("passive inventory configured DNS", err)
	}
}
func TestNetworkResolverUnixAPIRejectsPayloadAndAuditsPeer(t *testing.T) {
	t.Parallel()
	r, _, _, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	resolver := r.resolver.(*resolverHostDouble)
	client := registryTestClient(t, r)
	defer client.Close()
	calls := resolver.calls
	plan, err := client.NetworkResolverPlan(t.Context())
	if err != nil || resolver.calls != calls || plan.Domain != "forge.test" {
		t.Fatal(plan, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_resolver BEFORE UPDATE ON network_resolver BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.EnsureNetworkResolver(t.Context()); err == nil || resolver.calls != calls {
		t.Fatal("route effect without committed intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_resolver"); err != nil {
		t.Fatal(err)
	}
	record, err := client.EnsureNetworkResolver(t.Context())
	if err != nil || record.ActorUID != uint32(os.Getuid()) || record.Plan != plan {
		t.Fatal(record, err)
	}
	if err := client.request(t.Context(), "POST", "/v1/network/resolver", map[string]string{"domain": "company.example"}, new(NetworkResolver)); err == nil {
		t.Fatal("accepted an arbitrary routing domain")
	}
}
