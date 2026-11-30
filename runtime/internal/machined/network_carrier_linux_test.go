package machined

import (
	"errors"
	"testing"
)

func TestNetworkCarrierJournalBoundariesRecoverWithoutReplacingIdentity(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"intent", "lost-create", "index", "ready"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			r, _, _, state := identityRegistry(t)
			t.Cleanup(func() { _ = r.Close() })
			host := &networkHostDouble{boot: testNetworkBoot}
			r.network = host
			execute := func(query string) {
				t.Helper()
				if _, err := r.db.ExecContext(t.Context(), query); err != nil {
					t.Fatal(err)
				}
			}
			target := map[string]string{"intent": "bridge-ready", "index": "carrier-created", "ready": "topology-ready"}[phase]
			if target != "" {
				execute("CREATE TRIGGER reject_carrier BEFORE UPDATE ON network_topology WHEN json_extract(NEW.record,'$.stage')='" + target + "' BEGIN SELECT RAISE(ABORT,'no publication'); END")
			}
			host.interruptCarrier = phase == "lost-create"
			host.before = func(effect string) {
				inventory, err := r.NetworkInventory(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				topology := inventory.Topology
				if effect == "create-carrier" && (topology == nil || topology.Stage != "bridge-ready" || topology.CarrierIndex != 0) {
					t.Fatal("carrier effect before durable intent", topology)
				}
				if effect == "configure-carrier" && (topology == nil || topology.Stage != "carrier-created" || topology.CarrierIndex != host.carrier || topology.CarrierIndex == 0) {
					t.Fatal("carrier configured without committed index", topology)
				}
			}
			if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 456); err == nil {
				t.Fatal("fault reported success")
			}
			inventory, err := r.NetworkInventory(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			before := *inventory.Topology
			if before.Stage == "topology-ready" {
				t.Fatal("published ready after interrupted effects")
			}
			wantCreates, wantConfigures := 2, 1
			if phase == "intent" {
				wantCreates = 1
			}
			if phase == "ready" {
				wantConfigures = 2
			}
			if host.creates != wantCreates || host.configures != wantConfigures {
				t.Fatal("later effects crossed a failed journal boundary", host.creates, host.configures)
			}
			if target != "" {
				execute("DROP TRIGGER reject_carrier")
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), state)
			if err != nil {
				t.Fatal(err)
			}
			r.network = host
			creates, configures, probes := host.creates, host.configures, host.probes
			if _, err := r.NetworkInventory(t.Context()); err != nil || host.creates != creates || host.configures != configures || host.probes != probes {
				t.Fatal("reopened inventory advanced setup", err)
			}
			recovered, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 999)
			if err != nil || recovered.ID != before.ID || recovered.ActorUID != 456 || recovered.CarrierIndex != 18 || recovered.Stage != "topology-ready" || host.creates != 2 {
				t.Fatal("retry replaced retained carrier or intent", recovered, err, host.creates)
			}
			creates, configures = host.creates, host.configures
			if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 999); err != nil || host.creates != creates || host.configures != configures {
				t.Fatal("ready replay reconfigured links", err)
			}
			host.carrier = 0
			if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 999); !errors.Is(err, ErrNetworkUnavailable) || host.carrier != 0 || host.creates != creates || host.configures != configures {
				t.Fatal("missing ready carrier was replaced", err)
			}
		})
	}
}
