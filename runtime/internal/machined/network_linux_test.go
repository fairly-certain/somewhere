package machined

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const testNetworkBoot = "11111111-2222-4333-8444-555555555555"

type networkHostDouble struct {
	boot                        string
	bridge                      uint32
	carrier                     uint32
	interruptCarrier            bool
	taps                        map[string]uint32
	creates, configures, probes int
	interrupt                   bool
	before                      func(string)
}

func (h *networkHostDouble) Snapshot(context.Context) (networkSnapshot, error) {
	h.probes++
	return networkSnapshot{HostBootID: h.boot, MTULimit: 1500}, nil
}
func (h *networkHostDouble) CreateBridge(_ context.Context, _ NetworkTopology, _ []NetworkLease) (uint32, error) {
	if h.before != nil {
		h.before("create-bridge")
	}
	if h.bridge == 0 {
		h.bridge = 17
		h.creates++
	}
	return h.bridge, nil
}
func (h *networkHostDouble) ConfigureBridge(_ context.Context, _ NetworkTopology, _ []NetworkLease) error {
	if h.before != nil {
		h.before("configure-bridge")
	}
	h.configures++
	return nil
}
func (h *networkHostDouble) InspectBridge(_ context.Context, topology NetworkTopology, _ []NetworkLease) error {
	h.probes++
	if topology.HostBootID != h.boot || h.bridge == 0 || topology.BridgeIndex != h.bridge {
		return ErrNetworkConflict
	}
	if topology.Stage == "topology-ready" || topology.Stage == "carrier-created" {
		if topology.CarrierIndex == 0 || topology.CarrierIndex != h.carrier {
			return ErrNetworkConflict
		}
	}
	return nil
}
func (h *networkHostDouble) CreateCarrier(_ context.Context, _ NetworkTopology, _ []NetworkLease) (uint32, error) {
	if h.before != nil {
		h.before("create-carrier")
	}
	if h.carrier == 0 {
		h.carrier = 18
		h.creates++
	}
	if h.interruptCarrier {
		h.interruptCarrier = false
		return 0, errors.New("lost carrier creation reply")
	}
	return h.carrier, nil
}
func (h *networkHostDouble) ConfigureCarrier(_ context.Context, _ NetworkTopology, _ []NetworkLease) error {
	if h.before != nil {
		h.before("configure-carrier")
	}
	h.configures++
	return nil
}
func (h *networkHostDouble) CreateTap(_ context.Context, _ NetworkTopology, lease NetworkLease) (uint32, error) {
	if h.before != nil {
		h.before("create-tap")
	}
	if h.taps == nil {
		h.taps = map[string]uint32{}
	}
	if h.taps[lease.ID] == 0 {
		h.creates++
		h.taps[lease.ID] = uint32(30 + h.creates)
	}
	if h.interrupt {
		h.interrupt = false
		return 0, errors.New("lost creation reply")
	}
	return h.taps[lease.ID], nil
}
func (h *networkHostDouble) ConfigureTap(_ context.Context, _ NetworkTopology, _ NetworkLease) error {
	if h.before != nil {
		h.before("configure-tap")
	}
	h.configures++
	return nil
}
func (h *networkHostDouble) InspectTap(_ context.Context, _ NetworkTopology, lease NetworkLease) error {
	h.probes++
	if lease.HostBootID != h.boot || h.taps[lease.ID] == 0 || lease.TapIndex != h.taps[lease.ID] {
		return ErrNetworkConflict
	}
	return nil
}

func TestNetworkReservationsSurviveLostReplyAndReboot(t *testing.T) {
	t.Parallel()
	r, machine, identities, state := identityRegistry(t)
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	host := &networkHostDouble{boot: testNetworkBoot}
	r.network = host
	host.before = func(phase string) {
		inventory, err := r.NetworkInventory(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		switch phase {
		case "create-bridge":
			if inventory.Topology == nil || inventory.Topology.Stage != "planned" {
				t.Fatalf("bridge effect before intent: %+v", inventory)
			}
		case "configure-bridge":
			if inventory.Topology.BridgeIndex == 0 || inventory.Topology.Stage != "bridge-created" {
				t.Fatal("bridge configured without published identity")
			}
		case "create-tap":
			if len(inventory.Leases) != 1 || inventory.Leases[0].Stage != "reserved" || inventory.Leases[0].Address != "172.31.240.2" {
				t.Fatalf("tap effect before reservation: %+v", inventory)
			}
		case "configure-tap":
			if inventory.Leases[0].TapIndex == 0 || inventory.Leases[0].Stage != "tap-created" {
				t.Fatal("tap configured without published identity")
			}
		}
	}
	topology, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 456)
	if err != nil {
		t.Fatal(err)
	}
	host.interrupt = true
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 456); !errors.Is(err, ErrNetworkUnavailable) {
		t.Fatalf("lost reply: %v", err)
	}
	inventory, err := r.NetworkInventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	reserved := inventory.Leases[0]
	host.before = nil
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.network, r.identities = host, identities
	lease, err := r.PrepareNetworkLease(t.Context(), machine.ID, 999)
	if err != nil || lease.ID != reserved.ID || lease.Address != reserved.Address || lease.ActorUID != 456 || lease.UID != 901 || lease.MAC != machine.MAC || lease.Stage != "topology-ready" || host.creates != 3 {
		t.Fatalf("recovery changed reservation: %+v %v creates%d", lease, err, host.creates)
	}
	creates, configures, probes := host.creates, host.configures, host.probes
	if _, err := r.NetworkInventory(t.Context()); err != nil || host.probes != probes {
		t.Fatal("inventory probed physical network")
	}
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 999); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 999); err != nil || host.creates != creates || host.configures != configures {
		t.Fatal("ready retry reconfigured network", err)
	}
	host.taps[lease.ID]++
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 999); err == nil {
		t.Fatal("accepted replaced TAP")
	}
	host.taps[lease.ID] = lease.TapIndex
	restored, err := r.PrepareNetworkLease(t.Context(), machine.ID, 999)
	if err != nil || restored.ErrorCode != "" {
		t.Fatal("restored TAP remains unavailable", err)
	}
	host.boot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	host.bridge = 0
	host.carrier = 0
	host.taps = nil
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 1); err == nil {
		t.Fatal("prepared lease with stale bridge epoch")
	}
	recovered, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1)
	if err != nil || recovered.ID != topology.ID || recovered.Spec != topology.Spec {
		t.Fatal("reboot changed network intent", err)
	}
	after, err := r.PrepareNetworkLease(t.Context(), machine.ID, 1)
	if err != nil || after.ID != lease.ID || after.Address != lease.Address || after.MAC != lease.MAC || after.HostBootID != host.boot {
		t.Fatal("reboot changed guest identity", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM host_identities WHERE machine_id=?", machine.ID); err == nil {
		t.Fatal("deleted account retained by TAP lease")
	}
}

func TestNetworkJournalFailureStopsEffectsAndRollsBackAllocator(t *testing.T) {
	t.Parallel()
	r, machine, _, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	host := &networkHostDouble{boot: testNetworkBoot}
	r.network = host
	exec := func(query string) {
		t.Helper()
		if _, err := r.db.ExecContext(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TRIGGER reject_network BEFORE INSERT ON network_topology BEGIN SELECT RAISE(ABORT,'no intent'); END")
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err == nil || host.creates != 0 {
		t.Fatal("created bridge without intent")
	}
	exec("DROP TRIGGER reject_network; CREATE TRIGGER reject_network BEFORE UPDATE ON network_topology BEGIN SELECT RAISE(ABORT,'no publication'); END")
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err == nil || host.creates != 1 || host.configures != 0 {
		t.Fatal("configured bridge without committed index")
	}
	exec("DROP TRIGGER reject_network")
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err != nil {
		t.Fatal(err)
	}
	exec("CREATE TRIGGER reject_allocator BEFORE INSERT ON network_lease_allocations BEGIN SELECT RAISE(ABORT,'no allocation'); END")
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 1); err == nil || host.creates != 2 {
		t.Fatal("created TAP without committed allocation")
	}
	inventory, err := r.NetworkInventory(t.Context())
	if err != nil || len(inventory.Leases) != 0 {
		t.Fatal("partial allocation escaped transaction", err)
	}
	exec("DROP TRIGGER reject_allocator; CREATE TRIGGER reject_lease BEFORE UPDATE ON network_leases BEGIN SELECT RAISE(ABORT,'no publication'); END")
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 1); err == nil || host.creates != 3 || host.configures != 2 {
		t.Fatal("configured TAP without published index")
	}
	exec("DROP TRIGGER reject_lease")
	lease, err := r.PrepareNetworkLease(t.Context(), machine.ID, 1)
	if err != nil || lease.Address != "172.31.240.2" || host.creates != 3 {
		t.Fatal("retry consumed another address or TAP", err)
	}
}

func TestNetworkConcurrentLeasesAndExhaustion(t *testing.T) {
	t.Parallel()
	r, machine, _, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	host := &networkHostDouble{boot: testNetworkBoot}
	r.network = host
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err != nil {
		t.Fatal(err)
	}
	machines := []Machine{machine}
	for i := range 3 {
		spec := machine.Spec
		spec.Name = fmt.Sprintf("network-%d", i)
		receipt, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat(fmt.Sprint(i+1), 32), Spec: spec}, 1)
		if err != nil {
			t.Fatal(err)
		}
		machines = append(machines, receipt.Machine)
	}
	for _, m := range machines {
		if _, err := r.PrepareHostIdentity(t.Context(), m.ID, 1); err != nil {
			t.Fatal(err)
		}
	}
	var callers sync.WaitGroup
	for _, m := range machines[:3] {
		for range 4 {
			callers.Go(func() {
				if _, err := r.PrepareNetworkLease(t.Context(), m.ID, 1); err != nil {
					t.Error(err)
				}
			})
		}
	}
	callers.Wait()
	inventory, err := r.NetworkInventory(t.Context())
	if err != nil || len(inventory.Leases) != 3 || host.creates != 5 {
		t.Fatalf("duplicate leases: %+v %v", inventory, err)
	}
	addresses := map[string]bool{}
	for _, lease := range inventory.Leases {
		if addresses[lease.Address] {
			t.Fatal("duplicate address")
		}
		addresses[lease.Address] = true
	}
	// Fill the actual address space. The historical allocation high-water mark
	// no longer determines capacity after retired addresses become reusable.
	for i := 5; i <= 254; i++ {
		spec := machine.Spec
		spec.Name = fmt.Sprintf("full-network-%d", i)
		receipt, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: fmt.Sprintf("%032x", i+1000), Spec: spec}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.PrepareHostIdentity(t.Context(), receipt.Machine.ID, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := r.PrepareNetworkLease(t.Context(), receipt.Machine.ID, 1); err != nil {
			t.Fatal(err)
		}
	}
	before := host.creates
	if _, err := r.PrepareNetworkLease(t.Context(), machines[3].ID, 1); !errors.Is(err, ErrNetworkUnavailable) || host.creates != before {
		t.Fatal("exhaustion wrapped or created a TAP", err)
	}
}

func TestNetworkUnixAPIValidationAndPassiveReads(t *testing.T) {
	t.Parallel()
	r, machine, _, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	host := &networkHostDouble{boot: testNetworkBoot}
	r.network = host
	client := registryTestClient(t, r)
	defer client.Close()
	inventory, err := client.NetworkInventory(t.Context())
	if err != nil || inventory.Topology != nil || host.probes != 0 {
		t.Fatal("passive read changed network", err)
	}
	for _, body := range []string{`null`, `{"subnet":"172.31.240.1/24"}`, `{"subnet":"8.8.8.0/24"}`, `{"mtu":575}`, `{"device":"eth0"}`, `{} {}`, `{"subnet":"` + strings.Repeat("x", 4096) + `"}`} {
		request, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/network/initialise", strings.NewReader(body))
		if err := client.do(request, client.http, new(NetworkTopology)); err == nil {
			t.Fatalf("accepted %s", body[:min(40, len(body))])
		}
	}
	if host.creates != 0 || host.probes != 0 {
		t.Fatal("malformed requests reached host boundary")
	}
	plan, err := client.NetworkPlan(t.Context(), NetworkRequest{})
	if err != nil || plan.Spec.Subnet != "172.31.240.0/24" || host.creates != 0 {
		t.Fatal("plan mutated host", err)
	}
	topology, err := client.InitialiseNetwork(t.Context(), NetworkRequest{})
	if err != nil || topology.ActorUID != uint32(os.Getuid()) {
		t.Fatal("missing Unix actor", err)
	}
	if _, err := client.PrepareNetworkLease(t.Context(), machine.ID); err == nil {
		t.Fatal("prepared TAP without account")
	}
	if _, err := client.PrepareHostIdentity(t.Context(), machine.ID); err != nil {
		t.Fatal(err)
	}
	lease, err := client.PrepareNetworkLease(t.Context(), machine.ID)
	if err != nil || lease.ActorUID != uint32(os.Getuid()) {
		t.Fatal("lease API failed", err)
	}
	if _, err := client.InitialiseNetwork(t.Context(), NetworkRequest{Subnet: "192.168.250.0/24"}); err == nil {
		t.Fatal("changed immutable subnet")
	}
	if _, err := client.PrepareNetworkLease(t.Context(), strings.Repeat("f", 32)); err == nil {
		t.Fatal("accepted unknown machine")
	}
}

func TestDockerSubnetDiscoveryUsesLocalSocketAndRejectsInvalidInventory(t *testing.T) {
	t.Parallel()
	for _, body := range []string{`[{"Labels":{"secret":"never retained"},"IPAM":{"Config":[{"Subnet":"172.20.0.0/16"},{"Subnet":"fd00::/64"}]}}]`, `[{"IPAM":{"Config":[{"Subnet":"bad"}]}}]`, `null trailing`, `null`} {
		t.Run(body[:min(len(body), 24)], func(t *testing.T) {
			t.Parallel()
			socket := filepath.Join(artifactRuntimeDirectory(t), "docker.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/networks" {
					t.Error("unexpected Docker request")
				}
				_, _ = w.Write([]byte(body))
			})}
			go func() { _ = server.Serve(listener) }()
			defer func() { _ = server.Close() }()
			prefixes, err := dockerNetworkPrefixes(t.Context(), socket)
			if strings.Contains(body, "172.20") {
				if err != nil || !reflect.DeepEqual(prefixes, []NetworkBlocker{{Prefix: "172.20.0.0/16", Source: "docker"}}) {
					t.Fatal(prefixes, err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid Docker inventory")
			}
		})
	}
	path := filepath.Join(artifactRuntimeDirectory(t), "not-socket")
	if _, err := dockerNetworkPrefixes(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := dockerNetworkPrefixes(t.Context(), path); err == nil {
		t.Fatal("accepted regular file as Docker endpoint")
	}
}

func (h *networkHostDouble) RemoveTap(ctx context.Context, _ NetworkTopology, lease NetworkLease) error {
	if h.before != nil {
		h.before("remove-tap")
	}
	if index := h.taps[lease.ID]; index != 0 && index != lease.TapIndex {
		return ErrNetworkConflict
	}
	delete(h.taps, lease.ID)
	return h.InspectTapAbsent(ctx, lease)
}
func (h *networkHostDouble) InspectTapAbsent(_ context.Context, lease NetworkLease) error {
	if h.taps[lease.ID] != 0 {
		return ErrNetworkConflict
	}
	return nil
}
