package machined

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type networkServicesDouble struct {
	observed    string
	before      func(NetworkServicePlan)
	calls       int
	fail, wrong bool
}

func (h *networkServicesDouble) Ensure(_ context.Context, plan NetworkServicePlan) (NetworkServiceObservation, error) {
	h.calls++
	h.observed = plan.ConfigSHA256
	if h.before != nil {
		h.before(plan)
	}
	if h.fail {
		h.fail = false
		return NetworkServiceObservation{}, errors.New("lost acknowledgement")
	}
	hash := plan.ConfigSHA256
	if h.wrong {
		hash = strings.Repeat("f", 64)
	}
	return NetworkServiceObservation{PID: 1234, InvocationID: strings.Repeat("d", 32), ConfigSHA256: hash}, nil
}

func TestNetworkServicesJournalRecoveryAndLeaseRefresh(t *testing.T) {
	t.Parallel()
	r, machine, identities, state := identityRegistry(t)
	host := &networkHostDouble{boot: testNetworkBoot}
	services := &networkServicesDouble{}
	r.network, r.networkServices = host, services
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	plan, err := r.NetworkServicePlan(t.Context())
	if err != nil || services.calls != 0 || !strings.Contains(plan.Config, "dhcp-host="+machine.MAC+",id:*,172.31.240.2,"+machine.Spec.Name+",12h") {
		t.Fatal("review mutated service or omitted retained reservation", plan, err)
	}
	services.before = func(plan NetworkServicePlan) {
		record, err := r.networkServiceRecord(t.Context())
		if err != nil || record == nil || record.Stage != "planned" || record.ConfigSHA256 != plan.ConfigSHA256 || record.ActorUID != 456 {
			t.Fatal("service effects preceded durable intent", record, err)
		}
	}
	services.fail = true
	if _, err := r.EnsureNetworkService(t.Context(), 456); !errors.Is(err, ErrNetworkUnavailable) {
		t.Fatal(err)
	}
	retained, err := r.networkServiceRecord(t.Context())
	if err != nil || retained.Stage != "planned" || retained.Observation.PID != 0 {
		t.Fatal("failed request advertised readiness", retained, err)
	}
	services.before = nil
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.network, r.networkServices, r.identities = host, services, identities
	service, err := r.EnsureNetworkService(t.Context(), 999)
	if err != nil || service.Stage != "ready" || service.ConfigSHA256 != plan.ConfigSHA256 || services.calls != 2 {
		t.Fatal("recovery changed the retained desired generation", service, err)
	}
	spec := machine.Spec
	spec.Name = "another-network-machine"
	receipt, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("e", 32), Spec: spec}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), receipt.Machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	services.fail = true
	if _, err := r.PrepareNetworkLease(t.Context(), receipt.Machine.ID, 1); !errors.Is(err, ErrNetworkUnavailable) {
		t.Fatal("lost DNS refresh was reported as successful", err)
	}
	pending, err := r.NetworkInventory(t.Context())
	if err != nil || len(pending.Leases) != 2 || pending.Service.Stage != "planned" {
		t.Fatal("failed DNS refresh discarded the new lease", pending, err)
	}
	if _, err := r.PrepareNetworkLease(t.Context(), receipt.Machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	next, err := r.NetworkInventory(t.Context())
	if err != nil || len(next.Leases) != 2 || next.Service.Stage != "ready" || next.Service.ConfigSHA256 == service.ConfigSHA256 || services.calls != 4 {
		t.Fatal("new reservation did not refresh enabled service", next, err)
	}
	calls := services.calls
	if _, err := r.NetworkInventory(t.Context()); err != nil || services.calls != calls {
		t.Fatal("passive read touched service", err)
	}
	services.wrong = true
	if _, err := r.EnsureNetworkService(t.Context(), 1); !errors.Is(err, ErrNetworkUnavailable) {
		t.Fatal("published wrong process generation", err)
	}
	failed, err := r.networkServiceRecord(t.Context())
	if err != nil || failed.Stage != "planned" || failed.Observation != next.Service.Observation {
		t.Fatal("failed probe erased last observation", failed, err)
	}
	services.wrong = false
	host.boot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	host.bridge = 0
	host.taps = nil
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err != nil {
		t.Fatal(err)
	}
	rebooted, err := r.EnsureNetworkService(t.Context(), 1)
	if err != nil || rebooted.ConfigSHA256 != next.Service.ConfigSHA256 || rebooted.HostBootID != host.boot {
		t.Fatal("old lease epochs changed static DNS identity", rebooted, err)
	}
}

func TestNetworkServicesRefuseEffectsWithoutJournalCommit(t *testing.T) {
	t.Parallel()
	r, _, _, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	r.network = &networkHostDouble{boot: testNetworkBoot}
	services := &networkServicesDouble{}
	r.networkServices = services
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_service BEFORE INSERT ON network_services BEGIN SELECT RAISE(ABORT,'no intent'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.EnsureNetworkService(t.Context(), 1); err == nil || services.calls != 0 {
		t.Fatal("service activated without journal commit", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_service; CREATE TRIGGER reject_ready BEFORE UPDATE ON network_services WHEN json_extract(NEW.record,'$.stage')='ready' BEGIN SELECT RAISE(ABORT,'no publication'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.EnsureNetworkService(t.Context(), 1); err == nil || services.calls != 1 {
		t.Fatal("readiness publication failure disappeared", err)
	}
	record, err := r.networkServiceRecord(t.Context())
	if err != nil || record.Stage != "planned" {
		t.Fatal("ready persisted despite rejected publication", record, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_ready"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.EnsureNetworkService(t.Context(), 1); err != nil || services.calls != 2 {
		t.Fatal("retry did not finish the retained generation", err)
	}
}

func TestNetworkServicesUnixAPIDerivesInputsAndAuditsActor(t *testing.T) {
	t.Parallel()
	r, _, _, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	r.network = &networkHostDouble{boot: testNetworkBoot}
	services := &networkServicesDouble{}
	r.networkServices = services
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.NetworkServicePlan(t.Context()); err == nil {
		t.Fatal("reviewed absent topology")
	}
	if _, err := client.InitialiseNetwork(t.Context(), NetworkRequest{}); err != nil {
		t.Fatal(err)
	}
	plan, err := client.NetworkServicePlan(t.Context())
	if err != nil || services.calls != 0 {
		t.Fatal("review changed process state", err)
	}
	result, err := client.EnsureNetworkService(t.Context())
	if err != nil || result.ConfigSHA256 != plan.ConfigSHA256 || result.ActorUID != uint32(os.Getuid()) {
		t.Fatal("service API lost desired generation or peer actor", result, err)
	}
	if err := client.request(t.Context(), "POST", "/v1/network/services", map[string]string{"config": "foreign"}, new(NetworkService)); err == nil {
		t.Fatal("accepted client supplied configuration")
	}
	if services.calls != 1 {
		t.Fatal("payload reached service host")
	}
}

func TestNetworkServiceConfigAndUnitPassNativeSyntaxChecks(t *testing.T) {
	t.Parallel()
	r, machine, _, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	r.network = &networkHostDouble{boot: testNetworkBoot}
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 1); err != nil {
		t.Fatal(err)
	}
	plan, err := r.NetworkServicePlan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	config := filepath.Join(directory, "dnsmasq.conf")
	unit := filepath.Join(directory, plan.UnitName)
	for path, content := range map[string]string{config: plan.Config, unit: plan.Unit} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []struct {
		binary string
		args   []string
	}{{"dnsmasq", []string{"--test", "--conf-file=" + config}}, {"systemd-analyze", []string{"verify", unit}}} {
		binary, err := exec.LookPath(command.binary)
		if err != nil {
			t.Logf("native syntax check unavailable: %s", command.binary)
			continue
		}
		data, err := exec.CommandContext(t.Context(), binary, command.args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s rejected generated inputs: %s %v", command.binary, data, err)
		}
	}
	// Policy assertions supplement syntax: a valid but widened configuration
	// could otherwise serve unknown guests or publish arbitrary client names.
	for _, required := range []string{"interface=swbr0\n", "except-interface=lo\n", "listen-address=172.31.240.1\n", "no-hosts\n", "server=127.0.0.53\n", "local=/forge.test/\n", "leasefile-ro\n", "dhcp-ignore=tag:!known\n", "dhcp-ignore-names\n", "dhcp-ignore-clid\n", "dhcp-option=option:mtu,1400\n"} {
		if !strings.Contains(plan.Config, required) {
			t.Fatal("network policy omitted", required)
		}
	}
	if strings.Contains(plan.Config, "log-queries") || strings.Contains(plan.Config, "dhcp-script") || strings.Contains(plan.Unit, "sw-machined.service") {
		t.Fatal("service gained packet logging, a script hook or a manager dependency")
	}
}

func TestNetworkServiceDerivedConfigRefusesRedirectsAndHardlinks(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	id := strings.Repeat("a", 32)
	root, err := openNetworkServiceDirectory(directory, id, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	first := []byte("first\n")
	second := []byte("second\n")
	if err := writeNetworkServiceConfig(t.Context(), root, first); err != nil {
		t.Fatal(err)
	}
	if err := writeNetworkServiceConfig(t.Context(), root, second); err != nil {
		t.Fatal(err)
	}
	data, err := root.ReadFile("dnsmasq.conf")
	if err != nil || string(data) != "second\n" {
		t.Fatal("derived config replacement failed", err)
	}
	if err := root.Link("dnsmasq.conf", "retained-link"); err != nil {
		t.Fatal(err)
	}
	if err := writeNetworkServiceConfig(t.Context(), root, first); err == nil {
		t.Fatal("replaced config with multiple hard links")
	}
	if err := root.Remove("retained-link"); err != nil {
		t.Fatal(err)
	}
	if err := root.Remove("dnsmasq.conf"); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(directory, "untouched")
	if err := os.WriteFile(outside, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink(outside, "dnsmasq.conf"); err != nil {
		t.Fatal(err)
	}
	if err := writeNetworkServiceConfig(t.Context(), root, first); err == nil {
		t.Fatal("followed redirected config")
	}
	data, err = os.ReadFile(outside)
	if err != nil || string(data) != "private" {
		t.Fatal("changed unrelated file", err)
	}
}

func TestNetworkServiceRejectsInvalidConfigBeforeReplacingActiveCache(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("dnsmasq"); err != nil {
		t.Skip("dnsmasq is needed for native syntax rejection")
	}
	directory := t.TempDir()
	id := strings.Repeat("a", 32)
	native := nativeNetworkServiceHost{directory: directory, runner: runner.ExecRunner{}}
	plan := NetworkServicePlan{NetworkID: id, Config: "no-hosts\nno-resolv\nport=0\n"}
	if err := native.prepareConfig(t.Context(), plan); err != nil {
		t.Fatal(err)
	}
	plan.Config = "invalid-forge-dns-option=yes\n"
	if err := native.prepareConfig(t.Context(), plan); err == nil {
		t.Fatal("invalid config was accepted")
	}
	data, err := os.ReadFile(filepath.Join(directory, "network", id, "dnsmasq.conf"))
	if err != nil || string(data) != "no-hosts\nno-resolv\nport=0\n" {
		t.Fatal("rejected update replaced the active config", err)
	}
}

func (h *networkServicesDouble) Inspect(_ context.Context, plan NetworkServicePlan) (NetworkServiceObservation, error) {
	if h.wrong {
		return NetworkServiceObservation{}, errors.New("service unavailable")
	}
	return NetworkServiceObservation{PID: 1234, InvocationID: strings.Repeat("d", 32), ConfigSHA256: h.observed}, nil
}
