package machined

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestNetworkPlanAvoidsDockerAndVPNRanges(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		request  NetworkRequest
		prefixes []NetworkBlocker
		mtu      uint32
		want     string
		wantMTU  uint32
		failure  error
	}{
		{name: "defaults", mtu: 1500, want: "172.31.240.0/24", wantMTU: 1400},
		{name: "docker", mtu: 1500, prefixes: []NetworkBlocker{{Prefix: "172.31.0.0/16", Source: "docker"}}, want: "172.30.240.0/24", wantMTU: 1400},
		{name: "VPN", mtu: 1280, prefixes: []NetworkBlocker{{Prefix: "172.16.0.0/12", Source: "route", Interface: "tun0"}}, want: "192.168.240.0/24", wantMTU: 1280},
		{name: "split default", mtu: 1500, prefixes: []NetworkBlocker{{Prefix: "0.0.0.0/1", Source: "route"}, {Prefix: "128.0.0.0/1", Source: "route"}}, want: "172.31.240.0/24", wantMTU: 1400},
		{name: "explicit collision", request: NetworkRequest{Subnet: "10.20.30.0/24"}, mtu: 1500, prefixes: []NetworkBlocker{{Prefix: "10.0.0.0/8", Source: "route"}}, failure: ErrNetworkConflict},
		{name: "MTU exceeds VPN", request: NetworkRequest{MTU: 1400}, mtu: 1280, failure: ErrNetworkRequest},
		{name: "no preferred subnet", mtu: 1500, prefixes: []NetworkBlocker{{Prefix: "172.16.0.0/12", Source: "address"}, {Prefix: "192.168.0.0/16", Source: "docker"}}, failure: ErrNetworkUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			plan, err := planNetwork(test.request, nil, networkSnapshot{HostBootID: testNetworkBoot, MTULimit: test.mtu, Prefixes: test.prefixes})
			if test.failure != nil {
				if !errors.Is(err, test.failure) {
					t.Fatal(plan, err)
				}
				return
			}
			if err != nil || plan.Spec.Subnet != test.want || plan.Spec.MTU != test.wantMTU {
				t.Fatal(plan, err)
			}
		})
	}
	topology := NetworkTopology{ID: strings.Repeat("a", 32), Spec: NetworkRequest{Subnet: "172.31.240.0/24", MTU: 1400}, BridgeMAC: "02:fd:aa:aa:aa:aa", BridgeIndex: 17, HostBootID: testNetworkBoot}
	snapshot := networkSnapshot{HostBootID: testNetworkBoot, MTULimit: 1500, Links: []networkLink{{Name: networkBridge, Kind: "bridge", Alias: "forge:" + topology.ID + ":bridge", MAC: topology.BridgeMAC, Index: 17}}, Prefixes: []NetworkBlocker{{Prefix: "172.31.240.0/24", Source: "address", Interface: networkBridge}}}
	if _, err := planNetwork(topology.Spec, &topology, snapshot); err != nil {
		t.Fatal("own bridge collides", err)
	}
	snapshot.Prefixes = append(snapshot.Prefixes, NetworkBlocker{Prefix: "172.31.240.0/24", Source: "docker"})
	if _, err := planNetwork(topology.Spec, &topology, snapshot); !errors.Is(err, ErrNetworkConflict) {
		t.Fatal("own bridge hid Docker overlap", err)
	}
	snapshot.Links[0].Index++
	if _, err := planNetwork(topology.Spec, &topology, snapshot); !errors.Is(err, ErrNetworkConflict) {
		t.Fatal("replaced bridge accepted", err)
	}
}

func networkNativeFixtures(t *testing.T) (NetworkTopology, NetworkLease) {
	t.Helper()
	boot, err := currentHostBootID()
	if err != nil {
		t.Fatal(err)
	}
	return NetworkTopology{ID: strings.Repeat("a", 32), Spec: NetworkRequest{Subnet: "172.31.240.0/24", MTU: 1400}, Gateway: "172.31.240.1", Bridge: networkBridge, BridgeMAC: "02:fd:aa:aa:aa:aa", HostBootID: boot, Stage: "planned"}, NetworkLease{ID: strings.Repeat("b", 32), NetworkID: strings.Repeat("a", 32), MachineID: strings.Repeat("c", 32), Name: "ticket", Address: "172.31.240.2", MAC: "02:fc:00:00:00:03", Tap: "fgbbbbbbbbbbbb", UID: 901, GID: 1901, HostBootID: boot, Stage: "reserved"}
}
func networkReplies(values ...string) []runner.FakeResult {
	result := []runner.FakeResult{}
	for _, value := range values {
		result = append(result, runner.FakeResult{Result: runner.Result{Stdout: []byte(value)}})
	}
	return result
}

func TestNativeNetworkRecordsUnmarkedBridgeBeforeAliasAndRefusesForeignLinks(t *testing.T) {
	t.Parallel()
	topology, _ := networkNativeFixtures(t)
	bridge := `[{"ifindex":17,"ifname":"swbr0","address":"02:fd:aa:aa:aa:aa","mtu":1400,"linkinfo":{"info_kind":"bridge"}}]`
	fake := &runner.Fake{Responses: networkReplies(`[]`, `[]`, ``, bridge, `[]`)}
	native := nativeNetwork{runner: fake}
	index, err := native.CreateBridge(t.Context(), topology, nil)
	if err != nil || index != 17 {
		t.Fatal(index, err)
	}
	calls, _ := fake.Snapshot()
	want := []string{"link", "add", "name", "swbr0", "address", "02:fd:aa:aa:aa:aa", "mtu", "1400", "type", "bridge"}
	if len(calls) != 5 || calls[2].Name != "/usr/sbin/ip" || !reflect.DeepEqual(calls[2].Args, want) {
		t.Fatal("bridge creation changed its reserved identity", calls)
	}
	// A lost creation reply may leave exactly this inactive, unconfigured
	// link. Planning and retry must accept it without mutating other links.
	fake = &runner.Fake{Responses: networkReplies(bridge, `[]`)}
	if index, err := (nativeNetwork{runner: fake}).CreateBridge(t.Context(), topology, nil); err != nil || index != 17 {
		t.Fatal("did not recover the unmarked creation", index, err)
	}
	links, err := (nativeNetwork{runner: &runner.Fake{Responses: networkReplies(bridge, `[]`)}}).links(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planNetwork(topology.Spec, &topology, networkSnapshot{HostBootID: topology.HostBootID, MTULimit: 1500, Links: links}); err != nil {
		t.Fatal("review refused an interrupted creation", err)
	}
	marked := strings.Replace(bridge, `"address"`, `"ifalias":"forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bridge","address"`, 1)
	withPort := strings.TrimSuffix(bridge, "]") + `,{"ifindex":18,"ifname":"unrelated","master":"swbr0"}]`
	for _, foreign := range []string{strings.ReplaceAll(marked, ":bridge", ":foreign"), strings.ReplaceAll(bridge, `"bridge"`, `"dummy"`), strings.ReplaceAll(bridge, `"mtu":1400`, `"mtu":1500`), strings.ReplaceAll(bridge, `"02:fd:aa:aa:aa:aa"`, `"02:fd:bb:bb:bb:bb"`), strings.ReplaceAll(bridge, `"mtu":1400`, `"flags":["UP"],"mtu":1400`), withPort} {
		fake = &runner.Fake{Responses: networkReplies(foreign, `[]`)}
		if _, err := (nativeNetwork{runner: fake}).CreateBridge(t.Context(), topology, nil); err == nil {
			t.Fatal("adopted foreign link")
		}
		calls, _ = fake.Snapshot()
		if len(calls) != 2 {
			t.Fatal("mutated a foreign link", calls)
		}
	}
	fake = &runner.Fake{Responses: networkReplies(bridge, `[{"ifname":"swbr0","addr_info":[{"family":"inet","local":"172.31.240.1","prefixlen":24}]}]`)}
	if _, err := (nativeNetwork{runner: fake}).CreateBridge(t.Context(), topology, nil); err == nil {
		t.Fatal("adopted an unmarked bridge already carrying an address")
	}
	priorBoot := topology
	priorBoot.HostBootID = "11111111-2222-4333-8444-555555555555"
	if _, err := planNetwork(topology.Spec, &priorBoot, networkSnapshot{HostBootID: topology.HostBootID, MTULimit: 1500, Links: links}); err == nil {
		t.Fatal("adopted an unmarked bridge across host boots")
	}
	topology.Stage = "bridge-created"
	topology.BridgeIndex = 17
	fake = &runner.Fake{Responses: networkReplies(bridge, `[]`, ``, ``, ``, ``)}
	if err := (nativeNetwork{runner: fake}).ConfigureBridge(t.Context(), topology, nil); err != nil {
		t.Fatal("could not mark recorded bridge", err)
	}
	calls, _ = fake.Snapshot()
	if !reflect.DeepEqual(calls[2].Args, []string{"link", "set", "dev", "swbr0", "alias", "forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bridge"}) {
		t.Fatal("configuration did not publish the marker before network traffic", calls)
	}
	fake = &runner.Fake{Responses: networkReplies(strings.ReplaceAll(bridge, `"ifindex":17`, `"ifindex":18`), `[]`)}
	if err := (nativeNetwork{runner: fake}).ConfigureBridge(t.Context(), topology, nil); err == nil {
		t.Fatal("configured replaced bridge")
	}
	calls, _ = fake.Snapshot()
	if len(calls) != 2 {
		t.Fatal("mutated replaced bridge", calls)
	}
	topology.Stage = "topology-ready"
	fake = &runner.Fake{Responses: networkReplies(bridge, `[]`)}
	if err := (nativeNetwork{runner: fake}).InspectBridge(t.Context(), topology, nil); err == nil {
		t.Fatal("accepted missing ownership on a completed bridge")
	}
}

func TestNativeNetworkTapOwnershipAndAddressParsing(t *testing.T) {
	t.Parallel()
	topology, lease := networkNativeFixtures(t)
	topology.BridgeIndex = 17
	links := `[{"ifindex":17,"ifname":"swbr0","ifalias":"forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bridge","address":"02:fd:aa:aa:aa:aa","linkinfo":{"info_kind":"bridge"}},{"ifindex":30,"ifname":"fgbbbbbbbbbbbb","master":17,"linkinfo":{"info_kind":"tun"}}]`
	owners := `[{"ifname":"fgbbbbbbbbbbbb","flags":["tap","persist"],"user":901,"group":1901}]`
	bridgeOnly := `[{"ifindex":17,"ifname":"swbr0","ifalias":"forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bridge","address":"02:fd:aa:aa:aa:aa","linkinfo":{"info_kind":"bridge"}}]`
	creation := &runner.Fake{Responses: networkReplies(bridgeOnly, `[]`, ``, links, `[]`, owners)}
	if index, err := (nativeNetwork{runner: creation}).CreateTap(t.Context(), topology, lease); err != nil || index != 30 {
		t.Fatal(index, err)
	}
	createdCalls, _ := creation.Snapshot()
	if len(createdCalls) != 6 || !reflect.DeepEqual(createdCalls[2].Args, []string{"tuntap", "add", "dev", "fgbbbbbbbbbbbb", "mode", "tap", "user", "901", "group", "1901"}) {
		t.Fatal("TAP creation lost its dedicated numeric owner", createdCalls)
	}
	fake := &runner.Fake{Responses: networkReplies(links, `[]`, owners)}
	index, err := (nativeNetwork{runner: fake}).CreateTap(t.Context(), topology, lease)
	if err != nil || index != 30 {
		t.Fatal(index, err)
	}
	for _, owner := range []string{strings.ReplaceAll(owners, `901`, `902`), strings.ReplaceAll(owners, `"tap"`, `"tun"`)} {
		fake = &runner.Fake{Responses: networkReplies(links, `[]`, owner)}
		if _, err := (nativeNetwork{runner: fake}).CreateTap(t.Context(), topology, lease); err == nil {
			t.Fatal("adopted foreign persistent TAP")
		}
		calls, _ := fake.Snapshot()
		if len(calls) != 3 {
			t.Fatal("mutated foreign TAP")
		}
	}
	fake = &runner.Fake{Responses: networkReplies(links, `[{"ifname":"fgbbbbbbbbbbbb","addr_info":[{"family":"inet","local":"10.1.2.3","prefixlen":24}]}]`)}
	if _, err := (nativeNetwork{runner: fake}).CreateTap(t.Context(), topology, lease); err == nil {
		t.Fatal("adopted TAP with host IP")
	}
	lease.Stage = "tap-created"
	lease.TapIndex = 30
	fake = &runner.Fake{Responses: networkReplies(links, `[]`, owners, ``, ``)}
	if err := (nativeNetwork{runner: fake}).ConfigureTap(t.Context(), topology, lease); err != nil {
		t.Fatal(err)
	}
	configuredCalls, _ := fake.Snapshot()
	last := configuredCalls[len(configuredCalls)-1]
	if !reflect.DeepEqual(last.Args, []string{"link", "set", "dev", "fgbbbbbbbbbbbb", "alias", "forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "address", "02:fe:00:00:00:03", "mtu", "1400", "master", "swbr0", "up"}) {
		t.Fatal("TAP attachment changed the checked selection", last)
	}
	if _, err := os.Stat("/proc/sys/net/ipv6"); err == nil {
		if len(configuredCalls) != 5 || !reflect.DeepEqual(configuredCalls[3].Args, []string{"-w", "net.ipv6.conf.fgbbbbbbbbbbbb.disable_ipv6=1"}) {
			t.Fatal("IPv6 change escaped the owned TAP", configuredCalls)
		}
	}
	lease.TapIndex = 31
	fake = &runner.Fake{Responses: networkReplies(links, `[]`)}
	if err := (nativeNetwork{runner: fake}).ConfigureTap(t.Context(), topology, lease); err == nil {
		t.Fatal("configured replaced TAP")
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 2 {
		t.Fatal("mutated replaced TAP")
	}
	lease.TapIndex = 30
	lease.HostBootID = "11111111-2222-4333-8444-555555555555"
	if lease.HostBootID == topology.HostBootID {
		t.Fatal("fixture requires a distinct epoch")
	}
	fake = &runner.Fake{}
	if _, err := (nativeNetwork{runner: fake}).CreateTap(t.Context(), topology, lease); err == nil {
		t.Fatal("adopted previous boot TAP")
	}
	calls, _ = fake.Snapshot()
	if len(calls) != 0 {
		t.Fatal("stale epoch reached native effects")
	}
	mac, err := hostTapMAC(lease)
	if err != nil || mac != "02:fe:00:00:00:03" || mac == lease.MAC || mac == topology.BridgeMAC {
		t.Fatal("TAP MAC collides with guest or bridge", mac, err)
	}
}

// The fixtures below are iproute2 JSON, not a replacement netlink implementation.
// They protect parsing across numeric and named master representations.
func TestNativeNetworkLinkJSONMasterAndAddressValidation(t *testing.T) {
	t.Parallel()
	for _, master := range []string{`17`, `"swbr0"`} {
		links := `[{"ifindex":17,"ifname":"swbr0"},{"ifindex":30,"ifname":"tap0","master":` + master + `}]`
		fake := &runner.Fake{Responses: networkReplies(links, `[{"ifname":"tap0","addr_info":[{"family":"inet","local":"172.20.1.2","prefixlen":24}]}]`)}
		result, err := (nativeNetwork{runner: fake}).links(t.Context())
		if err != nil || len(result) != 2 || result[1].Master != "swbr0" || !reflect.DeepEqual(result[1].Addresses, []string{"172.20.1.2/24"}) {
			t.Fatal(result, err)
		}
	}
	fake := &runner.Fake{Responses: networkReplies(`[{"ifindex":30,"ifname":"tap0","master":99}]`)}
	if _, err := (nativeNetwork{runner: fake}).links(t.Context()); err == nil {
		t.Fatal("accepted unresolved parent")
	}
}
