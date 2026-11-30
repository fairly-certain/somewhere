package machined

import (
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestNativeCarrierCreationRecordsUnmarkedIdentityBeforeAttachment(t *testing.T) {
	t.Parallel()
	topology, _ := networkNativeFixtures(t)
	topology.BridgeIndex, topology.Stage = 17, "bridge-ready"
	bridge := `[{"ifindex":17,"ifname":"swbr0","ifalias":"forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bridge","address":"02:fd:aa:aa:aa:aa","flags":["UP"],"mtu":1400,"linkinfo":{"info_kind":"bridge"}}]`
	addresses := `[{"ifname":"swbr0","addr_info":[{"family":"inet","local":"172.31.240.1","prefixlen":24}]}]`
	unmarked := strings.TrimSuffix(bridge, "]") + `,{"ifindex":18,"ifname":"faaaaaaaaaaaaa","address":"02:fb:aa:aa:aa:aa","mtu":1400,"linkinfo":{"info_kind":"dummy"}}]`
	fake := &runner.Fake{Responses: networkReplies(bridge, addresses, ``, unmarked, addresses)}
	index, err := (nativeNetwork{runner: fake}).CreateCarrier(t.Context(), topology, nil)
	if err != nil || index != 18 {
		t.Fatal("native carrier creation", index, err)
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 5 || !reflect.DeepEqual(calls[2].Args, []string{"link", "add", "name", "faaaaaaaaaaaaa", "address", "02:fb:aa:aa:aa:aa", "mtu", "1400", "type", "dummy"}) {
		t.Fatal("creation attached or changed the wrong resource", calls)
	}
	for _, bad := range []string{
		strings.ReplaceAll(unmarked, `"dummy"`, `"tun"`),
		strings.ReplaceAll(unmarked, `"02:fb:aa:aa:aa:aa"`, `"02:fb:bb:bb:bb:bb"`),
		strings.ReplaceAll(unmarked, `"ifindex":18`, `"ifindex":18,"ifalias":"foreign"`),
		strings.ReplaceAll(unmarked, `"ifindex":18`, `"ifindex":18,"master":"another"`),
		strings.ReplaceAll(unmarked, `"ifindex":18`, `"ifindex":18,"flags":["UP"]`),
		strings.ReplaceAll(unmarked, `"ifindex":18`, `"ifindex":18,"master":"swbr0"`),
	} {
		fake = &runner.Fake{Responses: networkReplies(bad, addresses)}
		if _, err := (nativeNetwork{runner: fake}).CreateCarrier(t.Context(), topology, nil); err == nil {
			t.Fatal("adopted a foreign or active creation", bad)
		}
		calls, _ = fake.Snapshot()
		if len(calls) != 2 {
			t.Fatal("mutated rejected carrier", calls)
		}
	}
	fake = &runner.Fake{Responses: networkReplies(unmarked, addresses)}
	if got, err := (nativeNetwork{runner: fake}).CreateCarrier(t.Context(), topology, nil); err != nil || got != 18 {
		t.Fatal("lost create reply cannot recover", got, err)
	}
	calls, _ = fake.Snapshot()
	if len(calls) != 2 {
		t.Fatal("recovery created another link", calls)
	}
	topology.Stage, topology.CarrierIndex = "carrier-created", 18
	fake = &runner.Fake{Responses: networkReplies(unmarked, addresses, ``, ``, ``)}
	if err := (nativeNetwork{runner: fake}).ConfigureCarrier(t.Context(), topology, nil); err != nil {
		t.Fatal(err)
	}
	calls, _ = fake.Snapshot()
	if !reflect.DeepEqual(calls[2].Args, []string{"link", "set", "dev", "faaaaaaaaaaaaa", "alias", "forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:carrier"}) || !reflect.DeepEqual(calls[len(calls)-1].Args, []string{"link", "set", "dev", "faaaaaaaaaaaaa", "master", "swbr0", "up"}) {
		t.Fatal("attachment preceded ownership marking", calls)
	}
	topology.CarrierIndex = 19
	fake = &runner.Fake{Responses: networkReplies(unmarked, addresses)}
	if err := (nativeNetwork{runner: fake}).ConfigureCarrier(t.Context(), topology, nil); err == nil {
		t.Fatal("configured a replaced carrier")
	}
	calls, _ = fake.Snapshot()
	if len(calls) != 2 {
		t.Fatal("mutated replacement", calls)
	}
}

func TestNativeReadyBridgeRequiresItsLiveAddressFreeCarrier(t *testing.T) {
	t.Parallel()
	topology, _ := networkNativeFixtures(t)
	topology.BridgeIndex, topology.CarrierIndex, topology.Stage = 17, 18, "topology-ready"
	links := `[{"ifindex":17,"ifname":"swbr0","ifalias":"forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:bridge","address":"02:fd:aa:aa:aa:aa","flags":["UP","LOWER_UP"],"mtu":1400,"linkinfo":{"info_kind":"bridge"}},{"ifindex":18,"ifname":"faaaaaaaaaaaaa","ifalias":"forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:carrier","address":"02:fb:aa:aa:aa:aa","flags":["UP","LOWER_UP"],"master":"swbr0","mtu":1400,"linkinfo":{"info_kind":"dummy"}}]`
	addresses := `[{"ifname":"swbr0","addr_info":[{"family":"inet","local":"172.31.240.1","prefixlen":24}]}]`
	for _, scenario := range []string{"ready", "missing", "wrong-index", "wrong-alias", "wrong-mac", "wrong-kind", "wrong-master", "down", "no-carrier", "bridge-no-carrier", "ipv4", "ipv6"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			observed, ips := links, addresses
			switch scenario {
			case "missing":
				observed = strings.Split(links, `,{"ifindex":18`)[0] + `]`
			case "wrong-index":
				observed = strings.ReplaceAll(links, `"ifindex":18`, `"ifindex":19`)
			case "wrong-alias":
				observed = strings.ReplaceAll(links, `:carrier`, `:foreign`)
			case "wrong-mac":
				observed = strings.ReplaceAll(links, `02:fb:aa:aa:aa:aa`, `02:fb:bb:bb:bb:bb`)
			case "wrong-kind":
				observed = strings.ReplaceAll(links, `"dummy"`, `"tun"`)
			case "wrong-master":
				observed = strings.ReplaceAll(links, `"master":"swbr0"`, `"master":"other"`)
			case "down":
				observed = strings.ReplaceAll(links, `["UP","LOWER_UP"]`, `["LOWER_UP"]`)
			case "no-carrier":
				observed = strings.ReplaceAll(links, `["UP","LOWER_UP"]`, `["UP"]`)
			case "bridge-no-carrier":
				observed = strings.Replace(links, `["UP","LOWER_UP"]`, `["UP"]`, 1)
			case "ipv4":
				ips = strings.TrimSuffix(addresses, "]") + `,{"ifname":"faaaaaaaaaaaaa","addr_info":[{"family":"inet","local":"10.1.2.3","prefixlen":24}]}]`
			case "ipv6":
				ips = strings.TrimSuffix(addresses, "]") + `,{"ifname":"faaaaaaaaaaaaa","addr_info":[{"family":"inet6","local":"fe80::1","prefixlen":64}]}]`
			}
			fake := &runner.Fake{Responses: networkReplies(observed, ips, "1\n", "1\n")}
			err := (nativeNetwork{runner: fake}).InspectBridge(t.Context(), topology, nil)
			if (err == nil) != (scenario == "ready") {
				t.Fatal("carrier readiness differs", scenario, err)
			}
			calls, _ := fake.Snapshot()
			for _, call := range calls {
				if call.Name != "/usr/sbin/ip" && call.Name != "/usr/sbin/sysctl" || len(call.Args) == 0 || call.Args[0] != "-json" && call.Args[0] != "-n" {
					t.Fatal("observation mutated network", call)
				}
			}
		})
	}
}
