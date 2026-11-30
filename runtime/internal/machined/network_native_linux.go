package machined

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type nativeNetwork struct{ runner runner.Runner }

func nativeNetworkHost() networkHost { return nativeNetwork{runner: runner.ExecRunner{}} }

func (n nativeNetwork) ip(ctx context.Context, args ...string) ([]byte, error) {
	result, err := n.runner.Run(ctx, runner.Command{Name: "/usr/sbin/ip", Args: args, Env: map[string]string{"LC_ALL": "C"}})
	if err != nil {
		return nil, fmt.Errorf("read or configure owned network: %w", err)
	}
	return result.Stdout, nil
}

func (n nativeNetwork) links(ctx context.Context) ([]networkLink, error) {
	data, err := n.ip(ctx, "-json", "-details", "link", "show")
	if err != nil {
		return nil, err
	}
	var raw []struct {
		Index  uint32          `json:"ifindex"`
		Name   string          `json:"ifname"`
		Alias  string          `json:"ifalias"`
		MAC    string          `json:"address"`
		MTU    uint32          `json:"mtu"`
		Flags  []string        `json:"flags"`
		Master json.RawMessage `json:"master"`
		Info   struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	result := make([]networkLink, 0, len(raw))
	for _, link := range raw {
		if link.Index == 0 || link.Name == "" {
			return nil, errors.New("invalid observed network link")
		}
		master := ""
		if len(link.Master) != 0 && string(link.Master) != "null" {
			if err := json.Unmarshal(link.Master, &master); err != nil {
				var index uint32
				if err := json.Unmarshal(link.Master, &index); err != nil {
					return nil, err
				}
				for _, parent := range raw {
					if parent.Index == index {
						master = parent.Name
						break
					}
				}
				if master == "" {
					return nil, errors.New("observed link lost its master")
				}
			}
		}
		result = append(result, networkLink{Name: link.Name, Index: link.Index, Alias: link.Alias, MAC: link.MAC, MTU: link.MTU, Master: master, Up: slices.Contains(link.Flags, "UP"), Carrier: slices.Contains(link.Flags, "LOWER_UP"), Kind: link.Info.Kind})
	}
	data, err = n.ip(ctx, "-json", "address", "show")
	if err != nil {
		return nil, err
	}
	var addresses []struct {
		Name string `json:"ifname"`
		Info []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
			Bits   int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(data, &addresses); err != nil {
		return nil, err
	}
	for _, link := range addresses {
		for _, address := range link.Info {
			if address.Family != "inet" && address.Family != "inet6" {
				continue
			}
			ip, err := netip.ParseAddr(address.Local)
			if err != nil || address.Family == "inet" && !ip.Is4() || address.Family == "inet6" && !ip.Is6() || address.Bits < 0 || address.Bits > ip.BitLen() {
				return nil, errors.New("invalid observed IP address")
			}
			for index := range result {
				if result[index].Name == link.Name {
					result[index].Addresses = append(result[index].Addresses, netip.PrefixFrom(ip, address.Bits).String())
					break
				}
			}
		}
	}
	return result, nil
}

func (n nativeNetwork) Snapshot(ctx context.Context) (networkSnapshot, error) {
	boot, err := currentHostBootID()
	if err != nil {
		return networkSnapshot{}, err
	}
	links, err := n.links(ctx)
	if err != nil {
		return networkSnapshot{}, err
	}
	snapshot := networkSnapshot{HostBootID: boot, MTULimit: 1500, Links: links}
	for _, link := range links {
		if link.Up && link.Name != "lo" && link.MTU > 0 {
			snapshot.MTULimit = min(snapshot.MTULimit, link.MTU)
		}
		for _, address := range link.Addresses {
			prefix, _ := netip.ParsePrefix(address)
			if !prefix.Addr().Is4() {
				continue
			}
			snapshot.Prefixes = append(snapshot.Prefixes, NetworkBlocker{Prefix: prefix.Masked().String(), Source: "address", Interface: link.Name})
		}
	}
	data, err := n.ip(ctx, "-json", "-4", "route", "show", "table", "all")
	if err != nil {
		return networkSnapshot{}, err
	}
	var routes []struct {
		Destination string `json:"dst"`
		Interface   string `json:"dev"`
	}
	if err := json.Unmarshal(data, &routes); err != nil {
		return networkSnapshot{}, err
	}
	for _, route := range routes {
		prefix := route.Destination
		if prefix == "" || prefix == "default" {
			prefix = "0.0.0.0/0"
		}
		if !strings.Contains(prefix, "/") {
			prefix += "/32"
		}
		parsed, err := netip.ParsePrefix(prefix)
		if err != nil || !parsed.Addr().Is4() {
			return networkSnapshot{}, errors.New("invalid observed IPv4 route")
		}
		snapshot.Prefixes = append(snapshot.Prefixes, NetworkBlocker{Prefix: parsed.Masked().String(), Source: "route", Interface: route.Interface})
	}
	docker, err := dockerNetworkPrefixes(ctx, "/var/run/docker.sock")
	if err != nil {
		return networkSnapshot{}, err
	}
	snapshot.Prefixes = append(snapshot.Prefixes, docker...)
	return snapshot, nil
}

func checkNetworkEpoch(topology NetworkTopology) error {
	if err := validateTopology(topology); err != nil {
		return err
	}
	boot, err := currentHostBootID()
	if err != nil {
		return err
	}
	if boot != topology.HostBootID {
		return errors.New("host boot changed; recover topology explicitly")
	}
	return nil
}

func ownedBridge(topology NetworkTopology, links []networkLink, leases []NetworkLease, configured bool) (networkLink, error) {
	var bridge networkLink
	for _, link := range links {
		if link.Name == networkBridge {
			bridge = link
			break
		}
	}
	if bridge.Index == 0 {
		return networkLink{}, os.ErrNotExist
	}
	if bridge.Kind != "bridge" || bridge.Alias != bridgeAlias(topology) || bridge.MAC != topology.BridgeMAC || topology.BridgeIndex != 0 && bridge.Index != topology.BridgeIndex {
		return networkLink{}, ErrNetworkConflict
	}
	for _, address := range bridge.Addresses {
		if address != topology.Gateway+"/24" {
			return networkLink{}, errors.New("owned bridge contains an unrecorded address")
		}
	}
	for _, link := range links {
		if link.Master != networkBridge {
			continue
		}
		known := false
		if link.Name == carrierName(topology) {
			if _, err := ownedCarrier(topology, links, false); err != nil {
				return networkLink{}, err
			}
			known = true
		}
		for _, lease := range leases {
			if lease.NetworkID == topology.ID && lease.Tap == link.Name && link.Alias == tapAlias(topology, lease) && link.Kind == "tun" {
				known = true
				break
			}
		}
		if !known {
			return networkLink{}, errors.New("owned bridge has an unregistered port")
		}
	}
	if configured && (!bridge.Up || bridge.MTU != topology.Spec.MTU || len(bridge.Addresses) != 1) {
		return networkLink{}, errors.New("owned bridge configuration differs")
	}
	return bridge, nil
}

func (n nativeNetwork) CreateBridge(ctx context.Context, topology NetworkTopology, leases []NetworkLease) (uint32, error) {
	if err := checkNetworkEpoch(topology); err != nil {
		return 0, err
	}
	if topology.Stage != "planned" {
		return 0, ErrNetworkConflict
	}
	links, err := n.links(ctx)
	if err != nil {
		return 0, err
	}
	bridge, err := ownedBridge(topology, links, leases, false)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := n.ip(ctx, "link", "add", "name", networkBridge, "address", topology.BridgeMAC, "mtu", strconv.FormatUint(uint64(topology.Spec.MTU), 10), "type", "bridge"); err != nil {
			return 0, err
		}
		links, err = n.links(ctx)
		if err != nil {
			return 0, err
		}
		bridge, err = ownedBridge(topology, links, leases, false)
	}
	if err != nil {
		bridge, err = unmarkedBridge(topology, links)
	}
	return bridge.Index, err
}

func (n nativeNetwork) disableIPv6(ctx context.Context, name string) error {
	if _, err := os.Stat("/proc/sys/net/ipv6"); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	_, err := n.runner.Run(ctx, runner.Command{Name: "/usr/sbin/sysctl", Args: []string{"-w", "net.ipv6.conf." + name + ".disable_ipv6=1"}, Env: map[string]string{"LC_ALL": "C"}})
	return err
}

func (n nativeNetwork) checkIPv6(ctx context.Context, name string) error {
	if _, err := os.Stat("/proc/sys/net/ipv6"); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	result, err := n.runner.Run(ctx, runner.Command{Name: "/usr/sbin/sysctl", Args: []string{"-n", "net.ipv6.conf." + name + ".disable_ipv6"}, Env: map[string]string{"LC_ALL": "C"}})
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(result.Stdout)) != "1" {
		return errors.New("owned link still permits IPv6")
	}
	return nil
}

func (n nativeNetwork) ConfigureBridge(ctx context.Context, topology NetworkTopology, leases []NetworkLease) error {
	if err := checkNetworkEpoch(topology); err != nil {
		return err
	}
	if topology.Stage != "bridge-created" || topology.BridgeIndex == 0 {
		return ErrNetworkConflict
	}
	links, err := n.links(ctx)
	if err != nil {
		return err
	}
	bridge, err := ownedBridge(topology, links, leases, false)
	if err != nil {
		bridge, err = unmarkedBridge(topology, links)
		if err != nil {
			return err
		}
		if _, err := n.ip(ctx, "link", "set", "dev", networkBridge, "alias", bridgeAlias(topology)); err != nil {
			return err
		}
	}
	if err := n.disableIPv6(ctx, networkBridge); err != nil {
		return err
	}
	if len(bridge.Addresses) == 0 {
		if _, err := n.ip(ctx, "-4", "address", "add", topology.Gateway+"/24", "dev", networkBridge); err != nil {
			return err
		}
	}
	_, err = n.ip(ctx, "link", "set", "dev", networkBridge, "mtu", strconv.FormatUint(uint64(topology.Spec.MTU), 10), "up")
	return err
}

func (n nativeNetwork) InspectBridge(ctx context.Context, topology NetworkTopology, leases []NetworkLease) error {
	if err := checkNetworkEpoch(topology); err != nil {
		return err
	}
	links, err := n.links(ctx)
	if err != nil {
		return err
	}
	if _, err := ownedBridge(topology, links, leases, true); err != nil {
		return err
	}
	if topology.Stage == "topology-ready" || topology.Stage == "carrier-created" {
		if _, err := ownedCarrier(topology, links, true); err != nil {
			return err
		}
		for _, link := range links {
			if link.Name == networkBridge && !link.Carrier {
				return errors.New("owned bridge has no carrier")
			}
		}
		if err := n.checkIPv6(ctx, carrierName(topology)); err != nil {
			return err
		}
	}
	return n.checkIPv6(ctx, networkBridge)
}

type tapIdentity struct {
	Name  string   `json:"ifname"`
	Flags []string `json:"flags"`
	User  uint32   `json:"user"`
	Group uint32   `json:"group"`
}

func (n nativeNetwork) tapIdentities(ctx context.Context) ([]tapIdentity, error) {
	data, err := n.ip(ctx, "-json", "tuntap", "show")
	if err != nil {
		return nil, err
	}
	var taps []tapIdentity
	if err := json.Unmarshal(data, &taps); err != nil {
		return nil, err
	}
	return taps, nil
}

func validateLease(topology NetworkTopology, lease NetworkLease) error {
	if err := checkNetworkEpoch(topology); err != nil {
		return err
	}
	if lease.HostBootID != topology.HostBootID {
		return ErrNetworkConflict
	}
	return validateLeaseSpec(topology, lease)
}

func (n nativeNetwork) ownedTap(ctx context.Context, topology NetworkTopology, lease NetworkLease, configured bool) (networkLink, error) {
	links, err := n.links(ctx)
	if err != nil {
		return networkLink{}, err
	}
	// Check the bridge identity again immediately before any TAP operation.
	// Its name alone cannot authorise attachment to a replacement bridge.
	bridgeFound := false
	for _, link := range links {
		if link.Name == networkBridge {
			if link.Index != topology.BridgeIndex || link.Kind != "bridge" || link.Alias != bridgeAlias(topology) || link.MAC != topology.BridgeMAC {
				return networkLink{}, ErrNetworkConflict
			}
			bridgeFound = true
		}
	}
	if !bridgeFound {
		return networkLink{}, ErrNetworkConflict
	}
	var tap networkLink
	for _, link := range links {
		if link.Name == lease.Tap {
			tap = link
			break
		}
	}
	if tap.Index == 0 {
		return networkLink{}, os.ErrNotExist
	}
	if tap.Kind != "tun" || lease.TapIndex != 0 && tap.Index != lease.TapIndex || tap.Alias != "" && tap.Alias != tapAlias(topology, lease) || tap.Master != "" && tap.Master != networkBridge || len(tap.Addresses) != 0 {
		return networkLink{}, ErrNetworkConflict
	}
	// ip tuntap's JSON reports numeric UID/GID directly from sysfs. Detailed
	// link JSON can render account names, which must not become authority here.
	identities, err := n.tapIdentities(ctx)
	if err != nil {
		return networkLink{}, err
	}
	valid := false
	for _, identity := range identities {
		if identity.Name == lease.Tap && slices.Contains(identity.Flags, "tap") && slices.Contains(identity.Flags, "persist") && identity.User == lease.UID && identity.Group == lease.GID {
			valid = true
			break
		}
	}
	if !valid {
		return networkLink{}, errors.New("persistent TAP owner differs")
	}
	mac, err := hostTapMAC(lease)
	if err != nil {
		return networkLink{}, err
	}
	if configured && (tap.Alias != tapAlias(topology, lease) || tap.Master != networkBridge || tap.MTU != topology.Spec.MTU || !tap.Up || tap.MAC != mac) {
		return networkLink{}, errors.New("owned TAP configuration differs")
	}
	return tap, nil
}

func (n nativeNetwork) CreateTap(ctx context.Context, topology NetworkTopology, lease NetworkLease) (uint32, error) {
	if err := validateLease(topology, lease); err != nil {
		return 0, err
	}
	if lease.Stage != "reserved" {
		return 0, ErrNetworkConflict
	}
	tap, err := n.ownedTap(ctx, topology, lease, false)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := n.ip(ctx, "tuntap", "add", "dev", lease.Tap, "mode", "tap", "user", strconv.FormatUint(uint64(lease.UID), 10), "group", strconv.FormatUint(uint64(lease.GID), 10)); err != nil {
			return 0, err
		}
		tap, err = n.ownedTap(ctx, topology, lease, false)
	}
	return tap.Index, err
}

func (n nativeNetwork) ConfigureTap(ctx context.Context, topology NetworkTopology, lease NetworkLease) error {
	if err := validateLease(topology, lease); err != nil {
		return err
	}
	if lease.Stage != "tap-created" || lease.TapIndex == 0 {
		return ErrNetworkConflict
	}
	if _, err := n.ownedTap(ctx, topology, lease, false); err != nil {
		return err
	}
	if err := n.disableIPv6(ctx, lease.Tap); err != nil {
		return err
	}
	mac, err := hostTapMAC(lease)
	if err != nil {
		return err
	}
	_, err = n.ip(ctx, "link", "set", "dev", lease.Tap, "alias", tapAlias(topology, lease), "address", mac, "mtu", strconv.FormatUint(uint64(topology.Spec.MTU), 10), "master", networkBridge, "up")
	return err
}

func (n nativeNetwork) InspectTap(ctx context.Context, topology NetworkTopology, lease NetworkLease) error {
	if err := validateLease(topology, lease); err != nil {
		return err
	}
	if _, err := n.ownedTap(ctx, topology, lease, true); err != nil {
		return err
	}
	return n.checkIPv6(ctx, lease.Tap)
}
