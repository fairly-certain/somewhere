package machined

import (
	"encoding/json"
	"slices"
	"strings"
)

type nftObject = map[string]any

func nftMatch(left any, op string, right any) nftObject {
	return nftObject{"match": nftObject{"left": left, "op": op, "right": right}}
}
func nftMeta(key string) nftObject { return nftObject{"meta": nftObject{"key": key}} }
func nftPayload(protocol, field string) nftObject {
	return nftObject{"payload": nftObject{"protocol": protocol, "field": field}}
}
func nftVerdict(value string) nftObject { return nftObject{value: nil} }
func renderNetworkFirewall(topology NetworkTopology, leases []NetworkLease) (NetworkFirewallPlan, error) {
	if validateTopology(topology) != nil || topology.BridgeIndex == 0 || topology.Stage != "topology-ready" {
		return NetworkFirewallPlan{}, ErrNetworkConflict
	}
	name := "forge_" + topology.ID[:20]
	marker := "forge:" + topology.ID
	objects := []nftObject{}
	table := func(family string) {
		objects = append(objects, nftObject{"table": nftObject{"family": family, "name": name, "comment": marker}})
	}
	chain := func(family, id, kind, hook string, priority int) {
		value := nftObject{"family": family, "table": name, "name": id}
		if hook != "" {
			value["type"], value["hook"], value["prio"], value["policy"] = kind, hook, priority, "accept"
		}
		objects = append(objects, nftObject{"chain": value})
	}
	rule := func(family, chain string, expressions ...nftObject) {
		objects = append(objects, nftObject{"rule": nftObject{"family": family, "table": name, "chain": chain, "expr": expressions}})
	}
	table("bridge")
	chain("bridge", "ingress", "filter", "prerouting", -300)
	chain("bridge", "ports", "", "", 0)
	rule("bridge", "ingress", nftMatch(nftMeta("ibrname"), "==", networkBridge), nftObject{"jump": nftObject{"target": "ports"}})
	leases = slices.Clone(leases)
	slices.SortFunc(leases, func(a, b NetworkLease) int { return strings.Compare(a.MachineID, b.MachineID) })
	seen := map[string]bool{}
	for _, lease := range leases {
		if validateLeaseSpec(topology, lease) != nil {
			return NetworkFirewallPlan{}, ErrNetworkConflict
		}
		for _, value := range []string{"tap:" + lease.Tap, "mac:" + lease.MAC, "ip:" + lease.Address} {
			if seen[value] {
				return NetworkFirewallPlan{}, ErrNetworkConflict
			}
			seen[value] = true
		}
		port := nftMatch(nftMeta("iifname"), "==", lease.Tap)
		rule("bridge", "ports", port, nftMatch(nftPayload("ether", "saddr"), "!=", lease.MAC), nftVerdict("drop"))
		rule("bridge", "ports", port, nftMatch(nftPayload("ip", "saddr"), "==", "0.0.0.0"), nftMatch(nftPayload("ip", "daddr"), "==", "255.255.255.255"), nftMatch(nftPayload("ip", "protocol"), "==", "udp"), nftMatch(nftPayload("udp", "sport"), "==", 68), nftMatch(nftPayload("udp", "dport"), "==", 67), nftVerdict("accept"))
		rule("bridge", "ports", port, nftMatch(nftPayload("ip", "saddr"), "==", lease.Address), nftVerdict("accept"))
		// Payload fields imply their EtherType. Emit the native canonical form
		// so exact journal readback remains strict after libnftables compilation.
		arpMAC := nftMatch(nftPayload("arp", "saddr ether"), "==", lease.MAC)
		rule("bridge", "ports", port, arpMAC, nftMatch(nftPayload("arp", "saddr ip"), "==", lease.Address), nftVerdict("accept"))
		rule("bridge", "ports", port, nftMatch(nftPayload("arp", "operation"), "==", "request"), arpMAC, nftMatch(nftPayload("arp", "saddr ip"), "==", "0.0.0.0"), nftVerdict("accept"))
		rule("bridge", "ports", port, nftVerdict("drop"))
	}
	rule("bridge", "ports", nftVerdict("drop"))
	table("ip")
	chain("ip", "forward", "filter", "forward", -10)
	chain("ip", "outbound", "nat", "postrouting", 100)
	rule("ip", "forward", nftMatch(nftMeta("iifname"), "!=", networkBridge), nftMatch(nftMeta("oifname"), "==", networkBridge), nftMatch(nftObject{"ct": nftObject{"key": "state"}}, "!=", nftObject{"set": []string{"established", "related"}}), nftVerdict("drop"))
	prefix := strings.Split(topology.Spec.Subnet, "/")[0]
	rule("ip", "outbound", nftMatch(nftMeta("iifname"), "==", networkBridge), nftMatch(nftMeta("oifname"), "!=", networkBridge), nftMatch(nftPayload("ip", "saddr"), "==", nftObject{"prefix": nftObject{"addr": prefix, "len": 24}}), nftVerdict("masquerade"))
	commands := make([]nftObject, 0, len(objects))
	for _, object := range objects {
		commands = append(commands, nftObject{"add": object})
	}
	config, err := json.Marshal(nftObject{"nftables": commands})
	if err != nil {
		return NetworkFirewallPlan{}, err
	}
	ipchain := "FG" + topology.ID[:20]
	rules := [][]string{
		{"-i", networkBridge, "-s", topology.Spec.Subnet, "-j", "ACCEPT"},
		{"-i", networkBridge, "-s", "0.0.0.0/32", "-d", "255.255.255.255/32", "-p", "udp", "-m", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"},
		{"-o", networkBridge, "-d", topology.Spec.Subnet, "-j", "ACCEPT"},
		{"-o", networkBridge, "-p", "udp", "-m", "udp", "--sport", "67", "--dport", "68", "-j", "ACCEPT"},
		{"-m", "comment", "--comment", marker + ":chain", "-j", "RETURN"},
	}
	hooks := [][]string{}
	for _, hook := range []struct{ chain, direction string }{{"INPUT", "-i"}, {"OUTPUT", "-o"}, {"FORWARD", "-i"}, {"FORWARD", "-o"}} {
		hooks = append(hooks, []string{hook.chain, hook.direction, networkBridge, "-m", "comment", "--comment", marker + ":hook", "-j", ipchain})
	}
	plan := NetworkFirewallPlan{NetworkID: topology.ID, HostBootID: topology.HostBootID, NFTConfig: config, IPTablesChain: ipchain, IPTablesRules: rules, IPTablesHooks: hooks, Prerequisites: []string{"host IPv4 forwarding already enabled", "nftables and iptables-nft tools", "native packet, Docker and VPN qualification before guest admission"}}
	plan.PolicySHA256 = firewallPolicyDigest(plan)
	return plan, nil
}
func firewallPolicyDigest(plan NetworkFirewallPlan) string {
	payload, _ := json.Marshal(struct {
		ID    string          `json:"ID"`
		NFT   json.RawMessage `json:"NFT"`
		Chain string          `json:"Chain"`
		Rules [][]string      `json:"Rules"`
		Hooks [][]string      `json:"Hooks"`
	}{plan.NetworkID, plan.NFTConfig, plan.IPTablesChain, plan.IPTablesRules, plan.IPTablesHooks})
	return digest(payload)
}
