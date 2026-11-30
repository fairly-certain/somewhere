package machined

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type nativeFirewall struct{ runner runner.Runner }

func nativeNetworkFirewall() networkFirewallHost { return nativeFirewall{runner: runner.ExecRunner{}} }
func (n nativeFirewall) run(ctx context.Context, binary string, args []string, input string) ([]byte, error) {
	result, err := n.runner.Run(ctx, runner.Command{Name: binary, Args: args, Stdin: strings.NewReader(input), Env: map[string]string{"LC_ALL": "C"}})
	if err != nil {
		detail := strings.TrimSpace(string(result.Stderr))
		if len(detail) > 8192 {
			detail = detail[:8192] + "..."
		}
		if detail != "" {
			detail = ": " + detail
		}
		return nil, fmt.Errorf("network firewall command %s failed: %w%s", binary, err, detail)
	}
	if len(result.Stdout) > 64<<20 {
		return nil, errors.New("network firewall inventory exceeds its limit")
	}
	return result.Stdout, nil
}
func (n nativeFirewall) Ensure(ctx context.Context, plan NetworkFirewallPlan, known []NetworkFirewallPlan) (string, error) {
	nftState, ipState, err := n.readPolicy(ctx, plan)
	if err != nil {
		return "", err
	}
	nftDelta, err := networkNFTDelta(plan, known, nftState)
	if err != nil {
		return "", err
	}
	ipDelta, err := networkIPTablesDelta(plan, string(ipState))
	if err != nil {
		return "", err
	}
	// Check both batches before changing either layer. A shared host firewall
	// can still change between transactions; failed readback never grants readiness.
	if nftDelta != "" {
		if _, err := n.run(ctx, "/usr/sbin/nft", []string{"--check", "--json", "--file", "-"}, nftDelta); err != nil {
			return "", err
		}
	}
	if ipDelta != "" {
		if _, err := n.run(ctx, "/usr/sbin/iptables-nft-restore", []string{"--test", "--noflush"}, ipDelta); err != nil {
			return "", err
		}
	}
	if nftDelta != "" {
		if _, err := n.run(ctx, "/usr/sbin/nft", []string{"--json", "--file", "-"}, nftDelta); err != nil {
			return "", err
		}
	}
	// Kernel bridge source guards and inbound limits precede IPv4 ACCEPT hooks.
	if ipDelta != "" {
		if _, err := n.run(ctx, "/usr/sbin/iptables-nft-restore", []string{"--noflush"}, ipDelta); err != nil {
			return "", err
		}
	}
	nftState, err = n.run(ctx, "/usr/sbin/nft", []string{"--json", "list", "ruleset"}, "")
	if err != nil {
		return "", err
	}
	ipState, err = n.run(ctx, "/usr/sbin/iptables-nft-save", []string{"-t", "filter"}, "")
	if err != nil {
		return "", err
	}
	nftDelta, err = networkNFTDelta(plan, known, nftState)
	if err != nil {
		return "", err
	}
	ipDelta, err = networkIPTablesDelta(plan, string(ipState))
	if err != nil {
		return "", err
	}
	if nftDelta != "" || ipDelta != "" {
		return "", errors.New("kernel firewall readback differs from its journalled policy")
	}
	return plan.PolicySHA256, nil
}

type nftShape struct {
	Table  map[string]any
	Chains map[string]map[string]any
	Rules  map[string][]map[string]any
}

func nftShapes(config []byte, name string, input bool) (map[string]nftShape, error) {
	var envelope struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(config, &envelope); err != nil || envelope.NFTables == nil {
		return nil, errors.New("invalid nftables inventory")
	}
	result := map[string]nftShape{}
	for _, record := range envelope.NFTables {
		if input {
			var object map[string]json.RawMessage
			if err := json.Unmarshal(record["add"], &object); err != nil {
				return nil, err
			}
			record = object
		}
		for kind, payload := range record {
			var value map[string]any
			if err := json.Unmarshal(payload, &value); err != nil {
				return nil, err
			}
			family, _ := value["family"].(string)
			table, _ := value["table"].(string)
			if kind == "table" {
				table, _ = value["name"].(string)
			}
			if table != name || family != "bridge" && family != "ip" {
				continue
			}
			if kind != "table" && kind != "chain" && kind != "rule" {
				return nil, errors.New("owned nftables table contains an unrecorded object")
			}
			delete(value, "handle")
			if flags, ok := value["flags"].([]any); ok && len(flags) == 0 {
				delete(value, "flags")
			}
			shape, exists := result[family]
			if !exists {
				shape = nftShape{Chains: map[string]map[string]any{}, Rules: map[string][]map[string]any{}}
			}
			switch kind {
			case "table":
				if shape.Table != nil {
					return nil, errors.New("duplicate owned nftables table")
				}
				shape.Table = value
			case "chain":
				id, ok := value["name"].(string)
				if !ok || shape.Chains[id] != nil {
					return nil, errors.New("invalid owned nftables chain")
				}
				shape.Chains[id] = value
			case "rule":
				id, ok := value["chain"].(string)
				if !ok {
					return nil, errors.New("invalid owned nftables rule")
				}
				shape.Rules[id] = append(shape.Rules[id], value)
			}
			result[family] = shape
		}
	}
	for _, shape := range result {
		if shape.Table == nil {
			return nil, errors.New("owned nftables objects lack a table")
		}
	}
	return result, nil
}
func networkNFTDelta(plan NetworkFirewallPlan, known []NetworkFirewallPlan, state []byte) (string, error) {
	if !importIDPattern.MatchString(plan.NetworkID) {
		return "", ErrNetworkConflict
	}
	name := firewallTableName(plan.NetworkID)
	expected, err := nftShapes(plan.NFTConfig, name, true)
	if err != nil {
		return "", err
	}
	if len(expected) != 2 {
		return "", ErrNetworkConflict
	}
	actual, err := nftShapes(state, name, false)
	if err != nil {
		return "", err
	}
	for family, shape := range actual {
		accepted := false
		for _, previous := range known {
			if previous.NetworkID != plan.NetworkID || firewallPolicyDigest(previous) != previous.PolicySHA256 {
				continue
			}
			shapes, err := nftShapes(previous.NFTConfig, name, true)
			if err != nil {
				return "", err
			}
			if reflect.DeepEqual(shape, shapes[family]) {
				accepted = true
				break
			}
		}
		if !accepted {
			return "", errors.New("nftables ownership or content differs from every retained generation")
		}
	}
	if reflect.DeepEqual(expected, actual) {
		return "", nil
	}
	var batch struct {
		NFTables []map[string]any `json:"nftables"`
	}
	if err := json.Unmarshal(plan.NFTConfig, &batch); err != nil {
		return "", err
	}
	commands := []map[string]any{}
	for _, family := range []string{"bridge", "ip"} {
		if _, exists := actual[family]; exists {
			commands = append(commands, map[string]any{"delete": map[string]any{"table": map[string]any{"family": family, "name": name}}})
		}
	}
	batch.NFTables = append(commands, batch.NFTables...)
	data, err := json.Marshal(batch)
	return string(data), err
}

func (n nativeFirewall) readPolicy(ctx context.Context, plan NetworkFirewallPlan) ([]byte, []byte, error) {
	if !importIDPattern.MatchString(plan.NetworkID) || plan.PolicySHA256 != firewallPolicyDigest(plan) {
		return nil, nil, ErrNetworkConflict
	}
	boot, err := currentHostBootID()
	if err != nil {
		return nil, nil, err
	}
	if boot != plan.HostBootID {
		return nil, nil, ErrNetworkConflict
	}
	forwarding, err := n.run(ctx, "/usr/sbin/sysctl", []string{"-n", "net.ipv4.ip_forward"}, "")
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(string(forwarding)) != "1" {
		return nil, nil, errors.New("local Forge networking requires host IPv4 forwarding; host setup must enable it with its forwarding policy")
	}
	nftState, err := n.run(ctx, "/usr/sbin/nft", []string{"--json", "list", "ruleset"}, "")
	if err != nil {
		return nil, nil, err
	}
	ipState, err := n.run(ctx, "/usr/sbin/iptables-nft-save", []string{"-t", "filter"}, "")
	if err != nil {
		return nil, nil, err
	}
	return nftState, ipState, nil
}
func (n nativeFirewall) Inspect(ctx context.Context, plan NetworkFirewallPlan) (string, error) {
	nftState, ipState, err := n.readPolicy(ctx, plan)
	if err != nil {
		return "", err
	}
	delta, err := networkNFTDelta(plan, []NetworkFirewallPlan{plan}, nftState)
	if err != nil {
		return "", err
	}
	if delta != "" {
		return "", ErrNetworkUnavailable
	}
	delta, err = networkIPTablesDelta(plan, string(ipState))
	if err != nil {
		return "", err
	}
	if delta != "" {
		return "", ErrNetworkUnavailable
	}
	return plan.PolicySHA256, nil
}
