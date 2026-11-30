package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type NetworkFirewall struct {
	NetworkID      string    `json:"network_id" yaml:"network_id"`
	HostBootID     string    `json:"host_boot_id" yaml:"host_boot_id"`
	DesiredSHA256  string    `json:"desired_sha256" yaml:"desired_sha256"`
	ObservedSHA256 string    `json:"observed_sha256" yaml:"observed_sha256"`
	Stage          string    `json:"stage" yaml:"stage"`
	ActorUID       uint32    `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt      time.Time `json:"created_at" yaml:"created_at"`
	UpdatedAt      time.Time `json:"updated_at" yaml:"updated_at"`
	ErrorCode      string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}
type NetworkFirewallPlan struct {
	NetworkID     string          `json:"network_id" yaml:"network_id"`
	HostBootID    string          `json:"host_boot_id" yaml:"host_boot_id"`
	PolicySHA256  string          `json:"policy_sha256" yaml:"policy_sha256"`
	NFTConfig     json.RawMessage `json:"nft_config" yaml:"nft_config"`
	IPTablesChain string          `json:"iptables_chain" yaml:"iptables_chain"`
	IPTablesRules [][]string      `json:"iptables_rules" yaml:"iptables_rules"`
	IPTablesHooks [][]string      `json:"iptables_hooks" yaml:"iptables_hooks"`
	Prerequisites []string        `json:"prerequisites" yaml:"prerequisites"`
}
type networkFirewallHost interface {
	Inspect(context.Context, NetworkFirewallPlan) (string, error)
	Ensure(context.Context, NetworkFirewallPlan, []NetworkFirewallPlan) (string, error)
}

func (r *Registry) networkFirewallRecord(ctx context.Context) (*NetworkFirewall, error) {
	var payload []byte
	err := r.db.QueryRowContext(ctx, "SELECT record FROM network_firewall").Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var result NetworkFirewall
	if err := json.Unmarshal(payload, &result); err != nil {
		return nil, err
	}
	return &result, nil
}
func (r *Registry) NetworkFirewallPlan(ctx context.Context) (NetworkFirewallPlan, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return NetworkFirewallPlan{}, err
	}
	if inventory.Topology == nil || inventory.Topology.Stage != "topology-ready" {
		return NetworkFirewallPlan{}, ErrNetworkUnavailable
	}
	return renderNetworkFirewall(*inventory.Topology, inventory.ActiveLeases)
}
func (r *Registry) EnsureNetworkFirewall(ctx context.Context, actor uint32) (NetworkFirewall, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	return r.ensureNetworkFirewall(ctx, actor)
}
func (r *Registry) saveNetworkFirewall(ctx context.Context, record NetworkFirewall) error {
	payload, err := json.Marshal(record)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO network_firewall(network_id,desired_sha256,record) VALUES(?,?,?) ON CONFLICT(network_id) DO UPDATE SET desired_sha256=excluded.desired_sha256,record=excluded.record", record.NetworkID, record.DesiredSHA256, payload)
	return err
}
func (r *Registry) ensureNetworkFirewall(ctx context.Context, actor uint32) (NetworkFirewall, error) {
	ctx, cancel := context.WithTimeout(ctx, networkSetupTimeout)
	defer cancel()
	if _, err := r.networkPlan(ctx, NetworkRequest{}); err != nil {
		return NetworkFirewall{}, err
	}
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return NetworkFirewall{}, err
	}
	if inventory.Topology == nil || inventory.Topology.Stage != "topology-ready" {
		return NetworkFirewall{}, ErrNetworkUnavailable
	}
	if err := r.network.InspectBridge(ctx, *inventory.Topology, inventory.Leases); err != nil {
		return NetworkFirewall{}, fmt.Errorf("%w: %w", ErrNetworkUnavailable, err)
	}
	plan, err := renderNetworkFirewall(*inventory.Topology, inventory.ActiveLeases)
	if err != nil {
		return NetworkFirewall{}, err
	}
	payload, err := json.Marshal(plan)
	if err != nil {
		return NetworkFirewall{}, err
	}
	if _, err := r.db.ExecContext(ctx, "INSERT INTO network_firewall_generations(network_id,sha256,plan) VALUES(?,?,?) ON CONFLICT DO NOTHING", plan.NetworkID, plan.PolicySHA256, payload); err != nil {
		return NetworkFirewall{}, err
	}
	now := time.Now().UTC()
	record := inventory.Firewall
	if record == nil {
		record = &NetworkFirewall{NetworkID: plan.NetworkID, CreatedAt: now}
	}
	record.HostBootID, record.DesiredSHA256, record.Stage, record.ActorUID, record.UpdatedAt, record.ErrorCode = plan.HostBootID, plan.PolicySHA256, "planned", actor, now, ""
	if err := r.saveNetworkFirewall(ctx, *record); err != nil {
		return NetworkFirewall{}, err
	}
	known, err := r.firewallGenerations(ctx, plan.NetworkID)
	if err != nil {
		return NetworkFirewall{}, err
	}
	observed, err := r.firewall.Ensure(ctx, plan, known)
	if err != nil || observed != plan.PolicySHA256 {
		if err == nil {
			err = errors.New("firewall readback differs from desired policy")
		}
		record.ErrorCode, record.UpdatedAt = "network-firewall-incomplete", time.Now().UTC()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return *record, errors.Join(fmt.Errorf("%w: %w", ErrNetworkUnavailable, err), r.saveNetworkFirewall(cleanup, *record))
	}
	record.ObservedSHA256, record.Stage, record.UpdatedAt = observed, "ready", time.Now().UTC()
	return *record, r.saveNetworkFirewall(ctx, *record)
}
func (r *Registry) firewallGenerations(ctx context.Context, id string) ([]NetworkFirewallPlan, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT plan FROM network_firewall_generations WHERE network_id=? ORDER BY sha256", id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []NetworkFirewallPlan{}
	for rows.Next() {
		var payload []byte
		var plan NetworkFirewallPlan
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(payload, &plan); err != nil {
			return nil, err
		}
		result = append(result, plan)
	}
	return result, rows.Err()
}
