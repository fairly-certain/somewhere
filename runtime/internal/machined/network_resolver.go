package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

const forgeDNSDomain = "forge.test"

type NetworkResolverPlan struct {
	NetworkID     string `json:"network_id" yaml:"network_id"`
	HostBootID    string `json:"host_boot_id" yaml:"host_boot_id"`
	Bridge        string `json:"bridge" yaml:"bridge"`
	BridgeIndex   int32  `json:"bridge_index" yaml:"bridge_index"`
	Gateway       string `json:"gateway" yaml:"gateway"`
	Domain        string `json:"domain" yaml:"domain"`
	DNSGeneration string `json:"dns_generation" yaml:"dns_generation"`
}
type NetworkResolverObservation struct {
	ServiceOwner  string `json:"service_owner" yaml:"service_owner"`
	ResolverMode  string `json:"resolver_mode" yaml:"resolver_mode"`
	DNSGeneration string `json:"dns_generation" yaml:"dns_generation"`
}
type NetworkResolver struct {
	Plan        NetworkResolverPlan        `json:"plan" yaml:"plan"`
	Stage       string                     `json:"stage" yaml:"stage"`
	ActorUID    uint32                     `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt   time.Time                  `json:"created_at" yaml:"created_at"`
	UpdatedAt   time.Time                  `json:"updated_at" yaml:"updated_at"`
	Observation NetworkResolverObservation `json:"observation" yaml:"observation"`
	ErrorCode   string                     `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}
type networkResolverHost interface {
	Ensure(context.Context, NetworkResolverPlan, NetworkTopology, []NetworkLease) (NetworkResolverObservation, error)
	Inspect(context.Context, NetworkResolverPlan, NetworkTopology, []NetworkLease) (NetworkResolverObservation, error)
}

func resolverPlan(topology NetworkTopology, dns NetworkServicePlan) (NetworkResolverPlan, error) {
	if validateTopology(topology) != nil || topology.Stage != "topology-ready" || topology.BridgeIndex == 0 || topology.BridgeIndex > math.MaxInt32 || dns.NetworkID != topology.ID || dns.HostBootID != topology.HostBootID || !artifactDigestPattern.MatchString(dns.Generation) {
		return NetworkResolverPlan{}, ErrNetworkConflict
	}
	return NetworkResolverPlan{NetworkID: topology.ID, HostBootID: topology.HostBootID, Bridge: topology.Bridge, BridgeIndex: int32(topology.BridgeIndex), Gateway: topology.Gateway, Domain: forgeDNSDomain, DNSGeneration: dns.Generation}, nil
}
func (r *Registry) networkResolverRecord(ctx context.Context) (*NetworkResolver, error) {
	var payload []byte
	err := r.db.QueryRowContext(ctx, "SELECT record FROM network_resolver").Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var result NetworkResolver
	if err := json.Unmarshal(payload, &result); err != nil {
		return nil, err
	}
	return &result, nil
}
func (r *Registry) NetworkResolverPlan(ctx context.Context) (NetworkResolverPlan, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return NetworkResolverPlan{}, err
	}
	if inventory.Topology == nil {
		return NetworkResolverPlan{}, ErrNetworkUnavailable
	}
	dns, err := renderNetworkService(r.directory, *inventory.Topology, inventory.ActiveLeases)
	if err != nil {
		return NetworkResolverPlan{}, err
	}
	return resolverPlan(*inventory.Topology, dns)
}
func (r *Registry) saveNetworkResolver(ctx context.Context, record NetworkResolver) error {
	payload, err := json.Marshal(record)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO network_resolver(network_id,record) VALUES(?,?) ON CONFLICT(network_id) DO UPDATE SET record=excluded.record", record.Plan.NetworkID, payload)
	return err
}
func (r *Registry) EnsureNetworkResolver(ctx context.Context, actor uint32) (NetworkResolver, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	return r.ensureNetworkResolver(ctx, actor)
}
func (r *Registry) ensureNetworkResolver(ctx context.Context, actor uint32) (NetworkResolver, error) {
	ctx, cancel := context.WithTimeout(ctx, networkSetupTimeout)
	defer cancel()
	if _, err := r.networkPlan(ctx, NetworkRequest{}); err != nil {
		return NetworkResolver{}, err
	}
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return NetworkResolver{}, err
	}
	if inventory.Topology == nil || inventory.Service == nil || inventory.Service.Stage != "ready" || inventory.Firewall == nil || inventory.Firewall.Stage != "ready" {
		return NetworkResolver{}, ErrNetworkUnavailable
	}
	if err := r.network.InspectBridge(ctx, *inventory.Topology, inventory.Leases); err != nil {
		return NetworkResolver{}, fmt.Errorf("%w: %w", ErrNetworkUnavailable, err)
	}
	dns, err := renderNetworkService(r.directory, *inventory.Topology, inventory.ActiveLeases)
	if err != nil {
		return NetworkResolver{}, err
	}
	firewall, err := renderNetworkFirewall(*inventory.Topology, inventory.ActiveLeases)
	if err != nil {
		return NetworkResolver{}, err
	}
	if inventory.Service.HostBootID != inventory.Topology.HostBootID || inventory.Firewall.HostBootID != inventory.Topology.HostBootID {
		return NetworkResolver{}, ErrNetworkUnavailable
	}
	if inventory.Service.ConfigSHA256 != dns.ConfigSHA256 || inventory.Service.Observation.ConfigSHA256 != dns.ConfigSHA256 || inventory.Firewall.ObservedSHA256 != firewall.PolicySHA256 {
		return NetworkResolver{}, ErrNetworkUnavailable
	}
	observedDNS, err := r.networkServices.Inspect(ctx, dns)
	if err != nil || observedDNS.ConfigSHA256 != dns.ConfigSHA256 {
		return NetworkResolver{}, ErrNetworkUnavailable
	}
	observedPolicy, err := r.firewall.Inspect(ctx, firewall)
	if err != nil || observedPolicy != firewall.PolicySHA256 {
		return NetworkResolver{}, ErrNetworkUnavailable
	}

	plan, err := resolverPlan(*inventory.Topology, dns)
	if err != nil {
		return NetworkResolver{}, err
	}
	now := time.Now().UTC()
	record := inventory.Resolver
	if record == nil {
		record = &NetworkResolver{CreatedAt: now}
	}
	record.Plan, record.Stage, record.ActorUID, record.UpdatedAt, record.ErrorCode = plan, "planned", actor, now, ""
	if err := r.saveNetworkResolver(ctx, *record); err != nil {
		return NetworkResolver{}, err
	}
	observation, err := r.resolver.Ensure(ctx, plan, *inventory.Topology, inventory.Leases)
	if err != nil || observation.DNSGeneration != plan.DNSGeneration || observation.ServiceOwner == "" {
		if err == nil {
			err = errors.New("host DNS route has not acknowledged the service generation")
		}
		record.ErrorCode, record.UpdatedAt = "host-dns-route-incomplete", time.Now().UTC()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return *record, errors.Join(fmt.Errorf("%w: %w", ErrNetworkUnavailable, err), r.saveNetworkResolver(cleanup, *record))
	}
	record.Stage, record.Observation, record.UpdatedAt = "ready", observation, time.Now().UTC()
	return *record, r.saveNetworkResolver(ctx, *record)
}
