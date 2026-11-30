package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const networkBridge = "swbr0"
const networkSetupTimeout = 2 * time.Minute

var (
	ErrNetworkRequest     = errors.New("invalid network topology request")
	ErrNetworkConflict    = errors.New("network topology differs from its retained ownership or intent")
	ErrNetworkUnavailable = errors.New("owned network topology is unavailable")
)

type NetworkRequest struct {
	Subnet string `json:"subnet" yaml:"subnet"`
	MTU    uint32 `json:"mtu" yaml:"mtu"`
}
type NetworkTopology struct {
	ID           string         `json:"id" yaml:"id"`
	Spec         NetworkRequest `json:"spec" yaml:"spec"`
	Gateway      string         `json:"gateway" yaml:"gateway"`
	Bridge       string         `json:"bridge" yaml:"bridge"`
	BridgeMAC    string         `json:"bridge_mac" yaml:"bridge_mac"`
	BridgeIndex  uint32         `json:"bridge_index" yaml:"bridge_index"`
	CarrierIndex uint32         `json:"carrier_index" yaml:"carrier_index"`
	HostBootID   string         `json:"host_boot_id" yaml:"host_boot_id"`
	Stage        string         `json:"stage" yaml:"stage"`
	ActorUID     uint32         `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt    time.Time      `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at" yaml:"updated_at"`
	ErrorCode    string         `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

type NetworkLease struct {
	ID         string    `json:"id" yaml:"id"`
	NetworkID  string    `json:"network_id" yaml:"network_id"`
	MachineID  string    `json:"machine_id" yaml:"machine_id"`
	Name       string    `json:"name" yaml:"name"`
	Address    string    `json:"address" yaml:"address"`
	MAC        string    `json:"mac" yaml:"mac"`
	Tap        string    `json:"tap" yaml:"tap"`
	TapIndex   uint32    `json:"tap_index" yaml:"tap_index"`
	UID        uint32    `json:"uid" yaml:"uid"`
	GID        uint32    `json:"gid" yaml:"gid"`
	HostBootID string    `json:"host_boot_id" yaml:"host_boot_id"`
	Stage      string    `json:"stage" yaml:"stage"`
	ActorUID   uint32    `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt  time.Time `json:"created_at" yaml:"created_at"`
	UpdatedAt  time.Time `json:"updated_at" yaml:"updated_at"`
	ErrorCode  string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

type NetworkInventory struct {
	Resolver     *NetworkResolver `json:"resolver,omitempty" yaml:"resolver,omitempty"`
	Firewall     *NetworkFirewall `json:"firewall,omitempty" yaml:"firewall,omitempty"`
	Service      *NetworkService  `json:"service,omitempty" yaml:"service,omitempty"`
	Topology     *NetworkTopology `json:"topology,omitempty" yaml:"topology,omitempty"`
	ActiveLeases []NetworkLease   `json:"active_leases" yaml:"active_leases"`
	Leases       []NetworkLease   `json:"leases" yaml:"leases"`
}
type NetworkBlocker struct {
	Prefix    string `json:"prefix" yaml:"prefix"`
	Source    string `json:"source" yaml:"source"`
	Interface string `json:"interface,omitempty" yaml:"interface,omitempty"`
}
type NetworkPlan struct {
	Spec            NetworkRequest   `json:"spec" yaml:"spec"`
	Gateway         string           `json:"gateway" yaml:"gateway"`
	Bridge          string           `json:"bridge" yaml:"bridge"`
	Configured      bool             `json:"configured" yaml:"configured"`
	HostBootID      string           `json:"host_boot_id" yaml:"host_boot_id"`
	CheckedPrefixes []NetworkBlocker `json:"checked_prefixes" yaml:"checked_prefixes"`
	Outstanding     []string         `json:"outstanding" yaml:"outstanding"`
}

type networkSnapshot struct {
	HostBootID string
	MTULimit   uint32
	Prefixes   []NetworkBlocker
	Links      []networkLink
}
type networkLink struct {
	Name, Kind, Alias, MAC string
	Index, MTU             uint32
	Master                 string
	Up                     bool
	Carrier                bool
	Addresses              []string
}

// The registry owns reservations and phase publication. This native boundary
// owns kernel reads and link effects. No method removes a foreign resource.
type networkHost interface {
	Snapshot(context.Context) (networkSnapshot, error)
	CreateBridge(context.Context, NetworkTopology, []NetworkLease) (uint32, error)
	ConfigureBridge(context.Context, NetworkTopology, []NetworkLease) error
	InspectBridge(context.Context, NetworkTopology, []NetworkLease) error
	CreateCarrier(context.Context, NetworkTopology, []NetworkLease) (uint32, error)
	ConfigureCarrier(context.Context, NetworkTopology, []NetworkLease) error
	CreateTap(context.Context, NetworkTopology, NetworkLease) (uint32, error)
	ConfigureTap(context.Context, NetworkTopology, NetworkLease) error
	InspectTap(context.Context, NetworkTopology, NetworkLease) error
	RemoveTap(context.Context, NetworkTopology, NetworkLease) error
	InspectTapAbsent(context.Context, NetworkLease) error
}

func validateNetworkRequest(request NetworkRequest) error {
	if request.MTU != 0 && (request.MTU < 576 || request.MTU > 9000) {
		return ErrNetworkRequest
	}
	if request.Subnet == "" {
		return nil
	}
	prefix, err := netip.ParsePrefix(request.Subnet)
	if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() != 24 || prefix != prefix.Masked() || prefix.String() != request.Subnet {
		return fmt.Errorf("%w: choose a canonical private IPv4 /24 subnet", ErrNetworkRequest)
	}
	return nil
}

func networkAddress(prefix string, slot byte) (string, error) {
	subnet, err := netip.ParsePrefix(prefix)
	if err != nil || !subnet.Addr().Is4() || subnet.Bits() != 24 || subnet != subnet.Masked() {
		return "", ErrNetworkRequest
	}
	address := subnet.Addr().As4()
	address[3] = slot
	return netip.AddrFrom4(address).String(), nil
}

func (r *Registry) networkRecord(ctx context.Context) (*NetworkTopology, error) {
	var payload []byte
	err := r.db.QueryRowContext(ctx, "SELECT record FROM network_topology WHERE singleton=1").Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var topology NetworkTopology
	if err := json.Unmarshal(payload, &topology); err != nil {
		return nil, err
	}
	return &topology, nil
}

func (r *Registry) NetworkInventory(ctx context.Context) (NetworkInventory, error) {
	topology, err := r.networkRecord(ctx)
	if err != nil {
		return NetworkInventory{}, err
	}
	resolver, err := r.networkResolverRecord(ctx)
	if err != nil {
		return NetworkInventory{}, err
	}
	firewall, err := r.networkFirewallRecord(ctx)
	if err != nil {
		return NetworkInventory{}, err
	}
	service, err := r.networkServiceRecord(ctx)
	if err != nil {
		return NetworkInventory{}, err
	}
	rows, err := r.db.QueryContext(ctx, "SELECT n.record,a.state FROM network_leases n JOIN network_lease_allocations a ON a.lease_id=n.id WHERE a.state<>'released' ORDER BY n.machine_id")
	if err != nil {
		return NetworkInventory{}, err
	}
	defer func() { _ = rows.Close() }()
	result := NetworkInventory{Topology: topology, Service: service, Firewall: firewall, Resolver: resolver, Leases: []NetworkLease{}, ActiveLeases: []NetworkLease{}}
	for rows.Next() {
		var payload []byte
		var lease NetworkLease
		var state string
		if err := rows.Scan(&payload, &state); err != nil {
			return NetworkInventory{}, err
		}
		if err := json.Unmarshal(payload, &lease); err != nil {
			return NetworkInventory{}, err
		}
		result.Leases = append(result.Leases, lease)
		if state == "active" {
			result.ActiveLeases = append(result.ActiveLeases, lease)
		}
	}
	return result, rows.Err()
}

func (r *Registry) NetworkPlan(ctx context.Context, request NetworkRequest) (NetworkPlan, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	return r.networkPlan(ctx, request)
}

func (r *Registry) networkPlan(ctx context.Context, request NetworkRequest) (NetworkPlan, error) {
	if err := validateNetworkRequest(request); err != nil {
		return NetworkPlan{}, err
	}
	topology, err := r.networkRecord(ctx)
	if err != nil {
		return NetworkPlan{}, err
	}
	if topology != nil {
		if request.Subnet != "" && request.Subnet != topology.Spec.Subnet || request.MTU != 0 && request.MTU != topology.Spec.MTU {
			return NetworkPlan{}, ErrNetworkConflict
		}
		request = topology.Spec
	}
	snapshot, err := r.network.Snapshot(ctx)
	if err != nil {
		return NetworkPlan{}, fmt.Errorf("%w: %w", ErrNetworkUnavailable, err)
	}
	return planNetwork(request, topology, snapshot)
}

func (r *Registry) saveNetwork(ctx context.Context, topology NetworkTopology, insert bool) error {
	payload, err := json.Marshal(topology)
	if err != nil {
		return err
	}
	if insert {
		_, err = r.db.ExecContext(ctx, "INSERT INTO network_topology(singleton,network_id,next_slot,record) VALUES(1,?,2,?)", topology.ID, payload)
	} else {
		_, err = r.db.ExecContext(ctx, "UPDATE network_topology SET record=? WHERE network_id=?", payload, topology.ID)
	}
	return err
}

func (r *Registry) networkFailure(ctx context.Context, topology NetworkTopology, code string, cause error) (NetworkTopology, error) {
	topology.ErrorCode, topology.UpdatedAt = code, time.Now().UTC()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return topology, errors.Join(fmt.Errorf("%w: %w", ErrNetworkUnavailable, cause), r.saveNetwork(cleanup, topology, false))
}

func (r *Registry) InitialiseNetwork(ctx context.Context, request NetworkRequest, actor uint32) (NetworkTopology, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, networkSetupTimeout)
	defer cancel()
	plan, err := r.networkPlan(ctx, request)
	if err != nil {
		return NetworkTopology{}, err
	}
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return NetworkTopology{}, err
	}
	topology := inventory.Topology
	if topology == nil {
		id, err := newResourceID()
		if err != nil {
			return NetworkTopology{}, err
		}
		now := time.Now().UTC()
		topology = &NetworkTopology{ID: id, Spec: plan.Spec, Gateway: plan.Gateway, Bridge: networkBridge, BridgeMAC: "02:fd:" + id[:2] + ":" + id[2:4] + ":" + id[4:6] + ":" + id[6:8], HostBootID: plan.HostBootID, Stage: "planned", ActorUID: actor, CreatedAt: now, UpdatedAt: now}
		if err := r.saveNetwork(ctx, *topology, true); err != nil {
			return NetworkTopology{}, err
		}
	} else if topology.HostBootID != plan.HostBootID {
		topology.HostBootID, topology.Stage, topology.BridgeIndex, topology.ErrorCode, topology.UpdatedAt = plan.HostBootID, "planned", 0, "", time.Now().UTC()
		topology.CarrierIndex = 0
		if err := r.saveNetwork(ctx, *topology, false); err != nil {
			return NetworkTopology{}, err
		}
	}
	// A pre-carrier topology upgrades only through this explicit apply path.
	// Publish the new intent before creating or configuring another link.
	if topology.Stage == "topology-ready" && topology.CarrierIndex == 0 {
		topology.Stage, topology.ErrorCode, topology.UpdatedAt = "bridge-ready", "", time.Now().UTC()
		if err := r.saveNetwork(ctx, *topology, false); err != nil {
			return NetworkTopology{}, err
		}
	}
	if topology.Stage == "topology-ready" {
		if err := r.network.InspectBridge(ctx, *topology, inventory.Leases); err != nil {
			return r.networkFailure(ctx, *topology, "bridge-observation-failed", err)
		}
		if topology.ErrorCode != "" {
			topology.ErrorCode, topology.UpdatedAt = "", time.Now().UTC()
			return *topology, r.saveNetwork(ctx, *topology, false)
		}
		return *topology, nil
	}
	if topology.Stage == "planned" {
		index, err := r.network.CreateBridge(ctx, *topology, inventory.Leases)
		if err != nil {
			return r.networkFailure(ctx, *topology, "bridge-creation-incomplete", err)
		}
		if index == 0 {
			return r.networkFailure(ctx, *topology, "bridge-identity-missing", ErrNetworkConflict)
		}
		topology.BridgeIndex, topology.Stage, topology.ErrorCode, topology.UpdatedAt = index, "bridge-created", "", time.Now().UTC()
		if err := r.saveNetwork(ctx, *topology, false); err != nil {
			return NetworkTopology{}, err
		}
	}
	if topology.Stage == "bridge-created" {
		if err := r.network.ConfigureBridge(ctx, *topology, inventory.Leases); err != nil {
			return r.networkFailure(ctx, *topology, "bridge-configuration-incomplete", err)
		}
		if err := r.network.InspectBridge(ctx, *topology, inventory.Leases); err != nil {
			return r.networkFailure(ctx, *topology, "bridge-observation-failed", err)
		}
		topology.Stage, topology.ErrorCode, topology.UpdatedAt = "bridge-ready", "", time.Now().UTC()
		if err := r.saveNetwork(ctx, *topology, false); err != nil {
			return NetworkTopology{}, err
		}
	}
	return r.prepareNetworkCarrier(ctx, *topology, inventory.Leases)
}

func (r *Registry) saveNetworkLease(ctx context.Context, lease NetworkLease) error {
	payload, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, "UPDATE network_leases SET record=? WHERE id=?", payload, lease.ID)
	return err
}

func (r *Registry) leaseFailure(ctx context.Context, lease NetworkLease, cause error) (NetworkLease, error) {
	lease.ErrorCode, lease.UpdatedAt = "tap-preparation-incomplete", time.Now().UTC()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return lease, errors.Join(fmt.Errorf("%w: %w", ErrNetworkUnavailable, cause), r.saveNetworkLease(cleanup, lease))
}

func (r *Registry) PrepareNetworkLease(ctx context.Context, id string, actor uint32) (NetworkLease, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	return r.prepareNetworkLeaseLocked(ctx, id, actor, "")
}

func (r *Registry) prepareNetworkLeaseLocked(ctx context.Context, id string, actor uint32, savedStateOwner string) (NetworkLease, error) {
	if err := r.destructionBusy(ctx, id); err != nil {
		return NetworkLease{}, err
	}
	if err := r.suspensionBusy(ctx, id, savedStateOwner); err != nil {
		return NetworkLease{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, networkSetupTimeout)
	defer cancel()
	machine, err := r.Machine(ctx, id)
	if err != nil {
		return NetworkLease{}, err
	}
	if machine.Spec.Name == "host" || machine.Spec.Name == "gateway" {
		return NetworkLease{}, fmt.Errorf("%w: machine name is reserved for network services", ErrNetworkRequest)
	}
	identity, err := r.hostIdentity(ctx, id)
	if err != nil {
		return NetworkLease{}, err
	}
	if identity == nil || identity.Stage != "ready" {
		return NetworkLease{}, ErrHostIdentity
	}
	uid, gid, exists, err := r.identities.Inspect(ctx, *identity)
	if err != nil || !exists || uid != identity.UID || gid != identity.GID {
		return NetworkLease{}, ErrHostIdentity
	}
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return NetworkLease{}, err
	}
	if inventory.Topology == nil || inventory.Topology.Stage != "topology-ready" {
		return NetworkLease{}, ErrNetworkUnavailable
	}
	topology := *inventory.Topology
	if err := r.network.InspectBridge(ctx, topology, inventory.Leases); err != nil {
		return NetworkLease{}, fmt.Errorf("%w: %w", ErrNetworkUnavailable, err)
	}
	var lease NetworkLease
	for _, previous := range inventory.Leases {
		if previous.MachineID == id {
			lease = previous
			break
		}
	}
	if lease.ID == "" {
		lease, err = r.reserveNetworkLease(ctx, topology, machine, *identity, actor)
		if err != nil {
			return NetworkLease{}, err
		}
	} else if lease.NetworkID != topology.ID || lease.UID != identity.UID || lease.GID != identity.GID || lease.MAC != machine.MAC || lease.Name != machine.Spec.Name {
		return NetworkLease{}, ErrNetworkConflict
	}
	if lease.HostBootID != topology.HostBootID {
		lease.HostBootID, lease.Stage, lease.TapIndex, lease.ErrorCode, lease.UpdatedAt = topology.HostBootID, "reserved", 0, "", time.Now().UTC()
		if err := r.saveNetworkLease(ctx, lease); err != nil {
			return NetworkLease{}, err
		}
	}
	if lease.Stage == "topology-ready" {
		if err := r.network.InspectTap(ctx, topology, lease); err != nil {
			return r.leaseFailure(ctx, lease, err)
		}
		if lease.ErrorCode != "" {
			lease.ErrorCode, lease.UpdatedAt = "", time.Now().UTC()
			if err := r.saveNetworkLease(ctx, lease); err != nil {
				return lease, err
			}
		}
		return r.finishNetworkLease(ctx, lease, actor)
	}
	if lease.Stage == "reserved" {
		index, err := r.network.CreateTap(ctx, topology, lease)
		if err != nil {
			return r.leaseFailure(ctx, lease, err)
		}
		if index == 0 {
			return r.leaseFailure(ctx, lease, ErrNetworkConflict)
		}
		lease.TapIndex, lease.Stage, lease.ErrorCode, lease.UpdatedAt = index, "tap-created", "", time.Now().UTC()
		if err := r.saveNetworkLease(ctx, lease); err != nil {
			return NetworkLease{}, err
		}
	}
	if err := r.network.ConfigureTap(ctx, topology, lease); err != nil {
		return r.leaseFailure(ctx, lease, err)
	}
	if err := r.network.InspectTap(ctx, topology, lease); err != nil {
		return r.leaseFailure(ctx, lease, err)
	}
	lease.Stage, lease.ErrorCode, lease.UpdatedAt = "topology-ready", "", time.Now().UTC()
	if err := r.saveNetworkLease(ctx, lease); err != nil {
		return lease, err
	}
	return r.finishNetworkLease(ctx, lease, actor)
}

func (r *Registry) reserveNetworkLease(ctx context.Context, topology NetworkTopology, machine Machine, identity HostIdentity, actor uint32) (NetworkLease, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return NetworkLease{}, err
	}
	defer func() { _ = tx.Rollback() }()
	// Only a committed release makes an address reusable. Historical leases,
	// including those in retained launch receipts, are never rewritten.
	var address string
	for slot := 2; slot <= 254; slot++ {
		candidate, err := networkAddress(topology.Spec.Subnet, byte(slot))
		if err != nil {
			return NetworkLease{}, err
		}
		var occupied int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM network_lease_allocations WHERE address=? AND state<>'released'", candidate).Scan(&occupied); err != nil {
			return NetworkLease{}, err
		}
		if occupied == 0 {
			address = candidate
			break
		}
	}
	if address == "" {
		return NetworkLease{}, fmt.Errorf("%w: address range exhausted", ErrNetworkUnavailable)
	}
	id, err := newResourceID()
	if err != nil {
		return NetworkLease{}, err
	}
	now := time.Now().UTC()
	lease := NetworkLease{ID: id, NetworkID: topology.ID, MachineID: machine.ID, Name: machine.Spec.Name, Address: address, MAC: machine.MAC, Tap: "fg" + id[:12], UID: identity.UID, GID: identity.GID, HostBootID: topology.HostBootID, Stage: "reserved", ActorUID: actor, CreatedAt: now, UpdatedAt: now}
	payload, err := json.Marshal(lease)
	if err != nil {
		return NetworkLease{}, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO network_leases(id,machine_id,network_id,identity_id,address,mac,tap,record) VALUES(?,?,?,?,?,?,?,?)", id, machine.ID, topology.ID, machine.ID, address, machine.MAC, lease.Tap, payload); err != nil {
		return NetworkLease{}, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO network_lease_allocations(lease_id,machine_id,address,state) VALUES(?,?,?,'active')", id, machine.ID, address); err != nil {
		return NetworkLease{}, err
	}
	if err := tx.Commit(); err != nil {
		return NetworkLease{}, err
	}
	return lease, nil
}

// Once explicitly enabled, source guards follow new reservations before the
// shared service refreshes. Failures retain leases and desired policy for retry.
func (r *Registry) finishNetworkLease(ctx context.Context, lease NetworkLease, actor uint32) (NetworkLease, error) {
	firewall, err := r.networkFirewallRecord(ctx)
	if err != nil {
		return lease, err
	}
	if firewall != nil {
		if _, err := r.ensureNetworkFirewall(ctx, actor); err != nil {
			return lease, err
		}
	}

	service, err := r.networkServiceRecord(ctx)
	if err != nil {
		return lease, err
	}
	if service != nil {
		if _, err := r.ensureNetworkService(ctx, actor); err != nil {
			return lease, err
		}
	}
	resolver, err := r.networkResolverRecord(ctx)
	if err != nil {
		return lease, err
	}
	if resolver != nil {
		_, err = r.ensureNetworkResolver(ctx, actor)
	}
	return lease, err
}
