package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// NetworkService describes desired DNS/DHCP configuration and the last checked
// process generation. It is not a live health check or permission to boot a VM.
type NetworkService struct {
	NetworkID    string                    `json:"network_id" yaml:"network_id"`
	HostBootID   string                    `json:"host_boot_id" yaml:"host_boot_id"`
	ConfigSHA256 string                    `json:"config_sha256" yaml:"config_sha256"`
	Stage        string                    `json:"stage" yaml:"stage"`
	ActorUID     uint32                    `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt    time.Time                 `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time                 `json:"updated_at" yaml:"updated_at"`
	Observation  NetworkServiceObservation `json:"observation" yaml:"observation"`
	ErrorCode    string                    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}
type NetworkServiceObservation struct {
	InvocationID string `json:"invocation_id" yaml:"invocation_id"`
	PID          uint32 `json:"pid" yaml:"pid"`
	ConfigSHA256 string `json:"config_sha256" yaml:"config_sha256"`
}
type NetworkServicePlan struct {
	Generation   string `json:"generation" yaml:"generation"`
	NetworkID    string `json:"network_id" yaml:"network_id"`
	HostBootID   string `json:"host_boot_id" yaml:"host_boot_id"`
	Gateway      string `json:"gateway" yaml:"gateway"`
	UnitName     string `json:"unit_name" yaml:"unit_name"`
	Unit         string `json:"unit" yaml:"unit"`
	Config       string `json:"config" yaml:"config"`
	ConfigSHA256 string `json:"config_sha256" yaml:"config_sha256"`
}

type networkServicesHost interface {
	Inspect(context.Context, NetworkServicePlan) (NetworkServiceObservation, error)
	Ensure(context.Context, NetworkServicePlan) (NetworkServiceObservation, error)
}

func (r *Registry) networkServiceRecord(ctx context.Context) (*NetworkService, error) {
	var payload []byte
	err := r.db.QueryRowContext(ctx, "SELECT record FROM network_services").Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var result NetworkService
	if err := json.Unmarshal(payload, &result); err != nil {
		return nil, err
	}
	return &result, nil
}
func (r *Registry) saveNetworkService(ctx context.Context, service NetworkService) error {
	payload, err := json.Marshal(service)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO network_services(network_id,record) VALUES(?,?) ON CONFLICT(network_id) DO UPDATE SET record=excluded.record", service.NetworkID, payload)
	return err
}
func (r *Registry) NetworkServicePlan(ctx context.Context) (NetworkServicePlan, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	return r.networkServicePlan(ctx)
}
func (r *Registry) networkServicePlan(ctx context.Context) (NetworkServicePlan, error) {
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return NetworkServicePlan{}, err
	}
	if inventory.Topology == nil || inventory.Topology.Stage != "topology-ready" {
		return NetworkServicePlan{}, ErrNetworkUnavailable
	}
	return renderNetworkService(r.directory, *inventory.Topology, inventory.ActiveLeases)
}
func (r *Registry) EnsureNetworkService(ctx context.Context, actor uint32) (NetworkService, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	return r.ensureNetworkService(ctx, actor)
}
func (r *Registry) ensureNetworkService(ctx context.Context, actor uint32) (NetworkService, error) {
	ctx, cancel := context.WithTimeout(ctx, networkSetupTimeout)
	defer cancel()
	if _, err := r.networkPlan(ctx, NetworkRequest{}); err != nil {
		return NetworkService{}, err
	}
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return NetworkService{}, err
	}
	if inventory.Topology == nil || inventory.Topology.Stage != "topology-ready" {
		return NetworkService{}, ErrNetworkUnavailable
	}
	if err := r.network.InspectBridge(ctx, *inventory.Topology, inventory.Leases); err != nil {
		return NetworkService{}, fmt.Errorf("%w: %w", ErrNetworkUnavailable, err)
	}
	plan, err := renderNetworkService(r.directory, *inventory.Topology, inventory.ActiveLeases)
	if err != nil {
		return NetworkService{}, err
	}
	now := time.Now().UTC()
	service := inventory.Service
	if service == nil {
		service = &NetworkService{NetworkID: plan.NetworkID, CreatedAt: now}
	}
	service.HostBootID, service.ConfigSHA256, service.Stage, service.ActorUID, service.ErrorCode, service.UpdatedAt = plan.HostBootID, plan.ConfigSHA256, "planned", actor, "", now
	if err := r.saveNetworkService(ctx, *service); err != nil {
		return NetworkService{}, err
	}
	observation, err := r.networkServices.Ensure(ctx, plan)
	if err != nil || observation.ConfigSHA256 != plan.ConfigSHA256 || !importIDPattern.MatchString(observation.InvocationID) || observation.PID == 0 {
		if err == nil {
			err = errors.New("network service has not acknowledged the desired generation")
		}
		service.ErrorCode, service.UpdatedAt = "network-service-incomplete", time.Now().UTC()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return *service, errors.Join(fmt.Errorf("%w: %w", ErrNetworkUnavailable, err), r.saveNetworkService(cleanup, *service))
	}
	service.Stage, service.Observation, service.UpdatedAt = "ready", observation, time.Now().UTC()
	return *service, r.saveNetworkService(ctx, *service)
}

func renderNetworkService(directory string, topology NetworkTopology, leases []NetworkLease) (NetworkServicePlan, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || !launchPathPattern.MatchString(directory) || validateTopology(topology) != nil || topology.Stage != "topology-ready" || topology.BridgeIndex == 0 {
		return NetworkServicePlan{}, ErrNetworkConflict
	}
	// Include active allocations, even for stopped machines or incomplete TAP
	// preparation. Retiring leases must never reappear during reconciliation.
	leases = slices.Clone(leases)
	slices.SortFunc(leases, func(a, b NetworkLease) int { return strings.Compare(a.MachineID, b.MachineID) })
	seen := map[string]bool{}
	var config strings.Builder
	fmt.Fprintf(&config, `# Forge network %s
bind-interfaces
interface=swbr0
except-interface=lo
listen-address=%s
no-hosts
no-resolv
server=127.0.0.53
local=/forge.test/
domain=forge.test
bogus-priv
domain-needed
cache-size=256
local-ttl=0
pid-file=
user=
leasefile-ro
quiet-dhcp
log-facility=-
log-async=10
dhcp-authoritative
dhcp-ignore=tag:!known
dhcp-ignore-names
dhcp-ignore-clid
dhcp-range=%s,static,255.255.255.0,12h
dhcp-option=option:router,%s
dhcp-option=option:dns-server,%s
dhcp-option=option:domain-search,forge.test
dhcp-option=option:mtu,%d
host-record=host.forge.test,gateway.forge.test,%s
`, topology.ID, topology.Gateway, strings.TrimSuffix(topology.Spec.Subnet, "/24"), topology.Gateway, topology.Gateway, topology.Spec.MTU, topology.Gateway)
	for _, lease := range leases {
		if validateLeaseSpec(topology, lease) != nil || lease.Name == "host" || lease.Name == "gateway" {
			return NetworkServicePlan{}, ErrNetworkConflict
		}
		for _, value := range []string{"name:" + lease.Name, "address:" + lease.Address, "mac:" + lease.MAC, "machine:" + lease.MachineID} {
			if seen[value] {
				return NetworkServicePlan{}, ErrNetworkConflict
			}
			seen[value] = true
		}
		fmt.Fprintf(&config, "dhcp-host=%s,id:*,%s,%s,12h\nhost-record=%s.forge.test,%s\n", lease.MAC, lease.Address, lease.Name, lease.Name, lease.Address)
	}
	// The readiness marker binds a responding process to this exact config.
	// It hashes the canonical payload before adding the self-referential marker.
	hash := digest([]byte(config.String()))
	fmt.Fprintf(&config, "txt-record=_forge-generation.forge.test,%s\n", hash)
	path := filepath.Join(directory, "network", topology.ID, "dnsmasq.conf")
	unitName := "forge-net-" + topology.ID + ".service"
	unit := fmt.Sprintf(`[Unit]
Description=Forge DHCP and DNS for network %s
After=network.target systemd-resolved.service
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=exec
DynamicUser=yes
LoadCredential=dnsmasq.conf:%s
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=%%d/dnsmasq.conf
Restart=on-failure
RestartSec=2
TimeoutStartSec=20
TimeoutStopSec=10
KillMode=control-group
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK AF_PACKET
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryMax=64M
MemorySwapMax=0
TasksMax=16
StandardOutput=null
StandardError=journal
`, topology.ID, path)
	return NetworkServicePlan{NetworkID: topology.ID, HostBootID: topology.HostBootID, Gateway: topology.Gateway, UnitName: unitName, Unit: unit, Config: config.String(), ConfigSHA256: digest([]byte(config.String())), Generation: hash}, nil
}
