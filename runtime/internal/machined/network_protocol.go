package machined

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

const networkCapability = "network-topology"
const networkCarrierCapability = "network-carrier"
const networkServicesCapability = "network-services"
const networkFirewallCapability = "network-firewall"
const networkResolverCapability = "host-dns-routing"

func (c *Client) NetworkInventory(ctx context.Context) (NetworkInventory, error) {
	var result NetworkInventory
	err := c.request(ctx, http.MethodGet, "/v1/network", nil, &result)
	return result, err
}
func (c *Client) NetworkPlan(ctx context.Context, spec NetworkRequest) (NetworkPlan, error) {
	var result NetworkPlan
	err := c.request(ctx, http.MethodPost, "/v1/network/plan", spec, &result)
	return result, err
}
func (c *Client) networkOperation(ctx context.Context, endpoint string, value, target any, capability string) error {
	ctx, cancel := context.WithTimeout(ctx, networkSetupTimeout)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, capability) {
		return fmt.Errorf("installed runtime does not support %s; install a compatible management service", capability)
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	local := Client{http: &longHTTP, trace: c.trace}
	return local.request(ctx, http.MethodPost, endpoint, value, target)
}
func (c *Client) InitialiseNetwork(ctx context.Context, spec NetworkRequest) (NetworkTopology, error) {
	var result NetworkTopology
	err := c.networkOperation(ctx, "/v1/network/initialise", spec, &result, networkCarrierCapability)
	if err == nil && (!importIDPattern.MatchString(result.ID) || result.Stage != "topology-ready" || validateNetworkRequest(result.Spec) != nil || result.Spec.Subnet == "" || result.Spec.MTU == 0 || result.BridgeIndex == 0 || result.CarrierIndex == 0 || spec.Subnet != "" && spec.Subnet != result.Spec.Subnet || spec.MTU != 0 && spec.MTU != result.Spec.MTU) {
		return NetworkTopology{}, errors.New("runtime returned an inconsistent network receipt")
	}
	return result, err
}
func (c *Client) PrepareNetworkLease(ctx context.Context, id string) (NetworkLease, error) {
	if !importIDPattern.MatchString(id) {
		return NetworkLease{}, ErrMachineNotFound
	}
	var result NetworkLease
	err := c.networkOperation(ctx, "/v1/machines/"+id+"/network-lease", nil, &result, networkCapability)
	if err == nil && (result.MachineID != id || !importIDPattern.MatchString(result.ID) || result.Stage != "topology-ready" || result.TapIndex == 0 || result.UID == 0 || result.GID == 0) {
		return NetworkLease{}, errors.New("runtime returned an inconsistent network lease receipt")
	}
	return result, err
}

func (c *Client) NetworkServicePlan(ctx context.Context) (NetworkServicePlan, error) {
	var result NetworkServicePlan
	err := c.request(ctx, http.MethodGet, "/v1/network/services/plan", nil, &result)
	return result, err
}
func (c *Client) EnsureNetworkService(ctx context.Context) (NetworkService, error) {
	var result NetworkService
	err := c.networkOperation(ctx, "/v1/network/services", nil, &result, networkServicesCapability)
	if err == nil && (!importIDPattern.MatchString(result.NetworkID) || result.Stage != "ready" || !artifactDigestPattern.MatchString(result.ConfigSHA256) || result.Observation.ConfigSHA256 != result.ConfigSHA256 || result.Observation.PID == 0 || !importIDPattern.MatchString(result.Observation.InvocationID)) {
		return NetworkService{}, errors.New("runtime returned an inconsistent network service receipt")
	}
	return result, err
}

func (c *Client) NetworkFirewallPlan(ctx context.Context) (NetworkFirewallPlan, error) {
	var result NetworkFirewallPlan
	err := c.request(ctx, http.MethodGet, "/v1/network/firewall/plan", nil, &result)
	return result, err
}
func (c *Client) EnsureNetworkFirewall(ctx context.Context) (NetworkFirewall, error) {
	var result NetworkFirewall
	err := c.networkOperation(ctx, "/v1/network/firewall", nil, &result, networkFirewallCapability)
	if err == nil && (!importIDPattern.MatchString(result.NetworkID) || result.Stage != "ready" || !artifactDigestPattern.MatchString(result.DesiredSHA256) || result.ObservedSHA256 != result.DesiredSHA256) {
		return NetworkFirewall{}, errors.New("runtime returned an inconsistent firewall receipt")
	}
	return result, err
}

func (c *Client) NetworkResolverPlan(ctx context.Context) (NetworkResolverPlan, error) {
	var result NetworkResolverPlan
	err := c.request(ctx, http.MethodGet, "/v1/network/resolver/plan", nil, &result)
	return result, err
}
func (c *Client) EnsureNetworkResolver(ctx context.Context) (NetworkResolver, error) {
	var result NetworkResolver
	err := c.networkOperation(ctx, "/v1/network/resolver", nil, &result, networkResolverCapability)
	if err == nil && (!importIDPattern.MatchString(result.Plan.NetworkID) || result.Stage != "ready" || result.Observation.DNSGeneration != result.Plan.DNSGeneration || result.Plan.Domain != forgeDNSDomain) {
		return NetworkResolver{}, errors.New("runtime returned an inconsistent host DNS receipt")
	}
	return result, err
}
