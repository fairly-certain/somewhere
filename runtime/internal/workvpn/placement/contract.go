package placement

import (
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// GatewayContract combines the infrastructure, the VPN state and health for apps.
func GatewayContract(status Status) (contract.GatewayStatus, error) {
	out := contract.GatewayStatus{ContractVersion: contract.ContractVersionV9, Infrastructure: status.Infrastructure, Health: workvpn.HealthContract(status.Health)}
	if status.VPN != nil {
		converted, err := workvpn.VPNStatusContract(*status.VPN)
		if err != nil {
			return out, err
		}
		out.VPN, out.VPNReachable = &converted, true
	}
	return out, nil
}

// PlacementContract describes where the gateway runs. A status adds the VPN state and the
// gateway's health as it answered, and for a native gateway whether it answers at all;
// without one only the placement is sent.
func PlacementContract(name Name, status *Status) (contract.VPNPlacement, error) {
	out := contract.VPNPlacement{ContractVersion: contract.ContractVersionV9, Placement: contract.VPNPlacementPlacement(name)}
	if status == nil {
		return out, nil
	}
	if name == Native {
		running := status.VPN != nil
		out.GatewayRunning = &running
	}
	out.Health = workvpn.HealthContract(status.Health)
	if status.VPN != nil {
		converted, err := workvpn.VPNStatusContract(*status.VPN)
		if err != nil {
			return out, err
		}
		out.VPN = &converted
	}
	return out, nil
}
