//go:build !linux

package machined

import (
	"context"
	"errors"
)

type unavailableNetworkServices struct{}

func nativeNetworkServices(string) networkServicesHost { return unavailableNetworkServices{} }
func (unavailableNetworkServices) Ensure(context.Context, NetworkServicePlan) (NetworkServiceObservation, error) {
	return NetworkServiceObservation{}, errors.New("native DHCP/DNS requires Linux")
}

func (unavailableNetworkServices) Inspect(context.Context, NetworkServicePlan) (NetworkServiceObservation, error) {
	return NetworkServiceObservation{}, errors.New("native DHCP/DNS requires Linux")
}
