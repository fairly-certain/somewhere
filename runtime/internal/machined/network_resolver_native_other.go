//go:build !linux

package machined

import (
	"context"
	"errors"
)

type unavailableNetworkResolver struct{}

func nativeNetworkResolver() networkResolverHost { return unavailableNetworkResolver{} }
func (unavailableNetworkResolver) Ensure(context.Context, NetworkResolverPlan, NetworkTopology, []NetworkLease) (NetworkResolverObservation, error) {
	return NetworkResolverObservation{}, errors.New("host DNS routing requires Linux")
}
func (unavailableNetworkResolver) Inspect(context.Context, NetworkResolverPlan, NetworkTopology, []NetworkLease) (NetworkResolverObservation, error) {
	return NetworkResolverObservation{}, errors.New("host DNS routing requires Linux")
}
