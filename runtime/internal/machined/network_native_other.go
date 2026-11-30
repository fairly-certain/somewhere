//go:build !linux

package machined

import (
	"context"
	"errors"
)

type unavailableNetwork struct{}

func nativeNetworkHost() networkHost { return unavailableNetwork{} }
func (unavailableNetwork) Snapshot(context.Context) (networkSnapshot, error) {
	return networkSnapshot{}, errors.New("native network topology requires Linux")
}
func (unavailableNetwork) CreateBridge(context.Context, NetworkTopology, []NetworkLease) (uint32, error) {
	return 0, errors.New("native network topology requires Linux")
}
func (unavailableNetwork) ConfigureBridge(context.Context, NetworkTopology, []NetworkLease) error {
	return errors.New("native network topology requires Linux")
}
func (unavailableNetwork) InspectBridge(context.Context, NetworkTopology, []NetworkLease) error {
	return errors.New("native network topology requires Linux")
}
func (unavailableNetwork) CreateTap(context.Context, NetworkTopology, NetworkLease) (uint32, error) {
	return 0, errors.New("native network topology requires Linux")
}
func (unavailableNetwork) ConfigureTap(context.Context, NetworkTopology, NetworkLease) error {
	return errors.New("native network topology requires Linux")
}
func (unavailableNetwork) InspectTap(context.Context, NetworkTopology, NetworkLease) error {
	return errors.New("native network topology requires Linux")
}

func (unavailableNetwork) CreateCarrier(context.Context, NetworkTopology, []NetworkLease) (uint32, error) {
	return 0, errors.New("native network topology requires Linux")
}
func (unavailableNetwork) ConfigureCarrier(context.Context, NetworkTopology, []NetworkLease) error {
	return errors.New("native network topology requires Linux")
}

func (unavailableNetwork) RemoveTap(context.Context, NetworkTopology, NetworkLease) error {
	return errors.New("native network cleanup requires Linux")
}
func (unavailableNetwork) InspectTapAbsent(context.Context, NetworkLease) error {
	return errors.New("native network cleanup requires Linux")
}
