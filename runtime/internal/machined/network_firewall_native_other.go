//go:build !linux

package machined

import (
	"context"
	"errors"
)

type unavailableNetworkFirewall struct{}

func nativeNetworkFirewall() networkFirewallHost { return unavailableNetworkFirewall{} }
func (unavailableNetworkFirewall) Ensure(context.Context, NetworkFirewallPlan, []NetworkFirewallPlan) (string, error) {
	return "", errors.New("native networking firewall requires Linux")
}

func (unavailableNetworkFirewall) Inspect(context.Context, NetworkFirewallPlan) (string, error) {
	return "", errors.New("native networking firewall requires Linux")
}
