//go:build !darwin && !linux

package localgw

import (
	"context"
	"net/netip"
)

func checkRouteConflict(context.Context, netip.Prefix, string) error {
	return nil
}
