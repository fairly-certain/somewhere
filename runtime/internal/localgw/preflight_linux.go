//go:build linux

package localgw

import (
	"context"
	"net/netip"
	"os/exec"
	"time"
)

func checkRouteConflict(ctx context.Context, supernet netip.Prefix, ignoreIface string) error {
	runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "ip", "route", "show", "table", "all").Output() //nolint:forbidigo // localgw is a standalone package without CLI runner; read-only route preflight
	if err != nil {
		// Fail open on preflight read error so transient ip issues do not block connect.
		return nil
	}
	return findConflictingRoute(supernet, ignoreIface, parseLinuxIPRoutes(string(out)))
}
