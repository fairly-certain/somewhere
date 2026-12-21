//go:build darwin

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
	out, err := exec.CommandContext(runCtx, "netstat", "-rn", "-f", "inet").Output() //nolint:forbidigo // localgw is a standalone package without CLI runner; read-only route preflight
	if err != nil {
		// Fail open on preflight read error so transient netstat issues do not block connect.
		return nil
	}
	return findConflictingRoute(supernet, ignoreIface, parseDarwinNetstatRoutes(string(out)))
}
