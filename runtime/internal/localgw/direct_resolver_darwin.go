//go:build darwin

package localgw

import (
	"context"
	"fmt"
	"os/exec"
)

const bindDirectDNSByInterface = true

func discoverPhysicalDNSServers(ctx context.Context) ([]physicalDNSServer, error) {
	runCtx, cancel := context.WithTimeout(ctx, directDNSTimeout)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "/usr/sbin/scutil", "--dns").Output() //nolint:forbidigo // localgw discovers non-tunnel physical DNS servers without CLI runner
	if err != nil {
		return nil, fmt.Errorf("run scutil --dns: %w", err)
	}
	return parseScutilDNS(string(out)), nil
}
