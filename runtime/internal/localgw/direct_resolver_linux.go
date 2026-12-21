//go:build linux

package localgw

import (
	"context"
	"os"
	"os/exec"
)

const bindDirectDNSByInterface = false

func discoverPhysicalDNSServers(ctx context.Context) ([]physicalDNSServer, error) {
	var found []physicalDNSServer
	for _, path := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		raw, err := os.ReadFile(path) // #nosec G304 -- fixed OS resolv.conf paths
		if err != nil {
			continue
		}
		found = append(found, parseResolvConf(string(raw))...)
	}
	if len(found) == 0 {
		runCtx, cancel := context.WithTimeout(ctx, directDNSTimeout)
		defer cancel()
		out, err := exec.CommandContext(runCtx, "resolvectl", "dns").Output() //nolint:forbidigo // localgw discovers non-tunnel physical DNS servers without CLI runner
		if err == nil {
			found = append(found, parseResolvectlDNS(string(out))...)
		}
	}
	return dedupPhysicalServers(found), nil
}
