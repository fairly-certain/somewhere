//go:build !darwin && !linux

package localgw

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
)

func attachOSDNS(context.Context, string, netip.Addr, []string) (DNSHandle, error) {
	return nil, fmt.Errorf("%w: OS Split-DNS attachment not supported on %s", ErrUnsupportedResolver, runtime.GOOS)
}
