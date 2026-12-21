//go:build !darwin && !linux

package localgw

import (
	"context"
	"fmt"
	"runtime"
)

const bindDirectDNSByInterface = false

func discoverPhysicalDNSServers(context.Context) ([]physicalDNSServer, error) {
	return nil, fmt.Errorf("physical DNS server discovery not supported on %s", runtime.GOOS)
}
