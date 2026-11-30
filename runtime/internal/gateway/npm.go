package gateway

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
)

// NPMRouting returns only Forge's public generated routing file. Provisioning
// renders this same template. It never accepts arbitrary npm configuration.
func NPMRouting(mode, proxy string) ([]byte, error) {
	if mode == ModeDirect && proxy == "" {
		return []byte{}, nil
	}
	host, port, err := net.SplitHostPort(proxy)
	address, addressErr := netip.ParseAddr(host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if mode != ModeForward || err != nil || addressErr != nil || !address.Is4() || !address.IsGlobalUnicast() || portErr != nil || number == 0 || strconv.FormatUint(number, 10) != port {
		return nil, errors.New("invalid public npm gateway route")
	}
	template, err := assets.ProvisionBundle.ReadFile("provision/guest/npm-routing.conf.in")
	if err != nil {
		return nil, err
	}
	return []byte(strings.ReplaceAll(string(template), "@SOMEWHERE_SOCKS_PROXY@", proxy)), nil
}
