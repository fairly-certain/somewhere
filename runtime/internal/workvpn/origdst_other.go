//go:build !linux

package workvpn

import (
	"errors"
	"net"
	"net/netip"
)

// OriginalDestination needs Linux netfilter and is available only on the gateway.
func OriginalDestination(net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("original destinations are available only on the Linux gateway")
}
