package netenv

import (
	"net"
	"syscall"
)

// bindInterface scopes the socket to the interface with IP_BOUND_IF. XNU then
// looks up routes only on that interface, so the socket cannot fall back to Wi-Fi.
func bindInterface(raw syscall.RawConn, iface *net.Interface) error {
	var err error
	if controlErr := raw.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, iface.Index)
	}); controlErr != nil {
		return controlErr
	}
	return err
}
