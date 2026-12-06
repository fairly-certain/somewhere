package netenv

import (
	"net"
	"syscall"
)

// darwinBindSockopt selects the XNU interface-binding socket level and option
// for IPv4 (IP_BOUND_IF) vs IPv6 (IPV6_BOUND_IF).
func darwinBindSockopt(network, address string) (level, opt int) {
	if isIPv6Socket(network, address) {
		return syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF
	}
	return syscall.IPPROTO_IP, syscall.IP_BOUND_IF
}

// bindInterface scopes the socket to the interface with IP_BOUND_IF (IPv4) or
// IPV6_BOUND_IF (IPv6). XNU then looks up routes only on that interface, so the
// socket cannot fall back to Wi-Fi.
func bindInterface(network, address string, raw syscall.RawConn, iface *net.Interface) error {
	level, opt := darwinBindSockopt(network, address)
	var err error
	if controlErr := raw.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), level, opt, iface.Index)
	}); controlErr != nil {
		return controlErr
	}
	return err
}
