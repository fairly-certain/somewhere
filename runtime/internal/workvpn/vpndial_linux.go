package workvpn

import (
	"syscall"
)

// vpnControl binds a socket to the VPN interface and marks it for the firewall.
// Without the interface the bind fails, so the socket never falls back to the public route.
func vpnControl(_, _ string, raw syscall.RawConn) error {
	var err error
	if controlErr := raw.Control(func(fd uintptr) {
		if err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, Interface); err != nil {
			return
		}
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, ProxyMark)
	}); controlErr != nil {
		return controlErr
	}
	return err
}
