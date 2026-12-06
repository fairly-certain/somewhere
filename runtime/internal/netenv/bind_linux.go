package netenv

import (
	"net"
	"syscall"
)

// bindInterface ties the socket to the interface with SO_BINDTODEVICE.
func bindInterface(_, _ string, raw syscall.RawConn, iface *net.Interface) error {
	var err error
	if controlErr := raw.Control(func(fd uintptr) {
		err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface.Name)
	}); controlErr != nil {
		return controlErr
	}
	return err
}
