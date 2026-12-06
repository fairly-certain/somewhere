//go:build !darwin && !linux

package netenv

import (
	"errors"
	"net"
	"syscall"
)

func bindInterface(_, _ string, _ syscall.RawConn, _ *net.Interface) error {
	return errors.New("the native gateway cannot bind to the work tunnel on this platform")
}
