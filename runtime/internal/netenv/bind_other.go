//go:build !darwin && !linux

package netenv

import (
	"errors"
	"net"
	"syscall"
)

func bindInterface(syscall.RawConn, *net.Interface) error {
	return errors.New("the native gateway cannot bind to the work tunnel on this platform")
}
