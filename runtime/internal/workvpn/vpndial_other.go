//go:build !linux

package workvpn

import (
	"errors"
	"syscall"
)

func vpnControl(_, _ string, _ syscall.RawConn) error {
	return errors.New("the work VPN path is available only on the Linux gateway")
}
