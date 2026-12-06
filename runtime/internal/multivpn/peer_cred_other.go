//go:build !darwin && !linux

package multivpn

import (
	"errors"
	"net"
)

func peerUIDFromConn(_ net.Conn) (int, error) {
	return -1, errors.New("peer credentials unsupported on this platform")
}
