//go:build !darwin && !linux

package helper

import (
	"errors"
	"net"
)

func peerUID(net.Conn) (int, error) { return -1, errors.New("peer checks need macOS or Linux") }
