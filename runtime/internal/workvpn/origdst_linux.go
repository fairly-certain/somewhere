package workvpn

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// soOriginalDst is SO_ORIGINAL_DST from linux/netfilter_ipv4.h.
const soOriginalDst = 80

// OriginalDestination reads the address a redirected IPv4 connection was sent to.
func OriginalDestination(conn net.Conn) (netip.AddrPort, error) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errors.New("not a TCP connection")
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var result netip.AddrPort
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		// The kernel returns a sockaddr_in; IPv6Mreq is the usual 16-byte carrier for it.
		mreq, err := syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, soOriginalDst)
		if err != nil {
			sockErr = err
			return
		}
		data := mreq.Multiaddr
		port := binary.BigEndian.Uint16(data[2:4])
		result = netip.AddrPortFrom(netip.AddrFrom4([4]byte{data[4], data[5], data[6], data[7]}), port)
	}); err != nil {
		return netip.AddrPort{}, err
	}
	return result, sockErr
}
