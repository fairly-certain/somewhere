package multivpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"

	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	netstackNICID     tcpip.NICID = 1
	netstackQueueSize int         = 256
)

// UserspaceNet is an isolated in-memory gVisor TCP/IP stack bridged to a
// wireguard-go tun.Device. Each instance has its own routing table and IP
// addresses, so unlimited VPNs with overlapping CIDRs coexist safely.
type UserspaceNet struct {
	ep         *channel.Endpoint
	stack      *stack.Stack
	events     chan tun.Event
	dnsServers []netip.Addr
	mtu        int
	closeOnce  sync.Once
	cancel     context.CancelFunc
	readCtx    context.Context
}

// NewUserspaceNet creates a gVisor TCP/IP stack + wireguard-go tun.Device for localAddresses.
func NewUserspaceNet(localAddresses, dnsServers []netip.Addr, mtu int) (*UserspaceNet, error) {
	if mtu <= 0 {
		mtu = defaultWireGuardMTU
	}
	if mtu > 65535 {
		mtu = 65535
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})
	ep := channel.New(netstackQueueSize, uint32(mtu), "")
	if tcpipErr := s.CreateNIC(netstackNICID, ep); tcpipErr != nil {
		s.Destroy()
		return nil, fmt.Errorf("create gvisor nic: %s", tcpipErr)
	}
	var hasV4, hasV6 bool
	for _, addr := range localAddresses {
		var proto tcpip.NetworkProtocolNumber
		var tAddr tcpip.Address
		if addr.Is4() {
			hasV4 = true
			proto = ipv4.ProtocolNumber
			a4 := addr.As4()
			tAddr = tcpip.AddrFrom4(a4)
		} else {
			hasV6 = true
			proto = ipv6.ProtocolNumber
			a16 := addr.As16()
			tAddr = tcpip.AddrFrom16(a16)
		}
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          proto,
			AddressWithPrefix: tAddr.WithPrefix(),
		}
		if tcpipErr := s.AddProtocolAddress(netstackNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
			s.Destroy()
			return nil, fmt.Errorf("add local address %s: %s", addr, tcpipErr)
		}
	}
	var routes []tcpip.Route
	if hasV4 {
		routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: netstackNICID})
	}
	if hasV6 {
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: netstackNICID})
	}
	s.SetRouteTable(routes)

	readCtx, cancel := context.WithCancel(context.Background())
	events := make(chan tun.Event, 4)
	events <- tun.EventUp
	return &UserspaceNet{
		ep:         ep,
		stack:      s,
		events:     events,
		dnsServers: append([]netip.Addr(nil), dnsServers...),
		mtu:        mtu,
		cancel:     cancel,
		readCtx:    readCtx,
	}, nil
}

// File returns nil because UserspaceNet is purely in-memory.
func (u *UserspaceNet) File() *os.File { return nil }

// MTU reports the configured MTU.
func (u *UserspaceNet) MTU() (int, error) { return u.mtu, nil }

// Name reports a synthetic interface name for wireguard-go logging.
func (u *UserspaceNet) Name() (string, error) { return "forge-netstack", nil }

// Events delivers the initial EventUp and closes on shutdown.
func (u *UserspaceNet) Events() <-chan tun.Event { return u.events }

// BatchSize returns 1 packet per read/write batch.
func (u *UserspaceNet) BatchSize() int { return 1 }

// Read pops one outbound IP packet from the gVisor stack for WireGuard to encrypt.
func (u *UserspaceNet) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	if len(packets) == 0 || len(slab) < 2*tun.ReadPacketSpacing {
		return 0, tun.ErrTooManySegments
	}
	pkt := u.ep.ReadContext(u.readCtx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	off := tun.ReadPacketSpacing
	payload := view.AsSlice()
	avail := len(slab) - 2*tun.ReadPacketSpacing
	if len(payload) > avail {
		return 0, tun.ErrTooManySegments
	}
	n := copy(slab[off:off+avail], payload)
	packets[0] = tun.ReadPacket{Offset: off, Size: n}
	return 1, nil
}

// Write injects decrypted inbound IP packets from WireGuard into the gVisor stack.
func (u *UserspaceNet) Write(bufs [][]byte, offset int) (int, error) {
	written := 0
	for _, buf := range bufs {
		packet := buf[offset:]
		if len(packet) == 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch packet[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(packet),
		})
		u.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
		written++
	}
	return written, nil
}

// Close tears down the gVisor stack and unblocks any pending Read.
func (u *UserspaceNet) Close() error {
	u.closeOnce.Do(func() {
		u.cancel()
		u.ep.Close()
		u.stack.Destroy()
		close(u.events)
	})
	return nil
}

// DialContext opens a TCP or UDP connection through this isolated gVisor stack.
func (u *UserspaceNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		addrs, lookupErr := u.LookupContextHost(ctx, host)
		if lookupErr != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("resolve %q inside userspace tunnel: %w", host, lookupErr)
		}
		addr, err = netip.ParseAddr(addrs[0])
		if err != nil {
			return nil, err
		}
	}
	fa, proto := toFullAddress(addr, uint16(port))
	switch network {
	case "tcp", "tcp4", "tcp6":
		return gonet.DialContextTCP(ctx, u.stack, fa, proto)
	case "udp", "udp4", "udp6":
		return gonet.DialUDP(u.stack, nil, &fa, proto)
	default:
		return nil, fmt.Errorf("unsupported network %q", network)
	}
}

// ListenTCPAddrPort opens a TCP listener inside this isolated gVisor stack.
func (u *UserspaceNet) ListenTCPAddrPort(ap netip.AddrPort) (*gonet.TCPListener, error) {
	fa, proto := toFullAddress(ap.Addr(), ap.Port())
	return gonet.ListenTCP(u.stack, fa, proto)
}

// LookupContextHost resolves host using the tunnel's configured DNS servers over the tunnel.
func (u *UserspaceNet) LookupContextHost(ctx context.Context, host string) ([]string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []string{addr.String()}, nil
	}
	if len(u.dnsServers) == 0 {
		return nil, errors.New("no DNS servers configured for userspace tunnel")
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return u.DialContext(dctx, network, net.JoinHostPort(u.dnsServers[0].String(), "53"))
		},
	}
	return resolver.LookupHost(ctx, host)
}

func toFullAddress(addr netip.Addr, port uint16) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	if addr.Is4() {
		a4 := addr.As4()
		return tcpip.FullAddress{
			NIC:  netstackNICID,
			Addr: tcpip.AddrFrom4(a4),
			Port: port,
		}, ipv4.ProtocolNumber
	}
	a16 := addr.As16()
	return tcpip.FullAddress{
		NIC:  netstackNICID,
		Addr: tcpip.AddrFrom16(a16),
		Port: port,
	}, ipv6.ProtocolNumber
}
