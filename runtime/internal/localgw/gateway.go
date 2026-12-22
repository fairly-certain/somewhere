package localgw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	gwNICID         tcpip.NICID = 1
	gwChannelDepth  int         = 1024
	gwMaxInFlight   int         = 512
	gwTCPReceiveWnd int         = 0 // gVisor default receive window (autotuning)
	tunWriteOffset  int         = tun.ReadPacketSpacing
	tcpDialTimeout              = 5 * time.Second
)

// GatewayStats reports packet and forwarder counters for localgw.Gateway.
type GatewayStats struct {
	InboundAccepted     uint64
	DroppedSourceIP     uint64
	DroppedNonIPv4      uint64
	DroppedMalformed    uint64
	DroppedForwarderSrc uint64
	OutboundPackets     uint64
	TCPAccepted         uint64
	TCPRejectedRST      uint64
	TCPStaleRejected    uint64
	TCPDialErrors       uint64
	TCPDNSSessions      uint64
	UDPDNSQueries       uint64
	UDPForwarded        uint64
	UDPRejected         uint64
	UDPStaleRejected    uint64
	UDPDialErrors       uint64
	ICMPEchoReplies     uint64
	ICMPEchoDropped     uint64
	QUICDropped         uint64
	DNS                 DNSStats
}

type profileGenProvider interface {
	ProfileGen(profileID string) uint64
}

type resolvedDest struct {
	ownerProfile string
	policyGen    uint64
	dialHost     string
	targetHost   string
	isCIDR       bool
	cidrRoute    CIDRRoute
}

type udpSession struct {
	dstIP     netip.Addr
	dest      resolvedDest
	cancel    context.CancelFunc
	staleOnce *sync.Once
}

// Gateway owns the gVisor userspace stack, AddressBook, DNSHandler, and strict
// source-IP admission gate.
type Gateway struct {
	cfg     Config
	router  LocalRouter
	book    *AddressBook
	dns     *DNSHandler
	stack   *stack.Stack
	ep      *channel.Endpoint
	hostIP4 tcpip.Address
	dnsIP4  tcpip.Address

	cidrMu     sync.RWMutex
	cidrRoutes []CIDRRoute

	udpSessMu   sync.Mutex
	udpSess     map[*udpSession]struct{}
	udpInFlight atomic.Int64

	inboundAccepted     atomic.Uint64
	droppedSourceIP     atomic.Uint64
	droppedNonIPv4      atomic.Uint64
	droppedMalformed    atomic.Uint64
	droppedForwarderSrc atomic.Uint64
	outboundPackets     atomic.Uint64
	tcpAccepted         atomic.Uint64
	tcpRejectedRST      atomic.Uint64
	tcpStaleRejected    atomic.Uint64
	tcpDialErrors       atomic.Uint64
	tcpDNSSessions      atomic.Uint64
	udpDNSQueries       atomic.Uint64
	udpForwarded        atomic.Uint64
	udpRejected         atomic.Uint64
	udpStaleRejected    atomic.Uint64
	udpDialErrors       atomic.Uint64
	icmpEchoReplies     atomic.Uint64
	icmpEchoDropped     atomic.Uint64
	quicDropped         atomic.Uint64

	baseCtx   context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
}

// NewGateway constructs a Gateway enforcing slice-63 source-IP locking and
// dial-before-accept TCP forwarding with a fresh AddressBook.
func NewGateway(cfg Config, router LocalRouter, direct DirectResolver) (*Gateway, error) {
	return NewGatewayWithBook(cfg, router, direct, nil)
}

// NewGatewayWithBook constructs a Gateway reusing book when non-nil so cooldown
// protection survives gateway teardown/recreate cycles.
func NewGatewayWithBook(cfg Config, router LocalRouter, direct DirectResolver, book *AddressBook) (*Gateway, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
		},
	})
	ep := channel.New(gwChannelDepth, uint32(cfg.MTU), "") // #nosec G115 -- MTU validated in [576, 65535]
	if tcpipErr := s.CreateNIC(gwNICID, ep); tcpipErr != nil {
		s.Destroy()
		return nil, fmt.Errorf("create gvisor nic: %s", tcpipErr)
	}
	// Accept packets destined for dnsIP and any allocated synthetic IP while
	// replying with the original destination IP as source.
	if tcpipErr := s.SetPromiscuousMode(gwNICID, true); tcpipErr != nil {
		s.Destroy()
		return nil, fmt.Errorf("enable promiscuous mode: %s", tcpipErr)
	}
	if tcpipErr := s.SetSpoofing(gwNICID, true); tcpipErr != nil {
		s.Destroy()
		return nil, fmt.Errorf("enable spoofing: %s", tcpipErr)
	}
	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         gwNICID,
		},
	})

	if book == nil {
		book = NewAddressBook()
	}
	dns := NewDNSHandler(router, book, cfg.DNSTTL, cfg.DirectDNSTTL, direct)
	baseCtx, cancel := context.WithCancel(context.Background())

	g := &Gateway{
		cfg:     cfg,
		router:  router,
		book:    book,
		dns:     dns,
		stack:   s,
		ep:      ep,
		hostIP4: tcpip.AddrFrom4(cfg.HostIP.As4()),
		dnsIP4:  tcpip.AddrFrom4(cfg.DNSIP.As4()),
		udpSess: make(map[*udpSession]struct{}),
		baseCtx: baseCtx,
		cancel:  cancel,
	}

	tcpFwd := tcp.NewForwarder(s, gwTCPReceiveWnd, gwMaxInFlight, g.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, g.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return g, nil
}

// AddressBook returns the gateway's synthetic AddressBook.
func (g *Gateway) AddressBook() *AddressBook { return g.book }

// DNS returns the gateway's DNSHandler.
func (g *Gateway) DNS() *DNSHandler { return g.dns }

// Close shuts down the gVisor endpoint and stack idempotently.
func (g *Gateway) Close() error {
	g.closeOnce.Do(func() {
		g.cancel()
		g.ep.Close()
		g.stack.Destroy()
	})
	return nil
}

// Stats returns a snapshot of gateway packet and forwarder counters.
func (g *Gateway) Stats() GatewayStats {
	return GatewayStats{
		InboundAccepted:     g.inboundAccepted.Load(),
		DroppedSourceIP:     g.droppedSourceIP.Load(),
		DroppedNonIPv4:      g.droppedNonIPv4.Load(),
		DroppedMalformed:    g.droppedMalformed.Load(),
		DroppedForwarderSrc: g.droppedForwarderSrc.Load(),
		OutboundPackets:     g.outboundPackets.Load(),
		TCPAccepted:         g.tcpAccepted.Load(),
		TCPRejectedRST:      g.tcpRejectedRST.Load(),
		TCPStaleRejected:    g.tcpStaleRejected.Load(),
		TCPDialErrors:       g.tcpDialErrors.Load(),
		TCPDNSSessions:      g.tcpDNSSessions.Load(),
		UDPDNSQueries:       g.udpDNSQueries.Load(),
		UDPForwarded:        g.udpForwarded.Load(),
		UDPRejected:         g.udpRejected.Load(),
		UDPStaleRejected:    g.udpStaleRejected.Load(),
		UDPDialErrors:       g.udpDialErrors.Load(),
		ICMPEchoReplies:     g.icmpEchoReplies.Load(),
		ICMPEchoDropped:     g.icmpEchoDropped.Load(),
		QUICDropped:         g.quicDropped.Load(),
		DNS:                 g.dns.Stats(),
	}
}

// InjectInbound validates the IPv4 header and enforces the strict Layer 1
// source-IP admission gate (src == HostIP) before handing the packet to gVisor.
func (g *Gateway) InjectInbound(raw []byte) bool {
	if len(raw) == 0 {
		g.droppedMalformed.Add(1)
		return false
	}
	if raw[0]>>4 != 4 {
		g.droppedNonIPv4.Add(1)
		return false
	}
	if len(raw) < header.IPv4MinimumSize {
		g.droppedMalformed.Add(1)
		return false
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < header.IPv4MinimumSize || len(raw) < ihl {
		g.droppedMalformed.Add(1)
		return false
	}
	src := netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]})
	if src != g.cfg.HostIP {
		g.droppedSourceIP.Add(1)
		return false
	}
	if raw[9] == uint8(header.ICMPv4ProtocolNumber) && g.handleICMPInbound(raw, ihl) {
		return true
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	g.ep.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	g.inboundAccepted.Add(1)
	return true
}

// ReadOutbound blocks until gVisor emits a packet or ctx is cancelled.
func (g *Gateway) ReadOutbound(ctx context.Context) ([]byte, bool) {
	pkt := g.ep.ReadContext(ctx)
	if pkt == nil {
		return nil, false
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	raw := append([]byte(nil), view.AsSlice()...)
	g.outboundPackets.Add(1)
	return raw, true
}

// PumpTUN bridges a wireguard-go tun.Device with the gVisor gateway until ctx
// is cancelled or the device returns a fatal error.
func (g *Gateway) PumpTUN(ctx context.Context, dev tun.Device) error {
	batchSize := dev.BatchSize()
	if batchSize < 1 {
		batchSize = 1
	}
	pumpCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	// Inbound: OS TUN -> Source-IP Gate -> gVisor
	go func() {
		defer func() {
			cancel()
			wg.Done()
		}()
		slabSize := 65536 + batchSize*tun.ReadPacketSpacing + 2*tun.ReadPacketSpacing
		slab := make([]byte, slabSize)
		packets := make([]tun.ReadPacket, batchSize)
		for {
			n, err := dev.Read(slab, packets)
			for i := range n {
				p := packets[i]
				if p.Size <= 0 || p.Offset < 0 || p.Offset+p.Size > len(slab) {
					continue
				}
				g.InjectInbound(slab[p.Offset : p.Offset+p.Size])
			}
			if err != nil {
				if pumpCtx.Err() != nil || errors.Is(err, os.ErrClosed) {
					errCh <- nil
					return
				}
				errCh <- fmt.Errorf("tun read: %w", err)
				return
			}
		}
	}()

	// Outbound: gVisor -> OS TUN (reserving tun.ReadPacketSpacing headroom for
	// Darwin's 4-byte PI header and Linux's 10-byte virtio_net_hdr).
	go func() {
		defer func() {
			cancel()
			wg.Done()
		}()
		buf := make([]byte, tunWriteOffset+65536)
		for {
			pkt := g.ep.ReadContext(pumpCtx)
			if pkt == nil {
				errCh <- nil
				return
			}
			view := pkt.ToView()
			raw := view.AsSlice()
			needed := tunWriteOffset + len(raw)
			if needed > len(buf) {
				buf = make([]byte, needed)
			}
			copy(buf[tunWriteOffset:], raw)
			n := len(raw)
			view.Release()
			pkt.DecRef()
			g.outboundPackets.Add(1)

			if _, err := dev.Write([][]byte{buf[:tunWriteOffset+n]}, tunWriteOffset); err != nil {
				if pumpCtx.Err() != nil || errors.Is(err, os.ErrClosed) {
					errCh <- nil
					return
				}
				errCh <- fmt.Errorf("tun write: %w", err)
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		cancel()
		_ = dev.Close()
		wg.Wait()
		return nil
	case err := <-errCh:
		cancel()
		_ = dev.Close()
		wg.Wait()
		return err
	}
}

func (g *Gateway) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()

	// Defense-in-depth: verify source IP again at the transport forwarder layer.
	if id.RemoteAddress != g.hostIP4 {
		g.droppedForwarderSrc.Add(1)
		r.Complete(false)
		return
	}

	if id.LocalAddress == g.dnsIP4 && id.LocalPort == 53 {
		g.handleTCPDNS(r)
		return
	}

	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || !dstIP.Is4() || g.router == nil {
		g.tcpRejectedRST.Add(1)
		r.Complete(true)
		return
	}

	dest, stale, matched := g.resolveDestinationInfo(dstIP)
	if !matched {
		if stale {
			g.tcpStaleRejected.Add(1)
		}
		g.tcpRejectedRST.Add(1)
		r.Complete(true)
		return
	}

	targetAddr := net.JoinHostPort(dest.targetHost, strconv.Itoa(int(id.LocalPort)))

	// Dial-before-accept: connect upstream BEFORE creating the gVisor TCP endpoint
	// so unreachable backends emit an immediate TCP RST.
	dialCtx, cancel := context.WithTimeout(g.baseCtx, tcpDialTimeout)
	backend, err := g.router.DialHostViaLocked(dialCtx, dest.ownerProfile, dest.policyGen, dest.dialHost, "tcp", targetAddr)
	cancel()
	if err != nil {
		g.tcpDialErrors.Add(1)
		g.tcpRejectedRST.Add(1)
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		_ = backend.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)

	ep.SocketOptions().SetDelayOption(false) // disable Nagle for low latency
	client := gonet.NewTCPConn(&wq, ep)
	g.tcpAccepted.Add(1)

	relay(client, backend)
}

func (g *Gateway) handleTCPDNS(r *tcp.ForwarderRequest) {
	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	g.tcpDNSSessions.Add(1)

	conn := gonet.NewTCPConn(&wq, ep)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	for {
		req, err := readDNSMessageTCP(conn)
		if err != nil {
			return
		}
		resp, err := g.dns.HandleQuery(g.baseCtx, req)
		if err != nil {
			return
		}
		if err := writeDNSMessageTCP(conn, resp); err != nil {
			return
		}
	}
}

func (g *Gateway) isCIDRRouteLive(dstIP netip.Addr, route CIDRRoute) bool {
	if g.router == nil {
		return false
	}
	cur, ok := g.LookupCIDR(dstIP)
	if !ok || cur.ProfileID != route.ProfileID || cur.PolicyGen != route.PolicyGen {
		return false
	}
	if checker, ok := g.router.(profileGenProvider); ok {
		if checker.ProfileGen(route.ProfileID) != route.PolicyGen {
			return false
		}
	}
	return true
}

func (g *Gateway) isResolvedDestLive(dstIP netip.Addr, dest resolvedDest) bool {
	if g.router == nil {
		return false
	}
	if dest.isCIDR {
		return g.isCIDRRouteLive(dstIP, dest.cidrRoute)
	}
	entry, found := g.book.Lookup(dstIP)
	if !found || entry.Hostname != dest.dialHost || entry.OwnerProfileID != dest.ownerProfile || entry.PolicyGen != dest.policyGen {
		return false
	}
	if g.dns != nil && g.dns.isDirectDomain(entry.Hostname) {
		return false
	}
	curProfile, curGen, err := g.router.RouteLocked(entry.Hostname)
	return err == nil && curProfile == dest.ownerProfile && curGen == dest.policyGen
}

func (g *Gateway) resolveDestinationInfo(dstIP netip.Addr) (dest resolvedDest, stale, matched bool) {
	if entry, found := g.book.Lookup(dstIP); found {
		if g.dns != nil && g.dns.isDirectDomain(entry.Hostname) {
			g.book.Delete(dstIP)
			return resolvedDest{}, true, false
		}
		curProfile, curGen, err := g.router.RouteLocked(entry.Hostname)
		if err != nil {
			// Its VPN is down. Refuse the connection and keep the address for its return.
			return resolvedDest{}, true, false
		}
		if curProfile != entry.OwnerProfileID {
			g.book.Delete(dstIP)
			return resolvedDest{}, true, false
		}
		if curGen != entry.PolicyGen {
			g.book.Rebind(dstIP, curProfile, curGen)
			entry.PolicyGen, entry.ResolvedIPs = curGen, nil
		}
		target := entry.Hostname
		if len(entry.ResolvedIPs) > 0 {
			target = entry.ResolvedIPs[0].String()
		}
		return resolvedDest{
			ownerProfile: entry.OwnerProfileID,
			policyGen:    entry.PolicyGen,
			dialHost:     entry.Hostname,
			targetHost:   target,
		}, false, true
	}
	if route, ok := g.LookupCIDR(dstIP); ok {
		if !g.isCIDRRouteLive(dstIP, route) {
			return resolvedDest{}, true, false
		}
		ipStr := dstIP.String()
		return resolvedDest{
			ownerProfile: route.ProfileID,
			policyGen:    route.PolicyGen,
			dialHost:     ipStr,
			targetHost:   ipStr,
			isCIDR:       true,
			cidrRoute:    route,
		}, false, true
	}
	return resolvedDest{}, false, false
}

func (g *Gateway) handleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()

	// Defense-in-depth source-IP check.
	if id.RemoteAddress != g.hostIP4 {
		g.droppedForwarderSrc.Add(1)
		return true // silently drop without ICMP leak
	}

	// Reject QUIC/HTTP3 UDP 443 to synthetic IPs so clients fall back cleanly to TCP.
	if id.LocalAddress != g.dnsIP4 && id.LocalPort == 443 {
		g.quicDropped.Add(1)
		return false // gVisor emits ICMP port unreachable
	}

	if id.LocalAddress != g.dnsIP4 || id.LocalPort != 53 {
		return g.handleUDPForward(r)
	}

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		return false
	}
	conn := gonet.NewUDPConn(&wq, ep)
	const (
		maxUDPDNSDatagrams = 16
		udpDNSIdleTimeout  = 2 * time.Second
	)
	go func() {
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		for range maxUDPDNSDatagrams {
			_ = conn.SetDeadline(time.Now().Add(udpDNSIdleTimeout))
			n, err := conn.Read(buf)
			if err != nil || n == 0 {
				return
			}
			g.udpDNSQueries.Add(1)
			resp, err := g.dns.HandleQuery(g.baseCtx, buf[:n])
			if err != nil {
				continue
			}
			if _, err := conn.Write(resp); err != nil {
				return
			}
		}
	}()
	return true
}

func relay(a, b net.Conn) {
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()

	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(dst, src, buf)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}
