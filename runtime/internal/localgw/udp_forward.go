package localgw

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	udpDialTimeout     = 5 * time.Second
	udpIdleTimeout     = 30 * time.Second
	udpMaxDatagramSize = 65535
)

// RevokeStaleUDPSessions immediately cancels and closes any active or dialing
// UDP forwarding session whose synthetic IP mapping, CIDR route, or owning
// profile generation is no longer live.
func (g *Gateway) RevokeStaleUDPSessions() {
	var stale []*udpSession
	g.udpSessMu.Lock()
	for sess := range g.udpSess {
		if !g.isResolvedDestLive(sess.dstIP, sess.dest) {
			delete(g.udpSess, sess)
			stale = append(stale, sess)
		}
	}
	g.udpSessMu.Unlock()

	for _, sess := range stale {
		if sess.staleOnce != nil {
			sess.staleOnce.Do(func() { g.udpStaleRejected.Add(1) })
		}
		sess.cancel()
	}
}

func (g *Gateway) registerUDPSession(sess *udpSession) {
	g.udpSessMu.Lock()
	if g.udpSess == nil {
		g.udpSess = make(map[*udpSession]struct{})
	}
	g.udpSess[sess] = struct{}{}
	g.udpSessMu.Unlock()
}

func (g *Gateway) unregisterUDPSession(sess *udpSession) {
	g.udpSessMu.Lock()
	delete(g.udpSess, sess)
	g.udpSessMu.Unlock()
}

func (g *Gateway) handleUDPForward(r *udp.ForwarderRequest) bool {
	id := r.ID()

	// Defense-in-depth source-IP lock.
	if id.RemoteAddress != g.hostIP4 {
		g.droppedForwarderSrc.Add(1)
		return true
	}

	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok || !dstIP.Is4() || g.router == nil {
		g.udpRejected.Add(1)
		return false
	}

	dest, stale, matched := g.resolveDestinationInfo(dstIP)
	if !matched {
		if stale {
			g.udpStaleRejected.Add(1)
		}
		g.udpRejected.Add(1)
		return false
	}

	if cur := g.udpInFlight.Add(1); cur > int64(gwMaxInFlight) {
		g.udpInFlight.Add(-1)
		g.udpRejected.Add(1)
		return false
	}

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		g.udpInFlight.Add(-1)
		g.udpRejected.Add(1)
		return false
	}

	client := gonet.NewUDPConn(&wq, ep)
	go g.runUDPForwardSession(client, dstIP, dest, id.RemotePort, id.LocalPort)
	return true
}

func (g *Gateway) runUDPForwardSession(client net.Conn, dstIP netip.Addr, dest resolvedDest, clientPort, dstPort uint16) {
	defer g.udpInFlight.Add(-1)

	var staleOnce sync.Once
	sessCtx, sessCancel := context.WithCancel(g.baseCtx)
	sess := &udpSession{
		dstIP:     dstIP,
		dest:      dest,
		cancel:    sessCancel,
		staleOnce: &staleOnce,
	}
	g.registerUDPSession(sess)
	defer func() {
		g.unregisterUDPSession(sess)
		sessCancel()
	}()

	targetAddr := net.JoinHostPort(dest.targetHost, strconv.Itoa(int(dstPort)))

	// Dial upstream asynchronously off the inbound TUN pump goroutine so a slow
	// or stalled dial never blocks DNS or other profiles' traffic.
	dialCtx, dialCancel := context.WithTimeout(sessCtx, udpDialTimeout)
	backend, err := g.router.DialHostViaLocked(dialCtx, dest.ownerProfile, dest.policyGen, dest.dialHost, "udp", targetAddr)
	dialCancel()
	if err != nil {
		_ = client.Close()
		if sessCtx.Err() != nil && g.baseCtx.Err() == nil {
			staleOnce.Do(func() { g.udpStaleRejected.Add(1) })
		}
		g.udpDialErrors.Add(1)
		g.udpRejected.Add(1)
		if g.baseCtx.Err() == nil {
			g.sendICMPPortUnreachable(dstIP, g.cfg.HostIP, clientPort, dstPort)
		}
		return
	}

	if sessCtx.Err() != nil || !g.isResolvedDestLive(dstIP, dest) {
		_ = client.Close()
		_ = backend.Close()
		if g.baseCtx.Err() == nil {
			staleOnce.Do(func() { g.udpStaleRejected.Add(1) })
		}
		g.udpRejected.Add(1)
		return
	}

	g.udpForwarded.Add(1)
	g.relayUDPChecked(sessCtx, client, backend, udpIdleTimeout, dstIP, dest, &staleOnce)
}

func (g *Gateway) relayUDPChecked(
	ctx context.Context,
	client, backend net.Conn,
	idleTimeout time.Duration,
	dstIP netip.Addr,
	dest resolvedDest,
	staleOnce *sync.Once,
) {
	if idleTimeout <= 0 {
		idleTimeout = udpIdleTimeout
	}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = client.Close()
			_ = backend.Close()
		})
	}

	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn) {
		defer func() {
			closeBoth()
			wg.Done()
		}()
		buf := make([]byte, udpMaxDatagramSize)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			n, err := src.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					if ctx.Err() == nil && time.Since(time.Unix(0, lastActive.Load())) < idleTimeout {
						continue
					}
				}
				if ctx.Err() != nil && g.baseCtx.Err() == nil {
					staleOnce.Do(func() { g.udpStaleRejected.Add(1) })
				}
				return
			}
			// Re-verify live ownership on every datagram in both directions
			// (including valid zero-length UDP datagrams where n == 0 && err == nil).
			if !g.isResolvedDestLive(dstIP, dest) {
				staleOnce.Do(func() { g.udpStaleRejected.Add(1) })
				return
			}
			lastActive.Store(time.Now().UnixNano())
			_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return
			}
		}
	}

	go copyDir(backend, client)
	go copyDir(client, backend)
	wg.Wait()
}

func (g *Gateway) sendICMPPortUnreachable(srcIP, dstIP netip.Addr, clientPort, dstPort uint16) {
	const (
		embeddedIPv4Len = header.IPv4MinimumSize
		embeddedUDPLen  = header.UDPMinimumSize
		icmpPayloadLen  = header.ICMPv4MinimumSize + embeddedIPv4Len + embeddedUDPLen
		totalLen        = header.IPv4MinimumSize + icmpPayloadLen
	)
	raw := make([]byte, totalLen)
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(srcIP.As4()),
		DstAddr:     tcpip.AddrFrom4(dstIP.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	icmpOut := header.ICMPv4(raw[header.IPv4MinimumSize:])
	icmpOut.SetType(header.ICMPv4DstUnreachable)
	icmpOut.SetCode(header.ICMPv4PortUnreachable)

	embIP := header.IPv4(raw[header.IPv4MinimumSize+header.ICMPv4MinimumSize:])
	embIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(embeddedIPv4Len + embeddedUDPLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(dstIP.As4()),
		DstAddr:     tcpip.AddrFrom4(srcIP.As4()),
	})
	embIP.SetChecksum(^embIP.CalculateChecksum())

	embUDP := raw[header.IPv4MinimumSize+header.ICMPv4MinimumSize+embeddedIPv4Len:]
	binary.BigEndian.PutUint16(embUDP[0:2], clientPort)
	binary.BigEndian.PutUint16(embUDP[2:4], dstPort)
	binary.BigEndian.PutUint16(embUDP[4:6], embeddedUDPLen)

	icmpOut.SetChecksum(0)
	icmpOut.SetChecksum(header.ICMPv4Checksum(icmpOut, 0))

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	_, _ = g.ep.WritePackets(pkts)
	pkt.DecRef()
}
