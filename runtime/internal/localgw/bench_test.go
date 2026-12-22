package localgw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// hostPeer is a lightweight gVisor client stack representing the host OS side
// of the TUN link so tests and benchmarks can drive real TCP/UDP flows through
// Gateway without OS privileges or polling loops.
type hostPeer struct {
	stack  *stack.Stack
	ep     *channel.Endpoint
	gw     *Gateway
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newHostPeer(cfg Config, gw *Gateway) (*hostPeer, error) {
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
	ep := channel.New(gwChannelDepth, uint32(cfg.MTU), "") // #nosec G115 -- MTU validated
	if err := s.CreateNIC(1, ep); err != nil {
		s.Destroy()
		return nil, fmt.Errorf("create host peer nic: %s", err)
	}
	pa := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(cfg.HostIP.As4()),
			PrefixLen: 32,
		},
	}
	if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
		s.Destroy()
		return nil, fmt.Errorf("add host peer addr: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
	})

	ctx, cancel := context.WithCancel(context.Background())
	hp := &hostPeer{
		stack:  s,
		ep:     ep,
		gw:     gw,
		ctx:    ctx,
		cancel: cancel,
	}
	hp.wg.Add(2)
	// Host -> Gateway
	go func() {
		defer hp.wg.Done()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			raw := append([]byte(nil), view.AsSlice()...)
			view.Release()
			pkt.DecRef()
			gw.InjectInbound(raw)
		}
	}()
	// Gateway -> Host
	go func() {
		defer hp.wg.Done()
		for {
			raw, ok := gw.ReadOutbound(ctx)
			if !ok {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			})
			ep.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}()
	return hp, nil
}

func (hp *hostPeer) dialTCP(ctx context.Context, dst netip.Addr, port uint16) (*gonet.TCPConn, error) {
	return gonet.DialContextTCP(ctx, hp.stack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(dst.As4()),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func (hp *hostPeer) dialUDP(dst netip.Addr, port uint16) (*gonet.UDPConn, error) {
	return gonet.DialUDP(hp.stack, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(dst.As4()),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func (hp *hostPeer) close() {
	hp.cancel()
	hp.ep.Close()
	hp.stack.Destroy()
	hp.wg.Wait()
}

func buildIPv4ICMPEcho(src, dst netip.Addr, id, seq uint16, payload []byte) []byte {
	icmpLen := header.ICMPv4MinimumSize + len(payload)
	totalLen := header.IPv4MinimumSize + icmpLen
	buf := make([]byte, totalLen)
	ip := header.IPv4(buf)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen), // #nosec G115 -- test packet size
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpAddr(src),
		DstAddr:     tcpAddr(dst),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	icmpHdr := header.ICMPv4(buf[header.IPv4MinimumSize:])
	icmpHdr.SetType(header.ICMPv4Echo)
	icmpHdr.SetCode(0)
	icmpHdr.SetIdent(id)
	icmpHdr.SetSequence(seq)
	copy(icmpHdr[header.ICMPv4MinimumSize:], payload)
	icmpHdr.SetChecksum(0)
	icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
	return buf
}

func verifyICMPEchoReply(t *testing.T, raw []byte, wantSrc, wantDst netip.Addr, wantID, wantSeq uint16, wantPayload []byte) {
	t.Helper()
	if len(raw) < header.IPv4MinimumSize+header.ICMPv4MinimumSize {
		t.Fatalf("ICMP reply too short: %d", len(raw))
	}
	ip := header.IPv4(raw)
	if !ip.IsChecksumValid() {
		t.Fatalf("ICMP reply IPv4 checksum invalid")
	}
	if ip.TransportProtocol() != header.ICMPv4ProtocolNumber {
		t.Fatalf("ICMP reply proto = %d, want 1", ip.TransportProtocol())
	}
	if ip.TTL() != 64 {
		t.Fatalf("ICMP reply TTL = %d, want 64", ip.TTL())
	}
	gotSrc := netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]})
	gotDst := netip.AddrFrom4([4]byte{raw[16], raw[17], raw[18], raw[19]})
	if gotSrc != wantSrc || gotDst != wantDst {
		t.Fatalf("ICMP reply src/dst = %s -> %s, want %s -> %s", gotSrc, gotDst, wantSrc, wantDst)
	}
	ihl := int(ip.HeaderLength())
	icmpBytes := raw[ihl:int(ip.TotalLength())]
	if checksum.Checksum(icmpBytes, 0) != 0xffff {
		t.Fatalf("ICMP reply checksum invalid")
	}
	ih := header.ICMPv4(icmpBytes)
	if ih.Type() != header.ICMPv4EchoReply || ih.Code() != 0 {
		t.Fatalf("ICMP reply type/code = %d/%d, want 0/0", ih.Type(), ih.Code())
	}
	if ih.Ident() != wantID || ih.Sequence() != wantSeq {
		t.Fatalf("ICMP reply id/seq = %d/%d, want %d/%d", ih.Ident(), ih.Sequence(), wantID, wantSeq)
	}
	if !bytes.Equal(icmpBytes[header.ICMPv4MinimumSize:], wantPayload) {
		t.Fatalf("ICMP reply payload = %q, want %q", icmpBytes[header.ICMPv4MinimumSize:], wantPayload)
	}
}

func assertNoOutbound(t *testing.T, gw *Gateway, wait time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	if pkt, ok := gw.ReadOutbound(ctx); ok {
		t.Fatalf("expected no outbound packet, got len=%d proto=%d", len(pkt), pkt[9])
	}
}

type mockDualStackDNSConn struct {
	aRecords    []netip.Addr
	aaaaRecords []netip.Addr
	reply       []byte
	mu          sync.Mutex
}

func (m *mockDualStackDNSConn) Read(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.reply) == 0 {
		return 0, errors.New("no query written")
	}
	return copy(p, m.reply), nil
}

func (m *mockDualStackDNSConn) Write(p []byte) (int, error) {
	var parser dnsmessage.Parser
	hdr, err := parser.Start(p)
	if err != nil {
		return 0, err
	}
	q, err := parser.Question()
	if err != nil {
		return 0, err
	}
	b := newSuccessResponseBuilder(hdr, q)
	_ = b.StartAnswers()
	switch q.Type {
	case dnsmessage.TypeA:
		for _, a := range m.aRecords {
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			}, dnsmessage.AResource{A: a.As4()})
		}
	case dnsmessage.TypeAAAA:
		for _, a := range m.aaaaRecords {
			_ = b.AAAAResource(dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeAAAA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			}, dnsmessage.AAAAResource{AAAA: a.As16()})
		}
	default:
	}
	wire, err := b.Finish()
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	m.reply = wire
	m.mu.Unlock()
	return len(p), nil
}

func (m *mockDualStackDNSConn) Close() error                     { return nil }
func (m *mockDualStackDNSConn) LocalAddr() net.Addr              { return dummyAddr("10.0.0.1:0") }
func (m *mockDualStackDNSConn) RemoteAddr() net.Addr             { return dummyAddr("10.77.0.53:53") }
func (m *mockDualStackDNSConn) SetDeadline(time.Time) error      { return nil }
func (m *mockDualStackDNSConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockDualStackDNSConn) SetWriteDeadline(time.Time) error { return nil }

type fakeRouteTUNHandle struct {
	name       string
	mu         sync.Mutex
	history    [][]netip.Prefix
	forceFlags []bool
	closed     atomic.Bool
}

func (f *fakeRouteTUNHandle) Device() tun.Device { return nil }
func (f *fakeRouteTUNHandle) Name() string       { return f.name }
func (f *fakeRouteTUNHandle) UpdateRoutes(_ context.Context, prefixes []netip.Prefix, forceReapply bool) error {
	f.mu.Lock()
	f.history = append(f.history, append([]netip.Prefix(nil), prefixes...))
	f.forceFlags = append(f.forceFlags, forceReapply)
	f.mu.Unlock()
	return nil
}
func (f *fakeRouteTUNHandle) Close() error {
	f.closed.Store(true)
	return nil
}
func (f *fakeRouteTUNHandle) lastRoutes() []netip.Prefix {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.history) == 0 {
		return nil
	}
	return f.history[len(f.history)-1]
}
func (f *fakeRouteTUNHandle) lastForceReapply() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.forceFlags) == 0 {
		return false
	}
	return f.forceFlags[len(f.forceFlags)-1]
}

func TestLocalGWPhase4ProtocolAndScaleSuite(t *testing.T) {
	t.Parallel()

	t.Run("OverlappingCorporateSubnetsZeroCrosstalk", func(t *testing.T) {
		t.Parallel()
		cfg := DefaultConfig()
		rt := newFakeRouter()
		rt.setRoute("alpha.example", "corp-a", 1)
		rt.setRoute("beta.example", "corp-b", 1)

		rt.dialFn = func(_ context.Context, profileID string, gen uint64, _, network, addr string) (net.Conn, error) {
			if gen != 1 {
				return nil, fmt.Errorf("unexpected gen %d for %s", gen, profileID)
			}
			c1, c2 := net.Pipe()
			switch network {
			case "tcp":
				go func() {
					defer func() { _ = c2.Close() }()
					_, _ = fmt.Fprintf(c2, "tcp:%s:%s", profileID, addr)
				}()
			case "udp":
				go func() {
					defer func() { _ = c2.Close() }()
					buf := make([]byte, 1024)
					n, err := c2.Read(buf)
					if err != nil {
						return
					}
					_, _ = fmt.Fprintf(c2, "udp:%s:%s:%s", profileID, addr, string(buf[:n]))
				}()
			default:
				_ = c1.Close()
				_ = c2.Close()
				return nil, fmt.Errorf("unsupported network %s", network)
			}
			return c1, nil
		}

		gw, err := NewGateway(cfg, rt, nil)
		if err != nil {
			t.Fatalf("NewGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()

		sharedBackend := netip.MustParseAddr("10.10.1.5")
		synthA, err := gw.AddressBook().Allocate("svc.alpha.example", "corp-a", 1, sharedBackend)
		if err != nil {
			t.Fatalf("Allocate corp-a: %v", err)
		}
		synthB, err := gw.AddressBook().Allocate("svc.beta.example", "corp-b", 1, sharedBackend)
		if err != nil {
			t.Fatalf("Allocate corp-b: %v", err)
		}
		if synthA == synthB {
			t.Fatalf("expected distinct synthetic IPs for overlapping backend %s", sharedBackend)
		}

		// ICMP Echo Replies before starting hostPeer reader loop.
		gw.InjectInbound(buildIPv4ICMPEcho(cfg.HostIP, synthA, 11, 1, []byte("ping-a")))
		verifyICMPEchoReply(t, waitForOutbound(t, gw, 2*time.Second), synthA, cfg.HostIP, 11, 1, []byte("ping-a"))
		gw.InjectInbound(buildIPv4ICMPEcho(cfg.HostIP, synthB, 22, 2, []byte("ping-b")))
		verifyICMPEchoReply(t, waitForOutbound(t, gw, 2*time.Second), synthB, cfg.HostIP, 22, 2, []byte("ping-b"))

		hp, err := newHostPeer(cfg, gw)
		if err != nil {
			t.Fatalf("newHostPeer: %v", err)
		}
		defer hp.close()

		const workers = 16
		errCh := make(chan error, workers*2)
		var wg sync.WaitGroup
		for i := range workers {
			profile := "corp-a"
			synth := synthA
			if i%2 == 1 {
				profile = "corp-b"
				synth = synthB
			}
			wg.Add(2)
			go func(idx int, prof string, dst netip.Addr) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				conn, dErr := hp.dialTCP(ctx, dst, 8080)
				if dErr != nil {
					errCh <- fmt.Errorf("tcp %s[%d] dial: %w", prof, idx, dErr)
					return
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				body, rErr := io.ReadAll(conn)
				if rErr != nil {
					errCh <- fmt.Errorf("tcp %s[%d] read: %w", prof, idx, rErr)
					return
				}
				want := fmt.Sprintf("tcp:%s:10.10.1.5:8080", prof)
				if string(body) != want {
					errCh <- fmt.Errorf("tcp %s[%d] = %q, want %q", prof, idx, string(body), want)
				}
			}(i, profile, synth)

			go func(idx int, prof string, dst netip.Addr) {
				defer wg.Done()
				conn, dErr := hp.dialUDP(dst, 5000)
				if dErr != nil {
					errCh <- fmt.Errorf("udp %s[%d] dial: %w", prof, idx, dErr)
					return
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				payload := fmt.Sprintf("hello-%d", idx)
				if _, wErr := conn.Write([]byte(payload)); wErr != nil {
					errCh <- fmt.Errorf("udp %s[%d] write: %w", prof, idx, wErr)
					return
				}
				buf := make([]byte, 256)
				n, rErr := conn.Read(buf)
				if rErr != nil {
					errCh <- fmt.Errorf("udp %s[%d] read: %w", prof, idx, rErr)
					return
				}
				want := fmt.Sprintf("udp:%s:10.10.1.5:5000:%s", prof, payload)
				if string(buf[:n]) != want {
					errCh <- fmt.Errorf("udp %s[%d] = %q, want %q", prof, idx, string(buf[:n]), want)
				}
			}(i, profile, synth)
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			t.Error(e)
		}
		st := gw.Stats()
		if st.TCPAccepted < workers || st.UDPForwarded < workers || st.ICMPEchoReplies != 2 {
			t.Fatalf("unexpected stats: %+v", st)
		}
	})

	t.Run("AAAAOnlyCorporateHostBridging", func(t *testing.T) {
		t.Parallel()
		cfg := DefaultConfig()
		rt := newFakeRouter()
		rt.setRoute("corp.example", "corp-v6", 1)
		rt.setUpstreamDNS("corp-v6", netip.MustParseAddr("10.88.0.53"))

		wantV6 := netip.MustParseAddr("fd00:1234::42")
		var lastTCPAddr, lastUDPAddr atomic.Value
		rt.dialFn = func(_ context.Context, profileID string, gen uint64, host, network, address string) (net.Conn, error) {
			if host == "10.88.0.53" && network == "udp" && address == "10.88.0.53:53" {
				return &mockDualStackDNSConn{
					aRecords: nil, // AAAA-only host
					aaaaRecords: []netip.Addr{
						netip.MustParseAddr("::"),
						netip.MustParseAddr("::1"),
						netip.MustParseAddr("fe80::1"),
						netip.MustParseAddr("fd7a:115c:a1e0::1"),
						wantV6,
					},
				}, nil
			}
			if profileID != "corp-v6" || gen != 1 || host != "v6only.corp.example" {
				return nil, fmt.Errorf("unexpected dial %s/%d %s %s %s", profileID, gen, host, network, address)
			}
			c1, c2 := net.Pipe()
			switch network {
			case "tcp":
				lastTCPAddr.Store(address)
				go func() {
					defer func() { _ = c2.Close() }()
					_, _ = c2.Write([]byte("v6-tcp-ok"))
				}()
			case "udp":
				lastUDPAddr.Store(address)
				go func() {
					defer func() { _ = c2.Close() }()
					buf := make([]byte, 128)
					n, err := c2.Read(buf)
					if err != nil {
						return
					}
					_, _ = c2.Write(append([]byte("v6-udp:"), buf[:n]...))
				}()
			}
			return c1, nil
		}

		// Unit check address filtering for IPv4, IPv4-mapped IPv6, and IPv6.
		filtered := cloneTargetIPSlice([]netip.Addr{
			{},
			netip.MustParseAddr("0.0.0.0"),
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("::ffff:127.0.0.1"),
			netip.MustParseAddr("169.254.1.1"),
			netip.MustParseAddr("198.18.0.1"),
			netip.MustParseAddr("198.19.0.1"),
			netip.MustParseAddr("100.100.100.100"),
			netip.MustParseAddr("224.0.0.1"),
			netip.MustParseAddr("::"),
			netip.MustParseAddr("::1"),
			netip.MustParseAddr("fe80::1"),
			netip.MustParseAddr("ff02::1"),
			netip.MustParseAddr("fd7a:115c:a1e0::42"),
			netip.MustParseAddr("::ffff:10.10.1.5"),
			wantV6,
		})
		wantFiltered := []netip.Addr{netip.MustParseAddr("10.10.1.5"), wantV6}
		if !slices.Equal(filtered, wantFiltered) {
			t.Fatalf("cloneTargetIPSlice = %v, want %v", filtered, wantFiltered)
		}

		gw, err := NewGateway(cfg, rt, nil)
		if err != nil {
			t.Fatalf("NewGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()

		// Direct AAAA query remains empty NOERROR to prevent off-tunnel IPv6 leaks.
		directAAAA := mustQuery(t, gw.DNS(), "v6only.corp.example.", dnsmessage.TypeAAAA)
		if directAAAA.rcode != dnsmessage.RCodeSuccess || directAAAA.answerCount != 0 {
			t.Fatalf("direct AAAA resp = %+v, want empty NOERROR", directAAAA)
		}

		// A query triggers transparent upstream AAAA fallback and returns synthetic IPv4.
		aResp := mustQuery(t, gw.DNS(), "v6only.corp.example.", dnsmessage.TypeA)
		if aResp.rcode != dnsmessage.RCodeSuccess || len(aResp.aRecords) != 1 {
			t.Fatalf("AAAA fallback A resp = %+v, want 1 synthetic IPv4", aResp)
		}
		synthIP := aResp.aRecords[0]
		if !supernetPrefix.Contains(synthIP) || controlSlicePrefix.Contains(synthIP) {
			t.Fatalf("synthetic IP %s outside slices 0..62", synthIP)
		}
		if gw.DNS().Stats().AAAAFallbackHits != 1 {
			t.Fatalf("AAAAFallbackHits = %d, want 1", gw.DNS().Stats().AAAAFallbackHits)
		}
		entry, ok := gw.AddressBook().Lookup(synthIP)
		if !ok || !slices.Equal(entry.ResolvedIPs, []netip.Addr{wantV6}) {
			t.Fatalf("unexpected address book entry: ok=%v entry=%+v", ok, entry)
		}

		hp, err := newHostPeer(cfg, gw)
		if err != nil {
			t.Fatalf("newHostPeer: %v", err)
		}
		defer hp.close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		tcpConn, err := hp.dialTCP(ctx, synthIP, 443)
		if err != nil {
			t.Fatalf("dialTCP v6 bridge: %v", err)
		}
		tcpBody, err := io.ReadAll(tcpConn)
		_ = tcpConn.Close()
		if err != nil || string(tcpBody) != "v6-tcp-ok" {
			t.Fatalf("v6 TCP body = %q err=%v", string(tcpBody), err)
		}
		if got, _ := lastTCPAddr.Load().(string); got != "[fd00:1234::42]:443" {
			t.Fatalf("lastTCPAddr = %q, want [fd00:1234::42]:443", got)
		}

		udpConn, err := hp.dialUDP(synthIP, 5353)
		if err != nil {
			t.Fatalf("dialUDP v6 bridge: %v", err)
		}
		_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := udpConn.Write([]byte("ping")); err != nil {
			t.Fatalf("udp write: %v", err)
		}
		buf := make([]byte, 64)
		n, err := udpConn.Read(buf)
		_ = udpConn.Close()
		if err != nil || string(buf[:n]) != "v6-udp:ping" {
			t.Fatalf("v6 UDP body = %q err=%v", string(buf[:n]), err)
		}
		if got, _ := lastUDPAddr.Load().(string); got != "[fd00:1234::42]:5353" {
			t.Fatalf("lastUDPAddr = %q, want [fd00:1234::42]:5353", got)
		}
	})

	t.Run("UserspaceCIDRRoutingVettingAndLifecycle", func(t *testing.T) {
		t.Parallel()
		localSubnets := []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}
		for _, allowed := range []string{"10.55.0.0/16", "10.0.0.0/8", "172.20.4.0/24"} {
			if err := VetCIDRPrefix(netip.MustParsePrefix(allowed), localSubnets); err != nil {
				t.Fatalf("expected %s allowed, got %v", allowed, err)
			}
		}
		for _, rejected := range []string{
			"0.0.0.0/0",
			"0.0.0.0/1",
			"128.0.0.0/1",
			"198.19.0.0/16",
			"198.18.0.0/15",
			"100.64.0.0/10",
			"127.0.0.0/8",
			"169.254.0.0/16",
			"224.0.0.0/4",
			"240.0.0.0/4",
			"192.168.10.0/24",
			"192.168.10.128/25",
		} {
			if err := VetCIDRPrefix(netip.MustParsePrefix(rejected), localSubnets); err == nil {
				t.Fatalf("expected %s rejected, got nil", rejected)
			}
		}

		// Longest-prefix match and deterministic ProfileID tie-break.
		cfg := DefaultConfig()
		rt := newFakeRouter()
		rt.dialFn = func(_ context.Context, profileID string, gen uint64, host, network, address string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			switch network {
			case "tcp":
				go func() {
					defer func() { _ = c2.Close() }()
					_, _ = fmt.Fprintf(c2, "cidr-tcp:%s:%d:%s:%s", profileID, gen, host, address)
				}()
			case "udp":
				go func() {
					defer func() { _ = c2.Close() }()
					buf := make([]byte, 128)
					n, err := c2.Read(buf)
					if err != nil {
						return
					}
					_, _ = fmt.Fprintf(c2, "cidr-udp:%s:%s:%s", profileID, address, string(buf[:n]))
				}()
			}
			return c1, nil
		}

		gw, err := NewGateway(cfg, rt, nil)
		if err != nil {
			t.Fatalf("NewGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()

		gw.SetCIDRRoutes([]CIDRRoute{
			{Prefix: netip.MustParsePrefix("10.55.0.0/16"), ProfileID: "prof-z", PolicyGen: 3},
			{Prefix: netip.MustParsePrefix("10.55.0.0/16"), ProfileID: "prof-a", PolicyGen: 2},
			{Prefix: netip.MustParsePrefix("10.55.1.0/24"), ProfileID: "prof-long", PolicyGen: 7},
		})
		if got, ok := gw.LookupCIDR(netip.MustParseAddr("10.55.2.9")); !ok || got.ProfileID != "prof-a" {
			t.Fatalf("equal-prefix tie break = (%+v, %v), want prof-a", got, ok)
		}
		if got, ok := gw.LookupCIDR(netip.MustParseAddr("10.55.1.9")); !ok || got.ProfileID != "prof-long" || got.PolicyGen != 7 {
			t.Fatalf("longest-prefix match = (%+v, %v), want prof-long gen 7", got, ok)
		}

		cidrDst := netip.MustParseAddr("10.55.1.9")
		gw.InjectInbound(buildIPv4ICMPEcho(cfg.HostIP, cidrDst, 77, 3, []byte("cidr-ping")))
		verifyICMPEchoReply(t, waitForOutbound(t, gw, 2*time.Second), cidrDst, cfg.HostIP, 77, 3, []byte("cidr-ping"))

		hp, err := newHostPeer(cfg, gw)
		if err != nil {
			t.Fatalf("newHostPeer: %v", err)
		}
		defer hp.close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		tcpConn, err := hp.dialTCP(ctx, cidrDst, 9000)
		if err != nil {
			t.Fatalf("dialTCP CIDR: %v", err)
		}
		body, err := io.ReadAll(tcpConn)
		_ = tcpConn.Close()
		wantTCP := "cidr-tcp:prof-long:7:10.55.1.9:10.55.1.9:9000"
		if err != nil || string(body) != wantTCP {
			t.Fatalf("CIDR TCP = %q err=%v, want %q", string(body), err, wantTCP)
		}

		udpConn, err := hp.dialUDP(cidrDst, 9001)
		if err != nil {
			t.Fatalf("dialUDP CIDR: %v", err)
		}
		_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = udpConn.Write([]byte("yo"))
		buf := make([]byte, 128)
		n, err := udpConn.Read(buf)
		_ = udpConn.Close()
		wantUDP := "cidr-udp:prof-long:10.55.1.9:9001:yo"
		if err != nil || string(buf[:n]) != wantUDP {
			t.Fatalf("CIDR UDP = %q err=%v, want %q", string(buf[:n]), err, wantUDP)
		}

		// Manager routes-only lifecycle + DNS detach + HandleNetworkChange + cleanup.
		var (
			tunHandle  *fakeRouteTUNHandle
			dnsHandle  *fakeDNSHandle
			dnsAttachN atomic.Int32
		)
		mgr, err := NewManager(ManagerOptions{
			Config: cfg,
			Router: rt,
			TUNOpener: func(context.Context, Config) (TUNHandle, error) {
				tunHandle = &fakeRouteTUNHandle{name: "sw-local0"}
				return tunHandle, nil
			},
			DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (DNSHandle, error) {
				dnsAttachN.Add(1)
				dnsHandle = &fakeDNSHandle{updates: [][]string{append([]string(nil), domains...)}}
				return dnsHandle, nil
			},
		})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		defer func() { _ = mgr.Close() }()

		stRoutesOnly := mgr.Sync(context.Background(), DesiredPolicy{
			Revision: 1,
			Routes: []CIDRRoute{
				{Prefix: netip.MustParsePrefix("0.0.0.0/0"), ProfileID: "bad", PolicyGen: 1},
				{Prefix: netip.MustParsePrefix("198.19.0.0/16"), ProfileID: "bad", PolicyGen: 1},
				{Prefix: netip.MustParsePrefix("127.0.0.0/8"), ProfileID: "bad", PolicyGen: 1},
				{Prefix: netip.MustParsePrefix("10.55.0.0/16"), ProfileID: "cidr-p", PolicyGen: 1},
			},
			ActiveProfiles: []string{"cidr-p"},
		})
		if !stRoutesOnly.Running || !stRoutesOnly.Healthy || stRoutesOnly.Mode != ModeTUN {
			t.Fatalf("routes-only Sync = %+v, want running healthy tun", stRoutesOnly)
		}
		if !slices.Equal(stRoutesOnly.Routes, []string{"10.55.0.0/16"}) {
			t.Fatalf("Status.Routes = %v, want [10.55.0.0/16]", stRoutesOnly.Routes)
		}
		if dnsAttachN.Load() != 0 {
			t.Fatalf("expected no OS DNS attach in routes-only mode, got %d", dnsAttachN.Load())
		}
		if got := tunHandle.lastRoutes(); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("10.55.0.0/16")}) {
			t.Fatalf("TUN routes = %v, want [10.55.0.0/16]", got)
		}

		// HandleNetworkChange preserves routes-only mode.
		stRoam := mgr.HandleNetworkChange(context.Background(), "wake")
		if !stRoam.Running || !stRoam.Healthy || stRoam.Mode != ModeTUN || dnsAttachN.Load() != 0 {
			t.Fatalf("HandleNetworkChange routes-only = %+v dnsAttach=%d", stRoam, dnsAttachN.Load())
		}

		// Adding a domain attaches OS Split DNS; removing domain detaches OS Split DNS while keeping TUN/routes.
		mgr.Sync(context.Background(), DesiredPolicy{
			Revision:       2,
			Domains:        []string{"corp.example"},
			Routes:         []CIDRRoute{{Prefix: netip.MustParsePrefix("10.55.0.0/16"), ProfileID: "cidr-p", PolicyGen: 1}},
			ActiveProfiles: []string{"cidr-p"},
		})
		if dnsAttachN.Load() != 1 || dnsHandle == nil || dnsHandle.closed.Load() {
			t.Fatalf("expected OS DNS attached when domains added")
		}
		stBackToRoutes := mgr.Sync(context.Background(), DesiredPolicy{
			Revision:       3,
			Routes:         []CIDRRoute{{Prefix: netip.MustParsePrefix("10.55.0.0/16"), ProfileID: "cidr-p", PolicyGen: 1}},
			ActiveProfiles: []string{"cidr-p"},
		})
		if !stBackToRoutes.Running || !stBackToRoutes.Healthy || !dnsHandle.closed.Load() || tunHandle.closed.Load() {
			t.Fatalf("expected DNS detached and TUN kept alive: st=%+v dnsClosed=%v tunClosed=%v", stBackToRoutes, dnsHandle.closed.Load(), tunHandle.closed.Load())
		}

		// Empty domains and empty routes tears everything down cleanly.
		stEmpty := mgr.Sync(context.Background(), DesiredPolicy{Revision: 4})
		if stEmpty.Running || stEmpty.Mode != ModeInactive || len(stEmpty.Routes) != 0 || !tunHandle.closed.Load() {
			t.Fatalf("expected full teardown: st=%+v tunClosed=%v", stEmpty, tunHandle.closed.Load())
		}
	})

	t.Run("ICMPEchoOwnershipUDPStaleAndSpoofProtection", func(t *testing.T) {
		t.Parallel()
		cfg := DefaultConfig()
		rt := newFakeRouter()
		rt.setRoute("corp.example", "corp", 1)
		rt.dialFn = func(_ context.Context, _ string, _ uint64, _, _, _ string) (net.Conn, error) {
			return nil, errors.New("dial failed")
		}

		gw, err := NewGateway(cfg, rt, nil)
		if err != nil {
			t.Fatalf("NewGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()

		// 1. Owned DNSIP replies.
		gw.InjectInbound(buildIPv4ICMPEcho(cfg.HostIP, cfg.DNSIP, 1, 1, []byte("dns")))
		verifyICMPEchoReply(t, waitForOutbound(t, gw, 2*time.Second), cfg.DNSIP, cfg.HostIP, 1, 1, []byte("dns"))

		// 2. Unowned synthetic IP and random IP must NOT auto-reply.
		gw.InjectInbound(buildIPv4ICMPEcho(cfg.HostIP, netip.MustParseAddr("198.19.200.200"), 2, 1, []byte("nope")))
		assertNoOutbound(t, gw, 50*time.Millisecond)
		gw.InjectInbound(buildIPv4ICMPEcho(cfg.HostIP, netip.MustParseAddr("203.0.113.55"), 3, 1, []byte("nope")))
		assertNoOutbound(t, gw, 50*time.Millisecond)

		// 3. A synthetic IP whose name another VPN now owns is deleted and dropped silently.
		synthIP, err := gw.AddressBook().Allocate("app.corp.example", "corp", 1, netip.MustParseAddr("10.0.0.5"))
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		rt.setRoute("corp.example", "other", 2)
		gw.InjectInbound(buildIPv4ICMPEcho(cfg.HostIP, synthIP, 4, 1, []byte("stale")))
		assertNoOutbound(t, gw, 50*time.Millisecond)
		if _, ok := gw.AddressBook().Lookup(synthIP); ok {
			t.Fatalf("expected stale synthetic IP %s deleted on ICMP echo", synthIP)
		}

		// 4. Spoofed source IP dropped at gate.
		gw.InjectInbound(buildIPv4ICMPEcho(netip.MustParseAddr("192.168.0.99"), cfg.DNSIP, 5, 1, []byte("spoof")))
		assertNoOutbound(t, gw, 50*time.Millisecond)

		// 5. Bad ICMP checksum and non-zero code dropped.
		badCode := buildIPv4ICMPEcho(cfg.HostIP, cfg.DNSIP, 6, 1, []byte("code"))
		ih := header.ICMPv4(badCode[header.IPv4MinimumSize:])
		ih.SetCode(1)
		ih.SetChecksum(0)
		ih.SetChecksum(header.ICMPv4Checksum(ih, 0))
		gw.InjectInbound(badCode)
		assertNoOutbound(t, gw, 50*time.Millisecond)

		badCsum := buildIPv4ICMPEcho(cfg.HostIP, cfg.DNSIP, 7, 1, []byte("csum"))
		badCsum[len(badCsum)-1] ^= 0xff
		gw.InjectInbound(badCsum)
		assertNoOutbound(t, gw, 50*time.Millisecond)

		// 6. Stale UDP mapping rejected and deleted.
		udpStaleIP, err := gw.AddressBook().Allocate("udp.corp.example", "corp", 1, netip.MustParseAddr("10.0.0.6"))
		if err != nil {
			t.Fatalf("Allocate udp stale: %v", err)
		}
		gw.InjectInbound(buildIPv4UDPPacket(cfg.HostIP, udpStaleIP, 50000, 9999, []byte("stale")))
		reply := waitForOutbound(t, gw, 2*time.Second)
		if reply[9] != uint8(header.ICMPv4ProtocolNumber) {
			t.Fatalf("expected ICMP port unreachable on stale UDP, got proto=%d", reply[9])
		}

		// 7. Fresh UDP dial error increments UDPDialErrors and emits ICMP port unreachable.
		udpFreshIP, err := gw.AddressBook().Allocate("udp.corp.example", "other", 2, netip.MustParseAddr("10.0.0.6"))
		if err != nil {
			t.Fatalf("Allocate udp fresh: %v", err)
		}
		gw.InjectInbound(buildIPv4UDPPacket(cfg.HostIP, udpFreshIP, 50001, 9999, []byte("fail")))
		reply2 := waitForOutbound(t, gw, 2*time.Second)
		if reply2[9] != uint8(header.ICMPv4ProtocolNumber) {
			t.Fatalf("expected ICMP port unreachable on UDP dial error, got proto=%d", reply2[9])
		}

		st := gw.Stats()
		if st.ICMPEchoReplies != 1 || st.ICMPEchoDropped != 5 || st.DroppedSourceIP != 1 {
			t.Fatalf("unexpected ICMP/source stats: %+v", st)
		}
		if st.UDPStaleRejected != 1 || st.UDPDialErrors != 1 || st.UDPRejected != 2 {
			t.Fatalf("unexpected UDP error stats: %+v", st)
		}
	})

	t.Run("BulkTCPThroughputAndDNSLatencySanity", func(t *testing.T) {
		t.Parallel()
		const payloadSize = 2 << 20 // 2 MiB
		payload := bytes.Repeat([]byte("0123456789abcdef"), payloadSize/16)

		cfg := DefaultConfig()
		rt := newFakeRouter()
		rt.setRoute("corp.example", "corp", 1)
		rt.setUpstreamDNS("corp", netip.MustParseAddr("10.77.0.53"))

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_, _ = conn.Write(payload)
				}(c)
			}
		}()

		rt.dialFn = func(ctx context.Context, _ string, _ uint64, host, network, _ string) (net.Conn, error) {
			if host == "10.77.0.53" && network == "udp" {
				return newMockDNSConn(netip.MustParseAddr("10.77.1.20")), nil
			}
			var d net.Dialer
			return d.DialContext(ctx, network, ln.Addr().String())
		}

		gw, err := NewGateway(cfg, rt, nil)
		if err != nil {
			t.Fatalf("NewGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()

		synthIP, err := gw.AddressBook().Allocate("bulk.corp.example", "corp", 1, netip.MustParseAddr("10.77.1.20"))
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}

		hp, err := newHostPeer(cfg, gw)
		if err != nil {
			t.Fatalf("newHostPeer: %v", err)
		}
		defer hp.close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := hp.dialTCP(ctx, synthIP, 443)
		if err != nil {
			t.Fatalf("dialTCP: %v", err)
		}
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("ReadAll bulk TCP: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("bulk TCP mismatch: got %d bytes, want %d bytes", len(got), len(payload))
		}

		for range 500 {
			resp := mustQuery(t, gw.DNS(), "bulk.corp.example.", dnsmessage.TypeA)
			if resp.rcode != dnsmessage.RCodeSuccess || len(resp.aRecords) != 1 || resp.aRecords[0] != synthIP {
				t.Fatalf("unexpected DNS lookup resp: %+v", resp)
			}
		}
	})
}

func BenchmarkLocalGWTCPThroughput(b *testing.B) {
	const chunkSize = 64 * 1024
	chunk := make([]byte, chunkSize)
	for i := range chunk {
		chunk[i] = byte(i)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	cfg := DefaultConfig()
	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)
	rt.dialFn = func(ctx context.Context, _ string, _ uint64, _, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}

	gw, err := NewGateway(cfg, rt, nil)
	if err != nil {
		b.Fatalf("NewGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()

	synthIP, err := gw.AddressBook().Allocate("bench.corp.example", "corp", 1, netip.MustParseAddr("10.10.1.1"))
	if err != nil {
		b.Fatalf("Allocate: %v", err)
	}
	hp, err := newHostPeer(cfg, gw)
	if err != nil {
		b.Fatalf("newHostPeer: %v", err)
	}
	defer hp.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := hp.dialTCP(ctx, synthIP, 443)
	if err != nil {
		b.Fatalf("dialTCP: %v", err)
	}
	defer func() { _ = conn.Close() }()

	b.SetBytes(chunkSize)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := conn.Write(chunk); err != nil {
			b.Fatalf("Write: %v", err)
		}
	}
}

func BenchmarkLocalGWUDPEcho(b *testing.B) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()

	cfg := DefaultConfig()
	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)
	rt.dialFn = func(ctx context.Context, _ string, _ uint64, _, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, pc.LocalAddr().String())
	}

	gw, err := NewGateway(cfg, rt, nil)
	if err != nil {
		b.Fatalf("NewGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()

	synthIP, err := gw.AddressBook().Allocate("udp.corp.example", "corp", 1, netip.MustParseAddr("10.10.1.2"))
	if err != nil {
		b.Fatalf("Allocate: %v", err)
	}
	hp, err := newHostPeer(cfg, gw)
	if err != nil {
		b.Fatalf("newHostPeer: %v", err)
	}
	defer hp.close()

	conn, err := hp.dialUDP(synthIP, 5000)
	if err != nil {
		b.Fatalf("dialUDP: %v", err)
	}
	defer func() { _ = conn.Close() }()

	payload := []byte("benchmark-udp-echo-payload")
	buf := make([]byte, 128)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := conn.Write(payload); err != nil {
			b.Fatalf("Write: %v", err)
		}
		if _, err := conn.Read(buf); err != nil {
			b.Fatalf("Read: %v", err)
		}
	}
}

func BenchmarkLocalGWDNSLookup(b *testing.B) {
	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)
	rt.setUpstreamDNS("corp", netip.MustParseAddr("10.77.0.53"))
	rt.dialFn = func(_ context.Context, _ string, _ uint64, _, _, _ string) (net.Conn, error) {
		return newMockDNSConn(netip.MustParseAddr("10.77.1.20")), nil
	}

	book := NewAddressBook()
	h := NewDNSHandler(rt, book, DefaultDNSTTL, DefaultDirectDNSTTL, nil)
	name, err := dnsmessage.NewName("app.corp.example.")
	if err != nil {
		b.Fatalf("NewName: %v", err)
	}
	query, err := buildSingleQuery(0x4242, dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	if err != nil {
		b.Fatalf("buildSingleQuery: %v", err)
	}

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := h.HandleQuery(ctx, query); err != nil {
			b.Fatalf("HandleQuery: %v", err)
		}
	}
}
