package native

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// serveLocalOnly runs the native DNS responder and address book on a local loopback
// address without starting tsnet, for single-machine users who do not use Tailscale.
func serveLocalOnly(
	ctx context.Context,
	s Settings,
	tunnel *Tunnel,
	rules *ruleBook,
	_ *workvpn.ProxyStats,
	dnsStats *workvpn.DNSStats,
	activeBook *atomic.Pointer[workvpn.AddressBook],
	watch *Watch,
	direct func() bool,
	out io.Writer,
) error {
	dnsAddr, err := netip.ParseAddr(s.Gateway.DNSServer)
	if err != nil {
		return fmt.Errorf("parse gateway dns_server: %w", err)
	}
	book, err := workvpn.LoadAddressBook(filepath.Join(s.StateDir, "addresses.json"), s.Gateway.Synthetic())
	if err != nil {
		return err
	}
	book.SetOnEvict(func(name string, addr netip.Addr) {
		watch.record(map[string]any{"event": "address_evict", "host": name, "address": addr.String()})
		watch.logf("evicted idle synthetic address %s (%s)", addr, name)
	})
	activeBook.Store(book)

	listenAddr := s.EffectiveLocalDNSAddr()
	var lc net.ListenConfig
	packets, err := lc.ListenPacket(ctx, "udp4", listenAddr)
	if err != nil {
		return fmt.Errorf("listen local UDP DNS on %s: %w", listenAddr, err)
	}
	defer func() { _ = packets.Close() }()

	// When port 0 was requested (tests), reuse the chosen UDP port for TCP if possible.
	tcpAddr := listenAddr
	if udpAddr, ok := packets.LocalAddr().(*net.UDPAddr); ok {
		tcpAddr = net.JoinHostPort(udpAddr.IP.String(), fmt.Sprintf("%d", udpAddr.Port))
	}
	stream, err := lc.Listen(ctx, "tcp4", tcpAddr)
	if err != nil {
		// Fall back to an ephemeral TCP port on the same IP if UDP port is already taken on TCP.
		host, _, splitErr := net.SplitHostPort(tcpAddr)
		if splitErr != nil {
			return fmt.Errorf("listen local TCP DNS on %s: %w", tcpAddr, err)
		}
		stream, err = lc.Listen(ctx, "tcp4", net.JoinHostPort(host, "0"))
		if err != nil {
			return fmt.Errorf("listen local TCP DNS fallback on %s: %w", host, err)
		}
	}
	defer func() { _ = stream.Close() }()

	if udpAddr, ok := packets.LocalAddr().(*net.UDPAddr); ok {
		if ip, ok := netip.AddrFromSlice(udpAddr.IP); ok {
			ip = ip.Unmap()
			rules.address.Store(&ip)
		}
	}

	upstream := workvpn.Upstream{Server: netip.AddrPortFrom(dnsAddr, 53), Dial: tunnel.Dial}.WithSingleflight()
	publicLookup := func(ctx context.Context, name string) (workvpn.Answer, error) {
		cfg := rules.Config()
		server, parseErr := netip.ParseAddr(cfg.DirectDNSServer)
		if parseErr != nil {
			server = netip.MustParseAddr(workvpn.DefaultDirectDNSServer)
		}
		return workvpn.Upstream{Server: netip.AddrPortFrom(server, 53), Dial: (&net.Dialer{}).DialContext}.LookupA(ctx, name)
	}
	responder := workvpn.Responder{
		Config: s.Gateway,
		Rules:  rules.Config,
		Lookup: upstream.LookupA,
		Assign: book.Assign,
		Direct: direct,
		Public: publicLookup,
		OnErrorFrom: func(name, stage, client string, err error) {
			if stage == "upstream" && strings.Contains(err.Error(), "not connected") {
				return
			}
			dnsStats.RecordFailureFrom(name, stage, err.Error(), client)
			watch.RecordDNSErrorFrom(name, stage, client, err)
		},
		OnBlockedFrom: watch.RecordBlockedFrom,
	}
	_ = json.NewEncoder(out).Encode(map[string]any{
		"mode":        "local-only",
		"dns_address": packets.LocalAddr().String(),
		"routes":      []netip.Prefix{s.Gateway.Synthetic()},
		"control":     s.ControlSocket(),
	})
	return responder.ServeOn(ctx, packets, stream)
}
