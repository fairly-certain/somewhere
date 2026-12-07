package tsgateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"tailscale.com/ipn"
	"tailscale.com/tsnet"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// Gateway serves split-tunnel DNS (:53) and synthetic-prefix TCP proxying over an
// embedded tsnet node. It answers hostname rules with synthetic IPv4 addresses and
// accepts connections to those addresses via tsnet's fallback TCP handler, forwarding
// them through the configured VPN dialers.
type Gateway struct {
	Config workvpn.Config
	// Node is the gateway's own tailnet identity.
	Node *tsnet.Server
	// Advertise lists the routes the node offers clients, inside the synthetic prefix.
	Advertise []netip.Prefix
	// Dial must leave only through the work tunnel.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// DialHost, when set, is preferred over Dial for both upstream DNS queries (host is
	// the queried domain name) and proxied TCP flows (host is the original hostname from
	// AddressBook), allowing multi-VPN gateways to enforce per-domain profile ownership.
	DialHost func(ctx context.Context, host, network, address string) (net.Conn, error)
	// DialOwner, when set, is preferred over DialHost/Dial once Owner resolves a routing
	// owner identifier so upstream DNS queries, cache keys, and proxied TCP dials all
	// stay bound to that exact owner without re-routing mid-flow.
	DialOwner func(ctx context.Context, ownerID, network, address string) (net.Conn, error)
	// DialOwnerHost, when set, is preferred over DialOwner for proxied TCP flows so
	// multi-VPN gateways receive both the locked owner identifier and the original
	// requested hostname (enforcing per-profile AllowHosts without re-routing).
	DialOwnerHost func(ctx context.Context, ownerID, host, network, address string) (net.Conn, error)
	// Owner, when set, returns the routing owner identifier (such as a multi-VPN
	// profile ID) for host so proxy DNS cache entries and TCP dials are scoped per
	// owner and never reuse an IP resolved under a previous VPN profile.
	Owner func(host string) string
	// Addresses is the address book file, so names keep their addresses across restarts.
	Addresses string
	// Stats, when set, counts proxy outcomes.
	Stats *workvpn.ProxyStats
	// DNS, when set, counts DNS responder errors and recent failures.
	DNS *workvpn.DNSStats
	// OnBook, when set, receives the loaded AddressBook so callers can inspect and
	// prune synthetic addresses while the gateway runs.
	OnBook func(*workvpn.AddressBook)
	// OnDNSError, when set, is called when DNS lookup or synthetic assignment fails.
	OnDNSError func(name, stage string, err error)
	// OnDNSErrorFrom, when set, is preferred over OnDNSError and includes the client IP.
	OnDNSErrorFrom func(name, stage, client string, err error)
	// OnBlocked, when set, is called when a rule lookup fails while the VPN is enabled.
	OnBlocked func(name string)
	// OnBlockedFrom, when set, is preferred over OnBlocked and includes the client IP.
	OnBlockedFrom func(name, client string)
	// Rules, when set, returns the current hostname rules, which can change while the
	// gateway runs. Config's rules apply otherwise.
	Rules func() workvpn.Config
	// Direct, when set, reports that the person turned the work VPN off. Rule names are
	// then answered as the public resolver answers them, so they go direct.
	Direct func() bool
}

// Run joins the tailnet, advertises the routes and answers until ctx ends.
// ready receives the node's tailnet address, where clients send DNS queries.
func (g *Gateway) Run(ctx context.Context, ready func(netip.Addr)) error {
	if err := g.Config.Validate(); err != nil {
		return err
	}
	synthetic := g.Config.Synthetic()
	for _, route := range g.Advertise {
		if !synthetic.Contains(route.Addr()) || route.Bits() < synthetic.Bits() {
			return fmt.Errorf("route %s is outside the synthetic prefix %s", route, synthetic)
		}
	}
	dns, err := netip.ParseAddr(g.Config.DNSServer)
	if err != nil {
		return err
	}
	book, err := workvpn.LoadAddressBook(g.Addresses, synthetic)
	if err != nil {
		return err
	}
	if g.OnBook != nil {
		g.OnBook(book)
	}
	status, err := g.Node.Up(ctx)
	if err != nil {
		return err
	}
	var address netip.Addr
	for _, ip := range status.TailscaleIPs {
		if ip.Is4() {
			address = ip
		}
	}
	if !address.IsValid() {
		return errors.New("the gateway node has no tailnet IPv4 address")
	}
	local, err := g.Node.LocalClient()
	if err != nil {
		return err
	}
	if _, err := local.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: g.Advertise}, AdvertiseRoutesSet: true}); err != nil {
		return err
	}

	baseUpstream := workvpn.Upstream{
		Server:       netip.AddrPortFrom(dns, 53),
		Dial:         g.Dial,
		DialForName:  g.DialHost,
		DialForOwner: g.DialOwner,
		Owner:        g.Owner,
	}
	dnsUpstream := baseUpstream.WithSingleflight()
	proxyUpstream := baseUpstream.WithCache(workvpn.DefaultUpstreamCacheTTL)
	proxy := workvpn.Proxy{
		Config:       g.Config,
		Name:         book.Name,
		Acquire:      book.Acquire,
		Release:      book.Release,
		Stats:        g.Stats,
		Resolve:      proxyUpstream.LookupA,
		ResolveOwner: proxyUpstream.LookupAForOwner,
		Owner:        g.Owner,
		Dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			return g.Dial(ctx, "tcp", address.String())
		},
	}
	if g.DialHost != nil {
		proxy.DialHost = func(ctx context.Context, host string, address netip.AddrPort) (net.Conn, error) {
			return g.DialHost(ctx, host, "tcp", address.String())
		}
	}
	if g.DialOwnerHost != nil {
		proxy.DialOwner = func(ctx context.Context, ownerID, host string, address netip.AddrPort) (net.Conn, error) {
			return g.DialOwnerHost(ctx, ownerID, host, "tcp", address.String())
		}
	} else if g.DialOwner != nil {
		proxy.DialOwner = func(ctx context.Context, ownerID, _ string, address netip.AddrPort) (net.Conn, error) {
			return g.DialOwner(ctx, ownerID, "tcp", address.String())
		}
	}
	// The node's stack hands over every TCP flow no listener takes, with the address
	// the client dialled, replacing OS-specific redirect and SO_ORIGINAL_DST plumbing.
	deregister := g.Node.RegisterFallbackTCPHandler(func(_, dst netip.AddrPort) (func(net.Conn), bool) {
		if !synthetic.Contains(dst.Addr()) {
			return nil, true // Reset: the gateway carries hostname rules only.
		}
		return func(conn net.Conn) {
			flow := proxy
			if g.Rules != nil {
				flow.Config = g.Rules()
			}
			flow.Original = func(net.Conn) (netip.AddrPort, error) { return dst, nil }
			flow.Handle(ctx, conn)
		}, true
	})
	defer deregister()

	packets, err := g.Node.ListenPacket("udp4", netip.AddrPortFrom(address, 53).String())
	if err != nil {
		return err
	}
	stream, err := g.Node.Listen("tcp", ":53")
	if err != nil {
		_ = packets.Close()
		return err
	}
	responder := workvpn.Responder{
		Config: g.Config,
		Rules:  g.Rules,
		Lookup: dnsUpstream.LookupA,
		Assign: book.Assign,
		Direct: g.Direct,
		Public: g.public,
		OnErrorFrom: func(name, stage, client string, err error) {
			if stage == "upstream" && strings.Contains(err.Error(), "not connected") {
				return
			}
			g.DNS.RecordFailureFrom(name, stage, err.Error(), client)
			if g.OnDNSErrorFrom != nil {
				g.OnDNSErrorFrom(name, stage, client, err)
			} else if g.OnDNSError != nil {
				g.OnDNSError(name, stage, err)
			}
		},
		OnBlockedFrom: func(name, client string) {
			if g.OnBlockedFrom != nil {
				g.OnBlockedFrom(name, client)
			} else if g.OnBlocked != nil {
				g.OnBlocked(name)
			}
		},
	}
	if ready != nil {
		ready(address)
	}
	return responder.ServeOn(ctx, packets, stream)
}

// public looks a name up at the rules' public resolver from this computer's own network,
// outside the work tunnel.
func (g *Gateway) public(ctx context.Context, name string) (workvpn.Answer, error) {
	rules := g.Config
	if g.Rules != nil {
		rules = g.Rules()
	}
	server, err := netip.ParseAddr(rules.DirectDNSServer)
	if err != nil {
		server = netip.MustParseAddr(workvpn.DefaultDirectDNSServer)
	}
	return workvpn.Upstream{Server: netip.AddrPortFrom(server, 53), Dial: (&net.Dialer{}).DialContext}.LookupA(ctx, name)
}
