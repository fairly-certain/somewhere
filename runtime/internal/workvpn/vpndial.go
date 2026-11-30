package workvpn

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// DialVPN opens a connection that can leave the gateway only through the work VPN.
func DialVPN(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second, Control: vpnControl}).DialContext(ctx, network, address)
}

// UpstreamFor returns the VPN DNS client used by the responder and proxy.
func UpstreamFor(c Config) (Upstream, error) {
	server, err := netip.ParseAddr(c.DNSServer)
	if err != nil {
		return Upstream{}, err
	}
	return Upstream{Server: netip.AddrPortFrom(server, 53), Dial: DialVPN}, nil
}

// ServeHostnames runs the hostname DNS responder and proxy until ctx ends.
func ServeHostnames(ctx context.Context, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	upstream, err := UpstreamFor(c)
	if err != nil {
		return err
	}
	dnsUpstream := upstream.WithSingleflight()
	proxyUpstream := upstream.WithCache(DefaultUpstreamCacheTTL)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	book, err := LoadAddressBook(AddressFile, c.Synthetic())
	if err != nil {
		return err
	}
	responder := Responder{Config: c, Lookup: dnsUpstream.LookupA, Assign: book.Assign}
	stats := &ProxyStats{Started: time.Now().UTC()}
	go stats.publish(ctx, ProxyStatsFile, 15*time.Second)
	proxy := Proxy{Config: c, Name: book.Name, Acquire: book.Acquire, Release: book.Release, Stats: stats, Original: OriginalDestination, Resolve: proxyUpstream.LookupA, Dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
		return DialVPN(ctx, "tcp", address.String())
	}}
	errs := make(chan error, 2)
	go func() { errs <- responder.Serve(ctx, ResponderAddress) }()
	go func() { errs <- proxy.Serve(ctx) }()
	return <-errs
}
