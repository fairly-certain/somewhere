package workvpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Proxy forwards client connections to the hostname their synthetic destination stands
// for. It reads no client data, so TLS stays end to end and any TCP protocol works.
type Proxy struct {
	Config Config
	// Name maps a synthetic address back to its hostname.
	Name func(netip.Addr) (string, bool)
	// Acquire and Release, when set, pin the synthetic address while a flow is open so
	// LRU eviction never reclaims an address in use.
	Acquire func(netip.Addr) (string, bool)
	Release func(netip.Addr)
	// Original returns the destination the client dialled before the nftables redirect.
	Original func(net.Conn) (netip.AddrPort, error)
	Resolve  func(ctx context.Context, name string) (Answer, error)
	// ResolveOwner, when set, is preferred over Resolve once Owner resolves a routing
	// owner identifier so DNS lookup and caching stay bound to that exact owner.
	ResolveOwner func(ctx context.Context, ownerID, name string) (Answer, error)
	Dial         func(ctx context.Context, address netip.AddrPort) (net.Conn, error)
	// DialHost, when set, is preferred over Dial so multi-VPN gateways can preserve
	// the original hostname's profile ownership when dialing the resolved IP address.
	DialHost func(ctx context.Context, host string, address netip.AddrPort) (net.Conn, error)
	// DialOwner, when set, is preferred over DialHost/Dial once Owner resolves a
	// routing owner identifier so the TCP dial uses the exact same owner that
	// resolved DNS without re-routing mid-flow.
	DialOwner func(ctx context.Context, ownerID, host string, address netip.AddrPort) (net.Conn, error)
	// Owner, when set, returns the routing owner identifier for host so connect never
	// dials an IP resolved under a previous owner when domain ownership changes mid-flow.
	Owner func(host string) string
	// Stats, when set, counts outcomes for the health check.
	Stats *ProxyStats
}

// Serve accepts redirected connections. The firewall admits the port only from tailscale0.
func (p Proxy) Serve(ctx context.Context) error {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", ":"+strconv.Itoa(ProxyPort))
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = listener.Close() }()
	slots := make(chan struct{}, 512)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return unlessCancelled(ctx, err)
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); p.Handle(ctx, conn) }()
		default:
			_ = conn.Close()
		}
	}
}

// Handle proxies one connection, or closes it when the hostname or VPN path is not available.
func (p Proxy) Handle(ctx context.Context, client net.Conn) {
	defer func() { _ = client.Close() }()
	if !tailnetPeer(client.RemoteAddr()) {
		return
	}
	original, err := p.Original(client)
	if err != nil || !p.Config.Synthetic().Contains(original.Addr()) {
		p.Stats.failed("", 0, "not-a-synthetic-destination")
		return
	}
	var host string
	var ok bool
	if p.Acquire != nil {
		host, ok = p.Acquire(original.Addr())
		if ok && p.Release != nil {
			defer p.Release(original.Addr())
		}
	} else {
		host, ok = p.Name(original.Addr())
	}
	if !ok {
		p.Stats.failed(original.Addr().String(), original.Port(), "unassigned-address")
		return
	}
	// A removed rule leaves its address assigned; it must stop working at once.
	if _, ok := p.Config.ProxyRule(host); !ok {
		p.Stats.failed(host, original.Port(), "no-rule")
		return
	}
	upstream, err := p.connect(ctx, host, original.Port())
	if err != nil {
		p.Stats.failed(host, original.Port(), err.Error())
		return
	}
	defer func() { _ = upstream.Close() }()
	p.Stats.proxied()
	done := make(chan struct{}, 2)
	relay := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tcp, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}
	go relay(upstream, client)
	go relay(client, upstream)
	<-done
	<-done
}

// workDNSRetryDelay is the pause before the proxy's second work DNS query.
var workDNSRetryDelay = 300 * time.Millisecond

func (p Proxy) connect(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var owner string
	if p.Owner != nil {
		owner = strings.TrimSpace(p.Owner(host))
		if owner == "" {
			return nil, fmt.Errorf("no active VPN profile owns %q", host)
		}
	}
	resolve := func() (Answer, error) {
		if p.Owner != nil {
			if owner == "" {
				return Answer{}, fmt.Errorf("no active VPN profile owns %q", host)
			}
			if p.ResolveOwner != nil {
				return p.ResolveOwner(ctx, owner, host)
			}
		}
		return p.Resolve(ctx, host)
	}
	// One UDP query over the VPN is lost now and then; a second query a
	// moment later answers, so a proxied connection is not failed on one loss.
	answer, err := resolve()
	if err != nil {
		select {
		case <-ctx.Done():
			return nil, errors.New("work DNS failed")
		case <-time.After(workDNSRetryDelay):
		}
		if p.Owner != nil {
			owner = strings.TrimSpace(p.Owner(host))
			if owner == "" {
				return nil, fmt.Errorf("no active VPN profile owns %q", host)
			}
		}
		if answer, err = resolve(); err != nil {
			return nil, fmt.Errorf("work DNS failed: %w", err)
		}
	}
	if p.Owner != nil && p.DialOwner == nil {
		ownerAfter := strings.TrimSpace(p.Owner(host))
		if ownerAfter == "" {
			return nil, fmt.Errorf("no active VPN profile owns %q", host)
		}
		if ownerAfter != owner {
			owner = ownerAfter
			if answer, err = resolve(); err != nil {
				return nil, fmt.Errorf("work DNS failed: %w", err)
			}
		}
	}
	if answer.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("upstream DNS returned %v", answer.RCode)
	}
	last := errors.New("no permitted upstream address")
	for _, addr := range answer.Addrs {
		if Protected(addr) || p.Config.Synthetic().Contains(addr) {
			continue
		}
		var conn net.Conn
		switch {
		case owner != "" && p.DialOwner != nil:
			conn, err = p.DialOwner(ctx, owner, host, netip.AddrPortFrom(addr, port))
		case p.DialHost != nil:
			conn, err = p.DialHost(ctx, host, netip.AddrPortFrom(addr, port))
		default:
			conn, err = p.Dial(ctx, netip.AddrPortFrom(addr, port))
		}
		if err == nil {
			return conn, nil
		}
		last = fmt.Errorf("connect %s failed: %w", addr, err)
	}
	return nil, last
}

func tailnetPeer(addr net.Addr) bool {
	peer, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	a := peer.Addr().Unmap()
	return netip.MustParsePrefix("100.64.0.0/10").Contains(a) || netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(a) || a.IsLoopback()
}
