package workvpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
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
	Dial     func(ctx context.Context, address netip.AddrPort) (net.Conn, error)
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
	// One UDP query over the VPN is lost now and then; a second query a
	// moment later answers, so a proxied connection is not failed on one loss.
	answer, err := p.Resolve(ctx, host)
	if err != nil {
		select {
		case <-ctx.Done():
			return nil, errors.New("work DNS failed")
		case <-time.After(workDNSRetryDelay):
		}
		if answer, err = p.Resolve(ctx, host); err != nil {
			return nil, fmt.Errorf("work DNS failed: %w", err)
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
		conn, err := p.Dial(ctx, netip.AddrPortFrom(addr, port))
		if err == nil {
			return conn, nil
		}
		last = fmt.Errorf("connect %s failed", addr)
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
