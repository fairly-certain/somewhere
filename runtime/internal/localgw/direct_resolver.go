package localgw

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/netenv"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	directDNSTimeout = 2 * time.Second
	defaultDNSPort   = 53
)

var tailscaleMagicDNS = netip.MustParseAddr("100.100.100.100")

type physicalDNSServer struct {
	addr  netip.Addr
	port  uint16
	iface string
}

func (s physicalDNSServer) addrPort() string {
	p := s.port
	if p == 0 {
		p = defaultDNSPort
	}
	return net.JoinHostPort(s.addr.Unmap().String(), fmt.Sprintf("%d", p))
}

// NewPhysicalDirectResolver returns a DirectResolver that discovers physical
// non-tunnel upstream IPv4 DNS servers and sends RFC 1035 A queries directly
// without consulting net.DefaultResolver.
func NewPhysicalDirectResolver() DirectResolver {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		servers, err := discoverPhysicalDNSServers(ctx)
		if err != nil {
			return nil, err
		}
		servers = filterEligibleDirectServers(servers)
		if len(servers) == 0 {
			return nil, errors.New("no non-tunnel physical IPv4 DNS server discovered for direct lookup")
		}
		return queryDirectServers(ctx, host, servers, dialPhysicalDNS)
	}
}

func filterEligibleDirectServers(servers []physicalDNSServer) []physicalDNSServer {
	var out []physicalDNSServer
	for _, srv := range servers {
		if isSkippedDirectDNS(srv.addr) {
			continue
		}
		out = append(out, srv)
	}
	return dedupPhysicalServers(out)
}

func dialPhysicalDNS(ctx context.Context, network string, srv physicalDNSServer) (net.Conn, error) {
	addr := srv.addrPort()
	if srv.iface != "" && bindDirectDNSByInterface {
		return netenv.BoundDialer(srv.iface)(ctx, network, addr)
	}
	d := net.Dialer{Timeout: directDNSTimeout}
	return d.DialContext(ctx, network, addr)
}

func queryDirectServers(
	ctx context.Context,
	host string,
	servers []physicalDNSServer,
	dialFn func(ctx context.Context, network string, srv physicalDNSServer) (net.Conn, error),
) ([]netip.Addr, error) {
	if len(servers) == 0 {
		return nil, errors.New("no non-tunnel physical IPv4 DNS server available")
	}
	qname := normalizeDomain(host)
	if qname == "" {
		return nil, fmt.Errorf("empty domain name for direct lookup")
	}
	dnsName, err := dnsmessage.NewName(qname + ".")
	if err != nil {
		return nil, fmt.Errorf("invalid domain name %q: %w", host, err)
	}
	txID := randomTXID()
	query, err := buildSingleQuery(txID, dnsmessage.Question{
		Name:  dnsName,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	if err != nil {
		return nil, err
	}
	if dialFn == nil {
		dialFn = dialPhysicalDNS
	}

	var lastErr error
	for _, srv := range servers {
		if !srv.addr.IsValid() || !srv.addr.Unmap().Is4() || srv.addr.Unmap() == tailscaleMagicDNS || supernetPrefix.Contains(srv.addr.Unmap()) {
			continue
		}
		addrs, qErr := querySingleDirectServer(ctx, srv, txID, query, dialFn)
		if qErr != nil {
			lastErr = fmt.Errorf("direct DNS %s failed: %w", srv.addrPort(), qErr)
			continue
		}
		return addrs, nil
	}
	if lastErr == nil {
		return nil, errors.New("no eligible non-tunnel physical IPv4 DNS server available")
	}
	return nil, lastErr
}

func querySingleDirectServer(
	ctx context.Context,
	srv physicalDNSServer,
	txID uint16,
	query []byte,
	dialFn func(ctx context.Context, network string, srv physicalDNSServer) (net.Conn, error),
) ([]netip.Addr, error) {
	qCtx, cancel := context.WithTimeout(ctx, directDNSTimeout)
	defer cancel()

	resp, err := exchangeUDP(qCtx, srv, query, dialFn)
	if err != nil {
		return nil, err
	}
	var hdr dnsmessage.Header
	var p dnsmessage.Parser
	hdr, err = p.Start(resp)
	if err != nil {
		return nil, fmt.Errorf("parse udp dns response: %w", err)
	}
	if !hdr.Response || hdr.ID != txID {
		return nil, fmt.Errorf("mismatched udp dns response (qr=%v id=0x%04x want=0x%04x)", hdr.Response, hdr.ID, txID)
	}
	if hdr.Truncated {
		resp, err = exchangeTCP(qCtx, srv, query, dialFn)
		if err != nil {
			return nil, fmt.Errorf("tcp fallback after truncation: %w", err)
		}
		var tcpParser dnsmessage.Parser
		hdr, err = tcpParser.Start(resp)
		if err != nil {
			return nil, fmt.Errorf("parse tcp dns response: %w", err)
		}
		if !hdr.Response || hdr.ID != txID {
			return nil, fmt.Errorf("mismatched tcp dns response (qr=%v id=0x%04x want=0x%04x)", hdr.Response, hdr.ID, txID)
		}
	}

	rcode, rawAddrs, err := extractARecords(resp)
	if err != nil {
		return nil, fmt.Errorf("extract A records: %w", err)
	}
	if rcode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("upstream returned rcode %s", rcode)
	}
	out := make([]netip.Addr, 0, len(rawAddrs))
	for _, a := range rawAddrs {
		u := a.Unmap()
		if !u.Is4() || supernetPrefix.Contains(u) {
			continue
		}
		out = append(out, u)
	}
	return out, nil
}

func exchangeUDP(
	ctx context.Context,
	srv physicalDNSServer,
	query []byte,
	dialFn func(ctx context.Context, network string, srv physicalDNSServer) (net.Conn, error),
) ([]byte, error) {
	conn, err := dialFn(ctx, "udp4", srv)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func exchangeTCP(
	ctx context.Context,
	srv physicalDNSServer,
	query []byte,
	dialFn func(ctx context.Context, network string, srv physicalDNSServer) (net.Conn, error),
) ([]byte, error) {
	conn, err := dialFn(ctx, "tcp4", srv)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := writeDNSMessageTCP(conn, query); err != nil {
		return nil, err
	}
	return readDNSMessageTCP(conn)
}

func randomTXID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		if id := binary.BigEndian.Uint16(b[:]); id != 0 {
			return id
		}
	}
	return 0x5d17
}

func isSkippedDirectDNS(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	u := addr.Unmap()
	if !u.Is4() {
		return true
	}
	if u.IsLoopback() || u.IsUnspecified() || u.IsMulticast() {
		return true
	}
	if u == tailscaleMagicDNS {
		return true
	}
	if supernetPrefix.Contains(u) {
		return true
	}
	return false
}

func isTunnelInterface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	return n == "lo" ||
		n == DefaultLinuxTunName ||
		strings.HasPrefix(n, "sw-local") ||
		strings.HasPrefix(n, "tun") ||
		strings.HasPrefix(n, "tailscale") ||
		strings.HasPrefix(n, "utun")
}

func parseResolvConf(content string) []physicalDNSServer {
	var out []physicalDNSServer
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addrStr := stripDNSTokenSuffix(fields[1])
		addr, err := netip.ParseAddr(addrStr)
		if err != nil || isSkippedDirectDNS(addr) {
			continue
		}
		out = append(out, physicalDNSServer{addr: addr.Unmap()})
	}
	return dedupPhysicalServers(out)
}

func parseResolvectlDNS(output string) []physicalDNSServer {
	var out []physicalDNSServer
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Link ") {
			continue
		}
		colonIdx := strings.Index(line, ":")
		if colonIdx < 0 {
			continue
		}
		header := line[:colonIdx]
		openIdx := strings.Index(header, "(")
		closeIdx := strings.Index(header, ")")
		if openIdx < 0 || closeIdx <= openIdx+1 {
			continue
		}
		ifName := strings.TrimSpace(header[openIdx+1 : closeIdx])
		if isTunnelInterface(ifName) {
			continue
		}
		for tok := range strings.FieldsSeq(line[colonIdx+1:]) {
			addrStr := stripDNSTokenSuffix(tok)
			addr, err := netip.ParseAddr(addrStr)
			if err != nil || isSkippedDirectDNS(addr) {
				continue
			}
			out = append(out, physicalDNSServer{addr: addr.Unmap(), iface: ifName})
		}
	}
	return dedupPhysicalServers(out)
}

func parseScutilDNS(output string) []physicalDNSServer {
	type resolverBlock struct {
		servers   []netip.Addr
		iface     string
		hasDomain bool
		scoped    bool
	}
	var blocks []resolverBlock
	var cur *resolverBlock

	flush := func() {
		if cur != nil {
			blocks = append(blocks, *cur)
			cur = nil
		}
	}

	inScopedSection := false
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "DNS configuration (for scoped queries)") {
			flush()
			inScopedSection = true
			continue
		}
		if strings.HasPrefix(trimmed, "DNS configuration") {
			flush()
			inScopedSection = false
			continue
		}
		if strings.HasPrefix(trimmed, "resolver #") {
			flush()
			cur = &resolverBlock{scoped: inScopedSection}
			continue
		}
		if cur == nil || trimmed == "" {
			continue
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch {
		case key == "domain":
			if val != "" {
				cur.hasDomain = true
			}
		case key == "if_index":
			if openIdx := strings.Index(val, "("); openIdx >= 0 {
				if closeIdx := strings.Index(val[openIdx+1:], ")"); closeIdx > 0 {
					cur.iface = strings.TrimSpace(val[openIdx+1 : openIdx+1+closeIdx])
				}
			}
		case strings.HasPrefix(key, "nameserver["):
			addrStr := stripDNSTokenSuffix(val)
			addr, err := netip.ParseAddr(addrStr)
			if err == nil && !isSkippedDirectDNS(addr) {
				cur.servers = append(cur.servers, addr.Unmap())
			}
		case key == "flags":
			if strings.Contains(val, "Scoped") {
				cur.scoped = true
			}
		}
	}
	flush()

	var withIface []physicalDNSServer
	var withoutIface []physicalDNSServer
	for _, b := range blocks {
		if b.hasDomain || len(b.servers) == 0 {
			continue
		}
		if isTunnelInterface(b.iface) {
			continue
		}
		for _, addr := range b.servers {
			srv := physicalDNSServer{addr: addr, iface: b.iface}
			if b.iface != "" {
				withIface = append(withIface, srv)
			} else {
				withoutIface = append(withoutIface, srv)
			}
		}
	}
	return dedupPhysicalServers(append(withIface, withoutIface...))
}

func stripDNSTokenSuffix(tok string) string {
	tok = strings.TrimSpace(tok)
	if idx := strings.Index(tok, "#"); idx >= 0 {
		tok = tok[:idx]
	}
	return strings.TrimSpace(tok)
}

func dedupPhysicalServers(in []physicalDNSServer) []physicalDNSServer {
	if len(in) == 0 {
		return nil
	}
	out := make([]physicalDNSServer, 0, len(in))
	for _, srv := range in {
		dup := slices.ContainsFunc(out, func(existing physicalDNSServer) bool {
			return existing.addr == srv.addr && existing.port == srv.port && existing.iface == srv.iface
		})
		if !dup {
			out = append(out, srv)
		}
	}
	return out
}
