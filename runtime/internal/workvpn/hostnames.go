package workvpn

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DefaultUpstreamCacheTTL bounds how long the gateway's responder/proxy reuses a
// positive upstream A answer before querying work DNS again.
const DefaultUpstreamCacheTTL = 15 * time.Second

const (
	upstreamTotalTimeout        = 5 * time.Second
	upstreamFirstAttemptTimeout = 2 * time.Second
)

type clientPeerKey struct{}

// WithClientPeer attaches the querying client's IP address to ctx.
func WithClientPeer(ctx context.Context, client string) context.Context {
	if client == "" {
		return ctx
	}
	return context.WithValue(ctx, clientPeerKey{}, client)
}

// ClientPeer returns the querying client's IP address attached by ServeOn, if any.
func ClientPeer(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	client, _ := ctx.Value(clientPeerKey{}).(string)
	return client
}

func peerIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	switch v := addr.(type) {
	case *net.UDPAddr:
		if v != nil && v.IP != nil {
			return v.IP.String()
		}
	case *net.TCPAddr:
		if v != nil && v.IP != nil {
			return v.IP.String()
		}
	}
	raw := addr.String()
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().Unmap().String()
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return host
	}
	return raw
}

// Answer is one upstream A lookup made through the work VPN.
type Answer struct {
	RCode   dnsmessage.RCode
	Records []dnsmessage.Resource
	Addrs   []netip.Addr
}

func (a Answer) clone() Answer {
	return Answer{
		RCode:   a.RCode,
		Records: slices.Clone(a.Records),
		Addrs:   slices.Clone(a.Addrs),
	}
}

type cachedAnswer struct {
	answer  Answer
	expires time.Time
}

type inflightLookup struct {
	done    chan struct{}
	waiters int
	answer  Answer
	err     error
}

type upstreamState struct {
	ttl      time.Duration
	now      func() time.Time
	mu       sync.Mutex
	cache    map[string]cachedAnswer
	inflight map[string]*inflightLookup
}

func (s *upstreamState) clockNow() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Upstream queries the VPN DNS server with sockets that cannot leave through another interface.
type Upstream struct {
	Server netip.AddrPort
	Dial   func(ctx context.Context, network, address string) (net.Conn, error)
	// DialForName, when set, is preferred over Dial so multi-VPN gateways can select
	// the owning profile and its upstream DNS server per queried domain name.
	DialForName func(ctx context.Context, name, network, address string) (net.Conn, error)
	// DialForOwner, when set, is preferred over DialForName/Dial once a routing
	// owner identifier is selected so the DNS exchange dials through the exact
	// same owner whose cache key receives the answer.
	DialForOwner func(ctx context.Context, ownerID, network, address string) (net.Conn, error)
	// Owner, when set, returns the routing owner identifier (such as a multi-VPN
	// profile ID) for name so cached and singleflight lookups are scoped by
	// (owner, hostname) and never reuse an IP resolved under a previous owner.
	Owner func(name string) string
	state *upstreamState
}

// WithSingleflight returns a copy of u that coalesces concurrent LookupA calls for
// the same hostname onto a single upstream query without caching results across calls.
// Use this for DNS responders that must fail closed immediately when the tunnel drops.
func (u Upstream) WithSingleflight() Upstream {
	return u.WithCache(0)
}

// WithCache returns a copy of u backed by singleflight coalescing and a short positive
// TTL cache bounded by ttl. Concurrent callers for the same hostname share one upstream
// query; errors and negative answers are never cached.
func (u Upstream) WithCache(ttl time.Duration) Upstream {
	u.state = &upstreamState{
		ttl:      ttl,
		cache:    map[string]cachedAnswer{},
		inflight: map[string]*inflightLookup{},
	}
	return u
}

// ClearCache drops any cached positive answers held by u.
func (u Upstream) ClearCache() {
	if u.state == nil {
		return
	}
	u.state.mu.Lock()
	clear(u.state.cache)
	u.state.mu.Unlock()
}

// LookupA asks for the current A records through the work VPN. When constructed with
// WithCache, concurrent lookups for the same hostname coalesce and positive answers are
// briefly cached; transient UDP timeouts retry once within the 5s lookup budget.
func (u Upstream) LookupA(ctx context.Context, name string) (Answer, error) {
	if u.Owner != nil {
		owner := strings.TrimSpace(u.Owner(normalName(name)))
		if owner == "" {
			return u.lookupDirectForOwner(ctx, "", name)
		}
		return u.lookupAWithOwner(ctx, owner, name)
	}
	return u.lookupAWithOwner(ctx, "", name)
}

// LookupAForOwner resolves name using the caller-provided routing owner identifier
// for both cache/singleflight keying and DialForOwner dialing, eliminating any TOCTOU
// gap between owner resolution, DNS exchange, cache insertion, and TCP dialing.
func (u Upstream) LookupAForOwner(ctx context.Context, owner, name string) (Answer, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" && u.Owner != nil {
		return u.lookupDirectForOwner(ctx, "", name)
	}
	return u.lookupAWithOwner(ctx, owner, name)
}

func (u Upstream) lookupAWithOwner(ctx context.Context, owner, name string) (Answer, error) {
	if u.state == nil {
		return u.lookupDirectForOwner(ctx, owner, name)
	}
	norm := normalName(name)
	key := norm
	if owner != "" {
		key = owner + "\x00" + norm
	}
	now := u.state.clockNow()
	u.state.mu.Lock()
	if u.state.ttl > 0 {
		if entry, ok := u.state.cache[key]; ok {
			if now.Before(entry.expires) {
				u.state.mu.Unlock()
				return entry.answer.clone(), nil
			}
			delete(u.state.cache, key)
		}
	}
	if call, ok := u.state.inflight[key]; ok {
		call.waiters++
		u.state.mu.Unlock()
		select {
		case <-call.done:
			return call.answer.clone(), call.err
		case <-ctx.Done():
			return Answer{}, ctx.Err()
		}
	}
	call := &inflightLookup{done: make(chan struct{}), waiters: 1}
	u.state.inflight[key] = call
	u.state.mu.Unlock()

	go func() {
		lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), upstreamTotalTimeout)
		defer cancel()
		ans, err := u.lookupDirectForOwner(lookupCtx, owner, name)
		u.state.mu.Lock()
		delete(u.state.inflight, key)
		if err == nil && u.state.ttl > 0 && ans.RCode == dnsmessage.RCodeSuccess && len(ans.Addrs) > 0 {
			u.state.cache[key] = cachedAnswer{
				answer:  ans.clone(),
				expires: u.state.clockNow().Add(effectiveCacheTTL(u.state.ttl, ans.Records)),
			}
		}
		u.state.mu.Unlock()
		call.answer = ans
		call.err = err
		close(call.done)
	}()

	select {
	case <-call.done:
		return call.answer.clone(), call.err
	case <-ctx.Done():
		return Answer{}, ctx.Err()
	}
}

func effectiveCacheTTL(maxTTL time.Duration, records []dnsmessage.Resource) time.Duration {
	ttl := maxTTL
	for _, r := range records {
		if r.Header.Type == dnsmessage.TypeA && r.Header.TTL > 0 {
			recTTL := time.Duration(r.Header.TTL) * time.Second
			if recTTL < ttl {
				ttl = recTTL
			}
		}
	}
	if ttl < time.Second && maxTTL >= time.Second {
		return time.Second
	}
	return ttl
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (u Upstream) lookupDirectForOwner(ctx context.Context, owner, name string) (Answer, error) {
	fqdn, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return Answer{}, err
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Answer{}, err
	}
	question := dnsmessage.Question{Name: fqdn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{question}}).Pack()
	if err != nil {
		return Answer{}, err
	}
	totalCtx, totalCancel := context.WithTimeout(ctx, upstreamTotalTimeout)
	defer totalCancel()

	// Retry once on UDP timeout (2s first try, remainder up to 5s total) so a single
	// dropped packet across the OpenVPN tunnel recovers without failing the caller.
	firstCtx, firstCancel := context.WithTimeout(totalCtx, upstreamFirstAttemptTimeout)
	reply, err := u.exchange(firstCtx, owner, name, "udp", query)
	firstCancel()
	if err != nil && isTimeoutError(err) && totalCtx.Err() == nil {
		reply, err = u.exchange(totalCtx, owner, name, "udp", query)
	}
	if err == nil && reply.Truncated {
		reply, err = u.exchange(totalCtx, owner, name, "tcp", query)
	}
	if err != nil {
		return Answer{}, err
	}
	if reply.ID != binary.BigEndian.Uint16(id[:]) || !reply.Response || len(reply.Questions) != 1 || !strings.EqualFold(reply.Questions[0].Name.String(), fqdn.String()) || reply.Questions[0].Type != dnsmessage.TypeA {
		return Answer{}, errors.New("upstream DNS reply does not match the query")
	}
	answer := Answer{RCode: reply.RCode, Records: reply.Answers}
	for _, record := range reply.Answers {
		if a, ok := record.Body.(*dnsmessage.AResource); ok {
			answer.Addrs = append(answer.Addrs, netip.AddrFrom4(a.A))
		}
	}
	return answer, nil
}

func (u Upstream) exchange(ctx context.Context, owner, name, network string, query []byte) (*dnsmessage.Message, error) {
	var conn net.Conn
	var err error
	switch {
	case owner != "" && u.DialForOwner != nil:
		conn, err = u.DialForOwner(ctx, owner, network, u.Server.String())
	case u.DialForName != nil:
		conn, err = u.DialForName(ctx, name, network, u.Server.String())
	default:
		conn, err = u.Dial(ctx, network, u.Server.String())
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	var data []byte
	if network == "tcp" {
		frame, err := lengthPrefixed(query)
		if err != nil {
			return nil, err
		}
		if _, err := conn.Write(frame); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		data = make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, data); err != nil {
			return nil, err
		}
	} else {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		data = make([]byte, 4096)
		n, err := conn.Read(data)
		if err != nil {
			return nil, err
		}
		data = data[:n]
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(data); err != nil {
		return nil, err
	}
	return &reply, nil
}

// Responder answers hostname-rule queries. Every existing name gets its own synthetic
// address, including names on approved work routes: the gateway then ends each TCP
// connection itself, so its loss-tolerant congestion control covers the slow last leg.
type Responder struct {
	Config Config
	// Rules, when set, returns the current rules in place of Config's, so a gateway can
	// change its rules while it answers.
	Rules  func() Config
	Lookup func(ctx context.Context, name string) (Answer, error)
	Assign func(name string) (netip.Addr, error)
	// Direct, when set, reports that the person turned the work VPN off: rule names are
	// then answered as public DNS answers them, through Public, so they go direct instead
	// of failing.
	Direct func() bool
	Public func(ctx context.Context, name string) (Answer, error)
	// OnError, when set, is called when DNS resolution or synthetic address assignment fails.
	OnError func(name, stage string, err error)
	// OnErrorFrom, when set, is preferred over OnError and includes the querying client IP.
	OnErrorFrom func(name, stage, client string, err error)
	// OnBlocked, when set, is called when an upstream lookup fails while the VPN is enabled.
	OnBlocked func(name string)
	// OnBlockedFrom, when set, is preferred over OnBlocked and includes the querying client IP.
	OnBlockedFrom func(name, client string)
}

func (r Responder) reportError(ctx context.Context, name, stage string, err error) {
	if r.OnErrorFrom != nil {
		r.OnErrorFrom(name, stage, ClientPeer(ctx), err)
		return
	}
	if r.OnError != nil {
		r.OnError(name, stage, err)
	}
}

func (r Responder) reportBlocked(ctx context.Context, name string) {
	if r.OnBlockedFrom != nil {
		r.OnBlockedFrom(name, ClientPeer(ctx))
		return
	}
	if r.OnBlocked != nil {
		r.OnBlocked(name)
	}
}

// proxyTTL bounds how long clients keep the proxy answer after a rule changes.
const proxyTTL = 60

// directTTL bounds how long clients keep a public answer once the VPN is back on.
const directTTL = 30

// Respond builds a reply. AAAA, HTTPS, SVCB and other non-A types get empty NOERROR
// answers immediately without an upstream A lookup, so clients receive no IPv6 address
// or address hint that could bypass the proxy and non-A queries cannot amplify failures.
func (r Responder) Respond(ctx context.Context, packet []byte) ([]byte, error) {
	var query dnsmessage.Message
	if err := query.Unpack(packet); err != nil || query.Response || len(query.Questions) != 1 {
		return nil, errors.New("invalid DNS query")
	}
	q := query.Questions[0]
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionDesired: query.RecursionDesired, RecursionAvailable: true}, Questions: query.Questions}
	name := q.Name.String()
	rules := r.Config
	if r.Rules != nil {
		rules = r.Rules()
	}
	policy, _ := rules.RuleFor(name)
	if (policy != RuleStrict && policy != RulePreferVPN) || q.Class != dnsmessage.ClassINET {
		reply.RCode = dnsmessage.RCodeRefused
		return reply.Pack()
	}
	answerPublic := func() ([]byte, error) {
		answer, err := r.Public(ctx, name)
		switch {
		case err != nil:
			r.reportError(ctx, normalName(name), "direct", err)
			reply.RCode = dnsmessage.RCodeServerFailure
		case answer.RCode != dnsmessage.RCodeSuccess:
			reply.RCode = answer.RCode
		case q.Type == dnsmessage.TypeA:
			for _, addr := range answer.Addrs {
				reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: directTTL}, Body: &dnsmessage.AResource{A: addr.As4()}})
			}
		}
		return reply.Pack()
	}
	if r.Direct != nil && r.Public != nil && r.Direct() {
		return answerPublic()
	}
	if q.Type != dnsmessage.TypeA {
		return reply.Pack()
	}
	answer, err := r.Lookup(ctx, name)
	switch {
	case err != nil:
		if policy == RulePreferVPN && r.Public != nil {
			return answerPublic()
		}
		// Without the VPN there is no answer to give for strict rules, so clients fail instead of going direct.
		r.reportError(ctx, normalName(name), "upstream", err)
		r.reportBlocked(ctx, normalName(name))
		reply.RCode = dnsmessage.RCodeServerFailure
	case answer.RCode != dnsmessage.RCodeSuccess:
		reply.RCode = answer.RCode
	case len(answer.Addrs) == 0:
	default:
		proxy, err := r.Assign(name)
		if err != nil {
			r.reportError(ctx, normalName(name), "assign", err)
			reply.RCode = dnsmessage.RCodeServerFailure
			break
		}
		reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: proxyTTL}, Body: &dnsmessage.AResource{A: proxy.As4()}}}
	}
	return reply.Pack()
}

// Serve answers dnsmasq's forwarded queries on loopback UDP and TCP.
func (r Responder) Serve(ctx context.Context, address string) error {
	packets, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", address)
	if err != nil {
		return err
	}
	stream, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		_ = packets.Close()
		return err
	}
	return r.ServeOn(ctx, packets, stream)
}

// ServeOn answers queries on sockets the caller opened, such as a tailnet node's.
// It closes them when ctx ends.
func (r Responder) ServeOn(ctx context.Context, packets net.PacketConn, stream net.Listener) error {
	go func() { <-ctx.Done(); _ = packets.Close(); _ = stream.Close() }()
	go func() {
		for {
			conn, err := stream.Accept()
			if err != nil {
				return
			}
			go r.serveStream(ctx, conn)
		}
	}()
	buffer := make([]byte, 4096)
	for {
		n, peer, err := packets.ReadFrom(buffer)
		if err != nil {
			return unlessCancelled(ctx, err)
		}
		packet := append([]byte(nil), buffer[:n]...)
		client := peerIP(peer)
		go func() {
			reply, err := r.Respond(WithClientPeer(ctx, client), packet)
			if err == nil {
				_, _ = packets.WriteTo(reply, peer)
			}
		}()
	}
}

func (r Responder) serveStream(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return
	}
	packet := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, packet); err != nil {
		return
	}
	reply, err := r.Respond(WithClientPeer(ctx, peerIP(conn.RemoteAddr())), packet)
	if err != nil {
		return
	}
	if frame, err := lengthPrefixed(reply); err == nil {
		_, _ = conn.Write(frame)
	}
}

// lengthPrefixed frames a DNS message for TCP.
func lengthPrefixed(message []byte) ([]byte, error) {
	n := len(message)
	if n > math.MaxUint16 {
		return nil, errors.New("DNS message is too large for TCP framing")
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(n)), message...), nil
}

// unlessCancelled treats a listener closed by shutdown as a clean exit.
func unlessCancelled(ctx context.Context, err error) error {
	select {
	case <-ctx.Done():
		return nil
	default:
		return err
	}
}

// TailnetAddress returns the gateway's Tailscale IPv4, which serves rule DNS to clients.
func TailnetAddress() (netip.Addr, error) {
	iface, err := net.InterfaceByName("tailscale0")
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil && cgnat.Contains(prefix.Addr()) {
			return prefix.Addr(), nil
		}
	}
	return netip.Addr{}, errors.New("gateway has no Tailscale IPv4 address")
}
