package localgw

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsTypeHTTPS dnsmessage.Type = 65
	dnsTypeSVCB  dnsmessage.Type = 64

	defaultUpstreamDNSTimeout = 3 * time.Second
)

// DNSStats captures DNS responder counters.
type DNSStats struct {
	Queries            uint64
	AQueries           uint64
	AAAAQueries        uint64
	AAAAFallbackHits   uint64
	HTTPSQueries       uint64
	SVCBQueries        uint64
	DirectQueries      uint64
	ForwardedOther     uint64
	Refused            uint64
	ServFail           uint64
	MissingUpstreamDNS uint64
	ParseErrors        uint64
}

// DNSHandler implements the in-gVisor UDP and TCP DNS responder on 198.19.252.2:53.
type DNSHandler struct {
	router         LocalRouter
	book           *AddressBook
	ttl            uint32
	directTTL      uint32
	directResolver DirectResolver

	mu            sync.RWMutex
	directDomains []string
	lastError     string

	queries            atomic.Uint64
	aQueries           atomic.Uint64
	aaaaQueries        atomic.Uint64
	aaaaFallbackHits   atomic.Uint64
	httpsQueries       atomic.Uint64
	svcbQueries        atomic.Uint64
	directQueries      atomic.Uint64
	forwardedOther     atomic.Uint64
	refused            atomic.Uint64
	servFail           atomic.Uint64
	missingUpstreamDNS atomic.Uint64
	parseErrors        atomic.Uint64
	lastProbe          atomic.Pointer[string]
}

// NewDNSHandler constructs a DNSHandler bound to router and book.
func NewDNSHandler(router LocalRouter, book *AddressBook, ttl, directTTL uint32, direct DirectResolver) *DNSHandler {
	if ttl == 0 {
		ttl = DefaultDNSTTL
	}
	if directTTL == 0 {
		directTTL = DefaultDirectDNSTTL
	}
	if direct == nil {
		direct = defaultDirectResolver
	}
	return &DNSHandler{
		router:         router,
		book:           book,
		ttl:            ttl,
		directTTL:      directTTL,
		directResolver: direct,
	}
}

// SetDirectDomains replaces the configured direct-resolution exception domains.
func (h *DNSHandler) SetDirectDomains(domains []string) {
	norm := dedupSortedDomains(domains)
	h.mu.Lock()
	h.directDomains = norm
	h.mu.Unlock()
}

// LastError returns the most recent DNS error (for example SW_VPN_UPSTREAM_DNS_MISSING).
func (h *DNSHandler) LastError() string {
	h.mu.RLock()
	s := h.lastError
	h.mu.RUnlock()
	return s
}

func (h *DNSHandler) setLastError(msg string) {
	h.mu.Lock()
	h.lastError = msg
	h.mu.Unlock()
}

// Stats returns a snapshot of DNS handler counters.
func (h *DNSHandler) Stats() DNSStats {
	return DNSStats{
		Queries:            h.queries.Load(),
		AQueries:           h.aQueries.Load(),
		AAAAQueries:        h.aaaaQueries.Load(),
		AAAAFallbackHits:   h.aaaaFallbackHits.Load(),
		HTTPSQueries:       h.httpsQueries.Load(),
		SVCBQueries:        h.svcbQueries.Load(),
		DirectQueries:      h.directQueries.Load(),
		ForwardedOther:     h.forwardedOther.Load(),
		Refused:            h.refused.Load(),
		ServFail:           h.servFail.Load(),
		MissingUpstreamDNS: h.missingUpstreamDNS.Load(),
		ParseErrors:        h.parseErrors.Load(),
	}
}

func (h *DNSHandler) isDirectDomain(qname string) bool {
	if h.router != nil {
		for _, ep := range h.router.ProtectedEndpoints() {
			if epNorm := normalizeDomain(ep); epNorm != "" && qname == epNorm {
				return true
			}
		}
	}
	h.mu.RLock()
	direct := h.directDomains
	h.mu.RUnlock()
	for _, d := range direct {
		if domainMatches(qname, d) {
			return true
		}
	}
	return false
}

// HandleQuery processes a single RFC 1035 DNS wire query message.
func (h *DNSHandler) HandleQuery(ctx context.Context, raw []byte) ([]byte, error) {
	h.queries.Add(1)

	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		h.parseErrors.Add(1)
		return nil, fmt.Errorf("parse dns header: %w", err)
	}
	if hdr.Response {
		h.parseErrors.Add(1)
		return nil, fmt.Errorf("ignoring dns response id=%d", hdr.ID)
	}

	q, err := p.Question()
	if err != nil {
		h.parseErrors.Add(1)
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, dnsmessage.Question{}, dnsmessage.RCodeFormatError, false)
	}

	qname := normalizeDomain(q.Name.String())

	if h.noteHealthProbe(qname) {
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeRefused, true)
	}

	// Protected VPN endpoints and configured DirectDomains are always answered
	// publicly via the host direct resolver, never with a synthetic IP.
	if h.isDirectDomain(qname) {
		return h.handleDirectQuery(ctx, hdr, q, qname)
	}

	if h.router == nil {
		h.refused.Add(1)
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeRefused, true)
	}

	profileID, policyGen, err := h.router.RouteLocked(qname)
	if err != nil {
		h.refused.Add(1)
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeRefused, true)
	}

	switch q.Type {
	case dnsmessage.TypeA:
		h.aQueries.Add(1)
		return h.handleAdmittedA(ctx, hdr, q, qname, profileID, policyGen)
	case dnsmessage.TypeAAAA:
		h.aaaaQueries.Add(1)
		return buildEmptyNoError(hdr, q)
	case dnsTypeHTTPS:
		h.httpsQueries.Add(1)
		return buildEmptyNoError(hdr, q)
	case dnsTypeSVCB:
		h.svcbQueries.Add(1)
		return buildEmptyNoError(hdr, q)
	default:
		return h.handleAdmittedOther(ctx, raw, hdr, q, profileID, policyGen)
	}
}

func (h *DNSHandler) handleDirectQuery(ctx context.Context, hdr dnsmessage.Header, q dnsmessage.Question, qname string) ([]byte, error) {
	h.directQueries.Add(1)
	if q.Type != dnsmessage.TypeA || (q.Class != dnsmessage.ClassINET && q.Class != dnsmessage.ClassANY) {
		return buildEmptyNoError(hdr, q)
	}
	resolveCtx, cancel := context.WithTimeout(ctx, defaultUpstreamDNSTimeout)
	defer cancel()

	addrs, err := h.directResolver(resolveCtx, qname)
	if err != nil {
		h.servFail.Add(1)
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeServerFailure, true)
	}

	b := newSuccessResponseBuilder(hdr, q)
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	for _, a := range addrs {
		u := a.Unmap()
		// Never answer a protected endpoint or direct domain with a Layer 1 synthetic IP.
		if !u.Is4() || supernetPrefix.Contains(u) {
			continue
		}
		if err := b.AResource(dnsmessage.ResourceHeader{
			Name:  q.Name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   h.directTTL,
		}, dnsmessage.AResource{A: u.As4()}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func (h *DNSHandler) handleAdmittedA(
	ctx context.Context,
	hdr dnsmessage.Header,
	q dnsmessage.Question,
	qname string,
	profileID string,
	policyGen uint64,
) ([]byte, error) {
	upstream, err := h.router.UpstreamDNSForProfile(profileID)
	if err != nil {
		h.servFail.Add(1)
		if errors.Is(err, ErrNoCorporateDNS) || strings.Contains(err.Error(), CodeUpstreamDNSMissing) {
			h.missingUpstreamDNS.Add(1)
		}
		h.setLastError(err.Error())
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeServerFailure, true)
	}

	queryBytes, err := buildSingleQuery(hdr.ID, q)
	if err != nil {
		return nil, err
	}

	respBytes, err := h.forwardUpstream(ctx, profileID, policyGen, upstream, queryBytes)
	if err != nil {
		h.servFail.Add(1)
		h.setLastError(fmt.Sprintf("upstream DNS %s for profile %q failed: %v", upstream, profileID, err))
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeServerFailure, true)
	}

	rcode, resolvedIPs, parseErr := extractARecords(respBytes)
	if parseErr != nil {
		h.servFail.Add(1)
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeServerFailure, true)
	}
	h.setLastError("")

	if rcode != dnsmessage.RCodeSuccess {
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, rcode, true)
	}
	isAAAAFallback := false
	if len(resolvedIPs) == 0 {
		// No valid IPv4 answers: probe upstream AAAA so AAAA-only corporate
		// hosts remain reachable over a synthetic IPv4 bridge.
		aaaaQ := dnsmessage.Question{
			Name:  q.Name,
			Type:  dnsmessage.TypeAAAA,
			Class: dnsmessage.ClassINET,
		}
		aaaaQueryBytes, buildErr := buildSingleQuery(hdr.ID, aaaaQ)
		if buildErr != nil {
			h.servFail.Add(1)
			h.setLastError(fmt.Sprintf("build upstream AAAA fallback query for %q failed: %v", qname, buildErr))
			return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeServerFailure, true)
		}
		aaaaRespBytes, aaaaErr := h.forwardUpstream(ctx, profileID, policyGen, upstream, aaaaQueryBytes)
		if aaaaErr != nil {
			h.servFail.Add(1)
			h.setLastError(fmt.Sprintf("upstream DNS AAAA fallback %s for profile %q failed: %v", upstream, profileID, aaaaErr))
			return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeServerFailure, true)
		}
		aaaaRcode, resolvedIPv6s, aaaaParseErr := extractAAAARecords(aaaaRespBytes)
		if aaaaParseErr != nil {
			h.servFail.Add(1)
			h.setLastError(fmt.Sprintf("parse upstream DNS AAAA fallback %s for profile %q failed: %v", upstream, profileID, aaaaParseErr))
			return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeServerFailure, true)
		}
		if aaaaRcode != dnsmessage.RCodeSuccess || len(resolvedIPv6s) == 0 {
			return buildEmptyNoError(hdr, q)
		}
		resolvedIPs = resolvedIPv6s
		isAAAAFallback = true
	}

	// Revalidate route owner and policy generation after upstream I/O so an
	// in-flight response cannot poison AddressBook across a profile switch.
	curProfile, curGen, routeErr := h.router.RouteLocked(qname)
	if routeErr != nil || curProfile != profileID || curGen != policyGen {
		h.servFail.Add(1)
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeServerFailure, true)
	}

	synthIP, err := h.book.Allocate(qname, profileID, policyGen, resolvedIPs...)
	if err != nil {
		h.servFail.Add(1)
		h.setLastError(err.Error())
		return buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeServerFailure, true)
	}
	if isAAAAFallback {
		h.aaaaFallbackHits.Add(1)
	}

	b := newSuccessResponseBuilder(hdr, q)
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	if q.Class == dnsmessage.ClassINET || q.Class == dnsmessage.ClassANY {
		if err := b.AResource(dnsmessage.ResourceHeader{
			Name:  q.Name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   h.ttl,
		}, dnsmessage.AResource{A: synthIP.As4()}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func (h *DNSHandler) handleAdmittedOther(
	ctx context.Context,
	raw []byte,
	hdr dnsmessage.Header,
	q dnsmessage.Question,
	profileID string,
	policyGen uint64,
) ([]byte, error) {
	upstream, err := h.router.UpstreamDNSForProfile(profileID)
	if err != nil {
		if errors.Is(err, ErrNoCorporateDNS) || strings.Contains(err.Error(), CodeUpstreamDNSMissing) {
			h.missingUpstreamDNS.Add(1)
			h.setLastError(err.Error())
		}
		return buildEmptyNoError(hdr, q)
	}

	h.forwardedOther.Add(1)
	respBytes, err := h.forwardUpstream(ctx, profileID, policyGen, upstream, raw)
	if err != nil || len(respBytes) < 12 {
		return buildEmptyNoError(hdr, q)
	}
	// Verify the upstream packet parses cleanly before replying so we never emit corrupt DNS.
	var p dnsmessage.Parser
	if _, parseErr := p.Start(respBytes); parseErr != nil {
		return buildEmptyNoError(hdr, q)
	}
	out := make([]byte, len(respBytes))
	copy(out, respBytes)
	binary.BigEndian.PutUint16(out[:2], hdr.ID)
	return out, nil
}

func (h *DNSHandler) forwardUpstream(
	ctx context.Context,
	profileID string,
	policyGen uint64,
	upstream netip.Addr,
	query []byte,
) ([]byte, error) {
	dialCtx, cancel := context.WithTimeout(ctx, defaultUpstreamDNSTimeout)
	defer cancel()

	addr := net.JoinHostPort(upstream.Unmap().String(), "53")
	conn, err := h.router.DialHostViaLocked(dialCtx, profileID, policyGen, upstream.Unmap().String(), "udp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(defaultUpstreamDNSTimeout)
	if dl, ok := dialCtx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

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

func newSuccessResponseBuilder(hdr dnsmessage.Header, q dnsmessage.Question) *dnsmessage.Builder {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
		Authoritative:      true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(q)
	return &b
}

func buildEmptyNoError(hdr dnsmessage.Header, q dnsmessage.Question) ([]byte, error) {
	return newSuccessResponseBuilder(hdr, q).Finish()
}

func buildRCodeResponse(id uint16, rd bool, q dnsmessage.Question, rcode dnsmessage.RCode, includeQ bool) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 id,
		Response:           true,
		RecursionDesired:   rd,
		RecursionAvailable: rcode != dnsmessage.RCodeRefused,
		RCode:              rcode,
	})
	if includeQ {
		b.EnableCompression()
		if err := b.StartQuestions(); err != nil {
			return nil, err
		}
		if err := b.Question(q); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func buildSingleQuery(id uint16, q dnsmessage.Question) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:               id,
		RecursionDesired: true,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	return b.Finish()
}

func extractARecords(raw []byte) (dnsmessage.RCode, []netip.Addr, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return dnsmessage.RCodeServerFailure, nil, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return dnsmessage.RCodeServerFailure, nil, err
	}
	var addrs []netip.Addr
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return dnsmessage.RCodeServerFailure, nil, err
		}
		if ah.Type == dnsmessage.TypeA && ah.Class == dnsmessage.ClassINET {
			res, err := p.AResource()
			if err != nil {
				return dnsmessage.RCodeServerFailure, nil, err
			}
			addr := netip.AddrFrom4(res.A)
			if isSafeTargetIP(addr) {
				addrs = append(addrs, addr)
			}
			continue
		}
		if err := p.SkipAnswer(); err != nil {
			return dnsmessage.RCodeServerFailure, nil, err
		}
	}
	return hdr.RCode, addrs, nil
}

func extractAAAARecords(raw []byte) (dnsmessage.RCode, []netip.Addr, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return dnsmessage.RCodeServerFailure, nil, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return dnsmessage.RCodeServerFailure, nil, err
	}
	var addrs []netip.Addr
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return dnsmessage.RCodeServerFailure, nil, err
		}
		if ah.Type == dnsmessage.TypeAAAA && ah.Class == dnsmessage.ClassINET {
			res, err := p.AAAAResource()
			if err != nil {
				return dnsmessage.RCodeServerFailure, nil, err
			}
			addr := netip.AddrFrom16(res.AAAA).Unmap()
			if addr.Is6() && isSafeTargetIP(addr) {
				addrs = append(addrs, addr)
			}
			continue
		}
		if err := p.SkipAnswer(); err != nil {
			return dnsmessage.RCodeServerFailure, nil, err
		}
	}
	return hdr.RCode, addrs, nil
}

func readDNSMessageTCP(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func writeDNSMessageTCP(w io.Writer, msg []byte) error {
	if len(msg) > 0xffff {
		return fmt.Errorf("dns tcp response too large: %d", len(msg))
	}
	frame := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(msg))) // #nosec G115 -- checked <= 65535 above
	copy(frame[2:], msg)
	_, err := w.Write(frame)
	return err
}
