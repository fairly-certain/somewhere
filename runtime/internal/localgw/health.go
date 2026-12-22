package localgw

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// healthProbeSuffix ends every name the health check asks for. RFC 6761 reserves
// .invalid, so no VPN and no public resolver can own one.
const healthProbeSuffix = ".localgw.invalid"

const healthProbeTimeout = 2 * time.Second

// dialHealthProbe opens the socket the live health check asks through: the operating
// system's own route to the responder, as any app on this computer would take.
func dialHealthProbe(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "udp4", addr)
}

// probeHealthLocked asks the local DNS responder for a name made up for this one check.
// An answer alone proves nothing: hotel and office networks answer DNS sent to any
// address, so a query that left the computer would still look healthy. The check passes
// only when the responder itself saw the name.
func (m *Manager) probeHealthLocked(ctx context.Context) error {
	if m.gw == nil {
		if m.disableOS {
			return nil
		}
		return errors.New("local gateway is not running")
	}

	var nonce [10]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("local DNS self-check nonce: %w", err)
	}
	txid := binary.BigEndian.Uint16(nonce[:2])
	probe := hex.EncodeToString(nonce[2:]) + healthProbeSuffix
	name, err := dnsmessage.NewName(probe + ".")
	if err != nil {
		return err
	}
	query, err := buildSingleQuery(txid, dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	if err != nil {
		return err
	}

	// With a real TUN attached, only a query through the operating system counts.
	if m.tunDev != nil && m.tunDev.Device() != nil {
		addr := net.JoinHostPort(m.cfg.DNSIP.String(), "53")
		if err := m.askLiveResponder(ctx, addr, txid, query); err != nil {
			return fmt.Errorf("SW_VPN_LOCAL_DNS_UNRESPONSIVE: %w", err)
		}
		if !m.gw.DNS().sawHealthProbe(probe) {
			return fmt.Errorf("SW_VPN_LOCAL_DNS_UNRESPONSIVE: this network answered for %s, so lookups are not reaching the local responder", addr)
		}
		return nil
	}

	// Mock-TUN unit test path: in-process self-check ensures the DNS handler is not wedged.
	resp, err := m.gw.DNS().HandleQuery(ctx, query)
	if err != nil {
		return fmt.Errorf("local DNS self-check failed: %w", err)
	}
	if len(resp) < 12 {
		return errors.New("local DNS self-check returned truncated response")
	}
	return nil
}

func (m *Manager) askLiveResponder(ctx context.Context, addr string, txid uint16, query []byte) error {
	probeCtx, cancel := context.WithTimeout(ctx, healthProbeTimeout)
	defer cancel()
	conn, err := m.dialProbe(probeCtx, addr)
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(query); err != nil {
		return fmt.Errorf("write %s: %w", addr, err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("read %s: %w", addr, err)
	}
	if n < 12 {
		return fmt.Errorf("truncated response from %s (%d bytes)", addr, n)
	}
	if got := binary.BigEndian.Uint16(buf[:2]); got != txid {
		return fmt.Errorf("mismatched txid from %s (got 0x%04x want 0x%04x)", addr, got, txid)
	}
	if buf[2]&0x80 == 0 {
		return fmt.Errorf("response from %s missing QR bit", addr)
	}
	return nil
}

// noteHealthProbe records a health-check name and reports whether qname is one. Such a
// name is answered here and never forwarded to a VPN's own DNS server.
func (h *DNSHandler) noteHealthProbe(qname string) bool {
	if !strings.HasSuffix(qname, healthProbeSuffix) {
		return false
	}
	h.lastProbe.Store(&qname)
	return true
}

func (h *DNSHandler) sawHealthProbe(name string) bool {
	last := h.lastProbe.Load()
	return last != nil && *last == name
}
