// Package netns isolates Linux VPN tunnels inside dedicated network namespaces
// (`sw-vpn-gw-<profile>`) while keeping the host's routing table and Tailscale
// untouched. The host-namespace `tsnet` gateway or `multivpn.Manager` dials
// across a 0600 Unix domain socket (`dial-bridge.sock`) into a lightweight bridge
// running inside the VPN namespace, achieving a kernel-enforced kill-switch and
// full overlapping-CIDR isolation.
package netns

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// IsolationMode describes how a local gateway isolates tunnel traffic from host routes.
type IsolationMode string

const (
	// IsolationNetns runs the tunnel inside a dedicated Linux network namespace and
	// bridges dials over a Unix domain socket (true kill-switch + overlapping CIDRs).
	IsolationNetns IsolationMode = "netns"
	// IsolationFwmark isolates tunnel sockets via Linux SO_MARK / policy routing rules.
	IsolationFwmark IsolationMode = "fwmark"
	// IsolationHost binds sockets directly to the host tunnel interface (macOS utun or fallback).
	IsolationHost IsolationMode = "host"
)

// NamespaceName returns the canonical Linux network namespace name for a VPN profile.
func NamespaceName(profileID string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(profileID)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	clean := strings.Trim(b.String(), "-")
	if clean == "" {
		clean = "default"
	}
	return "sw-vpn-gw-" + clean
}

const (
	maxHeaderBytes = 1024
	statusOK       = 0
	statusErr      = 1
)

type dialHeader struct {
	Network string `json:"network"`
	Address string `json:"address"`
}

// allowedNetwork rejects unix/raw/file networks so the bridge can only dial TCP/UDP targets
// inside the isolated VPN namespace.
func allowedNetwork(network string) bool {
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
		return true
	default:
		return false
	}
}

// ServeBridge listens on socketPath (0600) and dials every requested TCP/UDP target using
// dial (which defaults to net.Dialer.DialContext inside the current network namespace).
// When clientUID >= 0 and running as root, ownership of socketPath is handed to clientUID
// so an unprivileged host-namespace gateway can dial into the isolated namespace.
func ServeBridge(
	ctx context.Context,
	socketPath string,
	clientUID int,
	dial func(ctx context.Context, network, address string) (net.Conn, error),
) error {
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	cleaned := filepath.Clean(socketPath)
	if !filepath.IsAbs(cleaned) {
		return fmt.Errorf("bridge socket path %q must be absolute", socketPath)
	}
	if err := os.MkdirAll(filepath.Dir(cleaned), 0o700); err != nil {
		return err
	}
	_ = os.Remove(cleaned)
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", cleaned)
	if err != nil {
		return err
	}
	if err := os.Chmod(cleaned, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	if os.Geteuid() == 0 && clientUID >= 0 {
		if err := os.Chown(cleaned, clientUID, -1); err != nil {
			_ = ln.Close()
			return err
		}
	}
	return ServeBridgeOn(ctx, ln, cleaned, dial)
}

// ServeBridgeOn serves the cross-netns dial bridge on an already-listening Unix listener
// (closing and removing socketPath on ctx cancellation).
func ServeBridgeOn(
	ctx context.Context,
	ln net.Listener,
	socketPath string,
	dial func(ctx context.Context, network, address string) (net.Conn, error),
) error {
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		if socketPath != "" {
			_ = os.Remove(socketPath)
		}
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil //nolint:nilerr // clean listener shutdown on context cancellation or close
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			handleBridgeConn(ctx, c, dial)
		}(conn)
	}
}

func handleBridgeConn(ctx context.Context, client net.Conn, dial func(context.Context, string, string) (net.Conn, error)) {
	defer func() { _ = client.Close() }()
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	var hdrLen uint16
	if err := binary.Read(client, binary.BigEndian, &hdrLen); err != nil {
		return
	}
	if hdrLen == 0 || hdrLen > maxHeaderBytes {
		_ = writeBridgeStatus(client, statusErr, "invalid dial header length")
		return
	}
	raw := make([]byte, hdrLen)
	if _, err := io.ReadFull(client, raw); err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	var req dialHeader
	if err := json.Unmarshal(raw, &req); err != nil {
		_ = writeBridgeStatus(client, statusErr, "malformed dial header")
		return
	}
	if !allowedNetwork(req.Network) || strings.TrimSpace(req.Address) == "" {
		_ = writeBridgeStatus(client, statusErr, fmt.Sprintf("unsupported network %q or empty address", req.Network))
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	upstream, err := dial(dialCtx, req.Network, req.Address)
	cancel()
	if err != nil {
		_ = writeBridgeStatus(client, statusErr, err.Error())
		return
	}
	defer func() { _ = upstream.Close() }()

	if err := writeBridgeStatus(client, statusOK, ""); err != nil {
		return
	}
	if strings.HasPrefix(req.Network, "udp") {
		relayUDP(client, upstream)
		return
	}
	relayTCP(client, upstream)
}

func writeBridgeStatus(w io.Writer, code byte, msg string) error {
	if len(msg) > maxHeaderBytes {
		msg = msg[:maxHeaderBytes]
	}
	buf := make([]byte, 3+len(msg))
	buf[0] = code
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(msg))) // #nosec G115 -- msg capped at maxHeaderBytes (1024)
	copy(buf[3:], msg)
	_, err := w.Write(buf)
	return err
}

func relayTCP(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// relayUDP frames individual UDP datagrams with a 2-byte big-endian length prefix over
// the Unix stream socket so DNS and UDP boundaries are preserved intact.
func relayUDP(stream, dgram net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		defer func() {
			_ = dgram.Close()
			done <- struct{}{}
		}()
		br := bufio.NewReader(stream)
		var lenBuf [2]byte
		for {
			if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n == 0 {
				continue
			}
			pkt := make([]byte, n)
			if _, err := io.ReadFull(br, pkt); err != nil {
				return
			}
			if _, err := dgram.Write(pkt); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() {
			_ = stream.Close()
			done <- struct{}{}
		}()
		buf := make([]byte, 65535)
		var lenBuf [2]byte
		for {
			n, err := dgram.Read(buf)
			if err != nil {
				return
			}
			if n > 0xffff {
				continue
			}
			binary.BigEndian.PutUint16(lenBuf[:], uint16(n)) // #nosec G115 -- checked <= 65535 above
			if _, err := stream.Write(lenBuf[:]); err != nil {
				return
			}
			if _, err := stream.Write(buf[:n]); err != nil {
				return
			}
		}
	}()
	<-done
	<-done
}

// DialViaBridge dials network/address through a cross-netns bridge listening on socketPath.
// For UDP networks the returned net.Conn frames each Read/Write as one UDP datagram.
func DialViaBridge(ctx context.Context, socketPath, network, address string) (net.Conn, error) {
	if !allowedNetwork(network) {
		return nil, fmt.Errorf("netns bridge: unsupported network %q", network)
	}
	cleaned := filepath.Clean(socketPath)
	if !filepath.IsAbs(cleaned) {
		return nil, fmt.Errorf("netns bridge: socket path %q must be absolute", socketPath)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", cleaned)
	if err != nil {
		return nil, fmt.Errorf("netns bridge dial %s: %w", cleaned, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	payload, err := json.Marshal(dialHeader{Network: network, Address: address})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if len(payload) > maxHeaderBytes {
		_ = conn.Close()
		return nil, errors.New("netns bridge: dial header too large")
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload))) // #nosec G115 -- checked <= maxHeaderBytes (1024)
	copy(frame[2:], payload)
	if _, err := conn.Write(frame); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("netns bridge write header: %w", err)
	}
	var respHdr [3]byte
	if _, err := io.ReadFull(conn, respHdr[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("netns bridge read status: %w", err)
	}
	msgLen := int(binary.BigEndian.Uint16(respHdr[1:3]))
	if msgLen > maxHeaderBytes {
		_ = conn.Close()
		return nil, errors.New("netns bridge: malformed status length")
	}
	var msg string
	if msgLen > 0 {
		msgBytes := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, msgBytes); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("netns bridge read error message: %w", err)
		}
		msg = string(msgBytes)
	}
	_ = conn.SetDeadline(time.Time{})
	if respHdr[0] != statusOK {
		_ = conn.Close()
		if msg == "" {
			msg = "bridge dial failed"
		}
		return nil, errors.New(msg)
	}
	if strings.HasPrefix(network, "udp") {
		return &framedUDPConn{Conn: conn}, nil
	}
	return conn, nil
}

type framedUDPConn struct {
	net.Conn
	rmu sync.Mutex
	wmu sync.Mutex
}

func (c *framedUDPConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	var lenBuf [2]byte
	if _, err := io.ReadFull(c.Conn, lenBuf[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n <= len(p) {
		return io.ReadFull(c.Conn, p[:n])
	}
	tmp := make([]byte, n)
	if _, err := io.ReadFull(c.Conn, tmp); err != nil {
		return 0, err
	}
	return copy(p, tmp), nil
}

func (c *framedUDPConn) Write(p []byte) (int, error) {
	if len(p) > 0xffff {
		return 0, errors.New("udp datagram exceeds 65535 bytes")
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	buf := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(p))) // #nosec G115 -- checked <= 65535 above
	copy(buf[2:], p)
	if _, err := c.Conn.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}
