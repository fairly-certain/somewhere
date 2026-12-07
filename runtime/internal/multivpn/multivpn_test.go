package multivpn

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateWGKeyPair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()),
		base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
}

// startWireGuardPair spins up a REAL encrypted WireGuard server + client pair
// completely in userspace over loopback UDP (zero root, zero host TUN device),
// serving banner on TCP serverIP:8080 inside the tunnel.
func startWireGuardPair(
	t *testing.T,
	profile ProfileConfig,
	clientIP, serverIP string,
	banner string,
) (*WireGuardTunnel, func()) {
	t.Helper()
	clientPriv, clientPub := generateWGKeyPair(t)
	serverPriv, serverPub := generateWGKeyPair(t)

	serverConf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/24

[Peer]
PublicKey = %s
AllowedIPs = %s/32
`, serverPriv, serverIP, clientPub, clientIP)
	sCfg, err := ParseWireGuardConfig(serverConf)
	if err != nil {
		t.Fatalf("parse server conf: %v", err)
	}
	serverProfile := ProfileConfig{ID: profile.ID + "-srv", Driver: DriverWireGuard}
	serverTun, err := NewWireGuardTunnel(serverProfile, sCfg)
	if err != nil {
		t.Fatalf("start server wg: %v", err)
	}
	srvPort, err := serverTun.ListenPort()
	if err != nil {
		_ = serverTun.Close()
		t.Fatalf("server listen port: %v", err)
	}
	srvAddr := netip.MustParseAddrPort(serverIP + ":8080")
	ln, err := serverTun.Net().ListenTCPAddrPort(srvAddr)
	if err != nil {
		_ = serverTun.Close()
		t.Fatalf("server netstack listen %s: %v", srvAddr, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, banner+"\n")
			}(c)
		}
	}()

	// Configure client without an endpoint first so it sends no handshake packet
	// before serverTun knows clientTun's UDP port (tailscale/wireguard-go disables
	// automatic endpoint roaming, so an early handshake would be dropped and stall
	// for WireGuard's 5s RekeyTimeout).
	clientConf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/24

[Peer]
PublicKey = %s
AllowedIPs = %s/24
`, clientPriv, clientIP, serverPub, serverIP)
	cCfg, err := ParseWireGuardConfig(clientConf)
	if err != nil {
		_ = ln.Close()
		_ = serverTun.Close()
		t.Fatalf("parse client conf: %v", err)
	}
	clientTun, err := NewWireGuardTunnel(profile, cCfg)
	if err != nil {
		_ = ln.Close()
		_ = serverTun.Close()
		t.Fatalf("start client wg: %v", err)
	}
	clientPort, err := clientTun.ListenPort()
	if err != nil {
		_ = clientTun.Close()
		_ = ln.Close()
		_ = serverTun.Close()
		t.Fatalf("client listen port: %v", err)
	}
	clientPubHex, err := decodeWGKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}
	serverPubHex, err := decodeWGKey(serverPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := serverTun.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%d\n", clientPubHex, clientPort)); err != nil {
		_ = clientTun.Close()
		_ = ln.Close()
		_ = serverTun.Close()
		t.Fatalf("set server peer endpoint: %v", err)
	}
	if err := clientTun.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%d\n", serverPubHex, srvPort)); err != nil {
		_ = clientTun.Close()
		_ = ln.Close()
		_ = serverTun.Close()
		t.Fatalf("set client peer endpoint: %v", err)
	}
	cleanup := func() {
		_ = clientTun.Close()
		_ = ln.Close()
		_ = serverTun.Close()
	}
	return clientTun, cleanup
}

// domainAwareTunnel wraps a WireGuardTunnel with static test DNS records so
// domain-routed HTTP CONNECT and SOCKS5 tests resolve names inside the tunnel.
type domainAwareTunnel struct {
	*WireGuardTunnel
	hosts map[string]string
}

func (d *domainAwareTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err == nil {
		if ip, ok := d.hosts[strings.ToLower(host)]; ok {
			address = net.JoinHostPort(ip, port)
		}
	}
	return d.WireGuardTunnel.DialContext(ctx, network, address)
}

func readViaHTTPConnect(t *testing.T, ctx context.Context, proxyAddr, target string) string {
	t.Helper()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial http proxy %s: %v", proxyAddr, err)
	}
	defer func() { _ = conn.Close() }()
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT status: %v", err)
	}
	if !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT %s failed: %q", target, statusLine)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	body, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read tunnel payload from %s: %v", target, err)
	}
	return strings.TrimSpace(body)
}

func readViaSOCKS5(t *testing.T, ctx context.Context, proxyAddr, target string) string {
	t.Helper()
	conn, err := dialViaSOCKS5(ctx, proxyAddr, target)
	if err != nil {
		t.Fatalf("socks5 dial %s: %v", target, err)
	}
	defer func() { _ = conn.Close() }()
	body, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read socks5 payload from %s: %v", target, err)
	}
	return strings.TrimSpace(body)
}

func TestSimultaneousOverlappingWireGuardVPNsAndSwitching(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Both VPN A and VPN B use the EXACT SAME overlapping 10.99.0.0/24 subnet
	// and identical peer address 10.99.0.1:8080!
	profA := ProfileConfig{
		ID:       "corp-a",
		Driver:   DriverWireGuard,
		Domains:  []string{"corp-a.internal"},
		Routes:   []string{"10.99.0.0/24"},
		Priority: 10,
		Enabled:  true,
	}
	profB := ProfileConfig{
		ID:       "corp-b",
		Driver:   DriverWireGuard,
		Domains:  []string{"corp-b.internal"},
		Routes:   []string{"10.99.0.0/24"},
		Priority: 20,
		Enabled:  true,
	}

	wgA, stopA := startWireGuardPair(t, profA, "10.99.0.2", "10.99.0.1", "hello-from-corp-a")
	defer stopA()
	wgB, stopB := startWireGuardPair(t, profB, "10.99.0.2", "10.99.0.1", "hello-from-corp-b")
	defer stopB()

	mgr := NewManager()
	if err := mgr.Add(profA); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Add(profB); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("corp-a", &domainAwareTunnel{
		WireGuardTunnel: wgA,
		hosts:           map[string]string{"api.corp-a.internal": "10.99.0.1"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("corp-b", &domainAwareTunnel{
		WireGuardTunnel: wgB,
		hosts:           map[string]string{"api.corp-b.internal": "10.99.0.1"},
	}); err != nil {
		t.Fatal(err)
	}

	var lc net.ListenConfig
	httpLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ServeHTTPConnect(ctx, httpLn, mgr.DialContext) }()

	socksLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ServeSOCKS5(ctx, socksLn, mgr.DialContext) }()

	// Dedicated per-VPN SOCKS5 listener pinned to corp-a (even for raw overlapping IP 10.99.0.1).
	pinnedALn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = ServeSOCKS5(ctx, pinnedALn, func(dctx context.Context, network, addr string) (net.Conn, error) {
			return mgr.DialVia(dctx, "corp-a", network, addr)
		})
	}()

	// 1. Simultaneous domain-routed traffic over unified HTTP CONNECT and SOCKS5 proxies.
	if got := readViaHTTPConnect(t, ctx, httpLn.Addr().String(), "api.corp-a.internal:8080"); got != "hello-from-corp-a" {
		t.Fatalf("http connect corp-a = %q", got)
	}
	if got := readViaHTTPConnect(t, ctx, httpLn.Addr().String(), "api.corp-b.internal:8080"); got != "hello-from-corp-b" {
		t.Fatalf("http connect corp-b = %q", got)
	}
	if got := readViaSOCKS5(t, ctx, socksLn.Addr().String(), "api.corp-a.internal:8080"); got != "hello-from-corp-a" {
		t.Fatalf("socks5 corp-a = %q", got)
	}
	if got := readViaSOCKS5(t, ctx, socksLn.Addr().String(), "api.corp-b.internal:8080"); got != "hello-from-corp-b" {
		t.Fatalf("socks5 corp-b = %q", got)
	}

	// 2. Overlapping raw IP 10.99.0.1:8080 routes by priority (corp-b = 20) on unified router,
	//    while the pinned listener reaches corp-a's 10.99.0.1:8080 simultaneously.
	if got := readViaSOCKS5(t, ctx, socksLn.Addr().String(), "10.99.0.1:8080"); got != "hello-from-corp-b" {
		t.Fatalf("unified overlapping IP = %q", got)
	}
	if got := readViaSOCKS5(t, ctx, pinnedALn.Addr().String(), "10.99.0.1:8080"); got != "hello-from-corp-a" {
		t.Fatalf("pinned corp-a overlapping IP = %q", got)
	}

	// 3. Switch default VPN dynamically and turn corp-a off while corp-b stays live.
	if err := mgr.SwitchDefault("corp-b"); err != nil {
		t.Fatal(err)
	}
	if mgr.DefaultID() != "corp-b" {
		t.Fatalf("default = %q", mgr.DefaultID())
	}
	if err := mgr.Down("corp-a"); err != nil {
		t.Fatal(err)
	}
	stA, err := mgr.Status("corp-a")
	if err != nil || stA.State != StateOff {
		t.Fatalf("corp-a status = %+v err=%v", stA, err)
	}
	if got := readViaSOCKS5(t, ctx, socksLn.Addr().String(), "api.corp-b.internal:8080"); got != "hello-from-corp-b" {
		t.Fatalf("corp-b after corp-a down = %q", got)
	}
}

func TestControlSocketListsAndTogglesVPNs(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mgr := NewManager()
	if err := mgr.Add(ProfileConfig{ID: "work", Driver: DriverOpenVPN, Domains: []string{"corp.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Add(ProfileConfig{ID: "client-b", Driver: DriverWireGuard, Domains: []string{"client-b.internal"}}); err != nil {
		t.Fatal(err)
	}

	sock := filepath.Join(t.TempDir(), "multi.sock")
	go func() { _ = ServeControl(ctx, sock, mgr) }()

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", sock)
			},
		},
	}

	var resp *http.Response
	var err error
	for range 50 {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/vpns", http.NoBody)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("control socket never came up")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err != nil {
		t.Fatalf("GET /v1/vpns: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var listResp struct {
		Default string         `json:"default"`
		VPNs    []TunnelStatus `json:"vpns"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.VPNs) != 2 {
		t.Fatalf("want 2 vpns, got %d", len(listResp.VPNs))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/control",
		strings.NewReader(`{"action":"switch-default","vpn":"client-b"}`))
	if err != nil {
		t.Fatal(err)
	}
	swResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = swResp.Body.Close() }()
	if swResp.StatusCode != http.StatusOK || mgr.DefaultID() != "client-b" {
		t.Fatalf("switch-default status=%d default=%q", swResp.StatusCode, mgr.DefaultID())
	}
}

type stubTunnel struct {
	id      string
	driver  DriverKind
	dialed  string
	closed  bool
	backend string
}

func (s *stubTunnel) Status() TunnelStatus {
	return TunnelStatus{ID: s.id, Driver: s.driver, State: StateConnected}
}
func (s *stubTunnel) LookupHost(_ context.Context, _ string) ([]string, error) {
	return []string{"127.0.0.1"}, nil
}
func (s *stubTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	s.dialed = addr
	var d net.Dialer
	return d.DialContext(ctx, network, s.backend)
}
func (s *stubTunnel) Close() error {
	s.closed = true
	return nil
}

func TestRegisterDriverOverridesFactory(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_, _ = conn.Write([]byte("custom-driver-ok"))
			_ = conn.Close()
		}
	}()

	var created *stubTunnel
	mgr := NewManager()
	mgr.RegisterDriver(DriverOpenVPN, func(_ context.Context, profile ProfileConfig) (Tunnel, error) {
		created = &stubTunnel{id: profile.ID, driver: profile.Driver, backend: ln.Addr().String()}
		return created, nil
	})
	if err := mgr.Add(ProfileConfig{ID: "custom", Driver: DriverOpenVPN, Domains: []string{"custom.internal"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Up(ctx, "custom"); err != nil {
		t.Fatal(err)
	}
	conn, err := mgr.DialContext(ctx, "tcp", "svc.custom.internal:443")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(data) != "custom-driver-ok" {
		t.Fatalf("got %q err=%v", string(data), err)
	}
	if created == nil || created.dialed != "svc.custom.internal:443" {
		t.Fatalf("unexpected stub state: %+v", created)
	}
	if err := mgr.Down("custom"); err != nil {
		t.Fatal(err)
	}
	if !created.closed {
		t.Fatal("expected custom tunnel to close on Down")
	}
}

type stubInteractiveTunnel struct {
	stubTunnel
	state           TunnelState
	attemptID       string
	challengePrompt string
	receivedCode    string
}

func (s *stubInteractiveTunnel) Status() TunnelStatus {
	return TunnelStatus{
		ID:              s.id,
		Driver:          s.driver,
		State:           s.state,
		AttemptID:       s.attemptID,
		ChallengePrompt: s.challengePrompt,
	}
}

func (s *stubInteractiveTunnel) SubmitCode(attemptID, code string) error {
	if attemptID != "" && attemptID != s.attemptID {
		return errors.New("stale attempt")
	}
	s.receivedCode = code
	s.state = StateConnected
	s.attemptID = ""
	return nil
}

func TestUpsertRemoveAndSubmitCode(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mgr := NewManager()
	var active *stubInteractiveTunnel
	mgr.RegisterDriver(DriverOpenVPN, func(_ context.Context, profile ProfileConfig) (Tunnel, error) {
		active = &stubInteractiveTunnel{
			stubTunnel:      stubTunnel{id: profile.ID, driver: profile.Driver},
			state:           StateNeedsCode,
			attemptID:       "att-42",
			challengePrompt: "Enter authenticator code",
		}
		return active, nil
	})

	if err := mgr.Upsert(ProfileConfig{
		ID:      "corp",
		Driver:  DriverOpenVPN,
		MFAMode: "otp_prompt",
		Domains: []string{"corp.internal"},
	}); err != nil {
		t.Fatal(err)
	}
	st, err := mgr.Up(ctx, "corp")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateNeedsCode || st.AttemptID != "att-42" {
		t.Fatalf("want needs_code att-42, got %+v", st)
	}
	st2, err := mgr.SubmitCode("corp", "att-42", "654321")
	if err != nil {
		t.Fatal(err)
	}
	if st2.State != StateConnected || active.receivedCode != "654321" {
		t.Fatalf("want connected after submit-code, got %+v (code=%q)", st2, active.receivedCode)
	}
	if err := mgr.Remove("corp"); err != nil {
		t.Fatal(err)
	}
	if !active.closed {
		t.Fatal("expected tunnel to close on Remove")
	}
	if len(mgr.List()) != 0 {
		t.Fatalf("want 0 profiles after Remove, got %d", len(mgr.List()))
	}
}

func TestParseCRV1ChallengeAndMgmtTransitions(t *testing.T) {
	t.Parallel()
	stateID, prompt := parseCRV1Challenge("CRV1:R,E:abc123:dXNlcg==:Enter Google Authenticator Code")
	if stateID != "abc123" || prompt != "Enter Google Authenticator Code" {
		t.Fatalf("unexpected CRV1 parse: stateID=%q prompt=%q", stateID, prompt)
	}

	tun := &OpenVPNTunnel{
		profile: ProfileConfig{ID: "work", Driver: DriverOpenVPN, MFAMode: "static_challenge"},
		status:  TunnelStatus{ID: "work", Driver: DriverOpenVPN, State: StateConnecting},
	}
	tun.handleMgmtLine(">PASSWORD:Need 'Auth' username/password CRV1:R,E:st99:dXNlcg==:Enter 6-digit OTP")
	st := tun.Status()
	if st.State != StateNeedsCode || st.AttemptID == "" || st.ChallengePrompt != "Enter 6-digit OTP" {
		t.Fatalf("expected needs_code from CRV1 prompt, got %+v", st)
	}
	tun.handleMgmtLine(">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.5,203.0.113.10,1194")
	st = tun.Status()
	if st.State != StateConnected || len(st.Addresses) != 1 || st.Addresses[0] != "10.8.0.5" {
		t.Fatalf("expected connected with IP 10.8.0.5, got %+v", st)
	}
}

func TestOpenVPNAutoMFAPromptsWhenPasswordEmptyAndFormatsUTUNError(t *testing.T) {
	t.Parallel()
	authPath := filepath.Join(t.TempDir(), "auth.json")
	if err := os.WriteFile(authPath, []byte(`{"username":"alice"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := net.Pipe()
	defer func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	}()
	var gotLines strings.Builder
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		buf := make([]byte, 512)
		for {
			n, err := serverConn.Read(buf)
			if n > 0 {
				gotLines.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	tun := &OpenVPNTunnel{
		profile:  ProfileConfig{ID: "work", Driver: DriverOpenVPN, MFAMode: "auto", AuthFile: authPath},
		mgmtConn: clientConn,
		status:   TunnelStatus{ID: "work", Driver: DriverOpenVPN, State: StateConnecting},
	}
	tun.handleMgmtLine(">PASSWORD:Need 'Auth' username/password")
	st := tun.Status()
	if st.State != StateNeedsCode || st.AttemptID == "" {
		t.Fatalf("expected needs_code for auto MFA with empty password, got %+v", st)
	}
	if err := tun.SubmitCode(st.AttemptID, "123456"); err != nil {
		t.Fatalf("SubmitCode: %v", err)
	}
	_ = clientConn.Close()
	<-doneRead
	sent := gotLines.String()
	if !strings.Contains(sent, `username "Auth" "alice"`) || !strings.Contains(sent, `password "Auth" "123456"`) {
		t.Fatalf("unexpected mgmt auth lines: %q", sent)
	}

	msg := formatOpenVPNFailure(
		"2026-12-03 14:08:12 Opening utun8 failed (connect(AF_SYS_CONTROL)): Operation not permitted (errno=1)\n",
		"exit status 1",
		"/opt/homebrew/sbin/openvpn",
	)
	if !strings.Contains(msg, "sudo sw admin vpn multi-helper install") {
		t.Fatalf("expected actionable multi-helper hint, got %q", msg)
	}
}

func TestPrepareOpenVPNRuntimeConfigResolvesRemoteAndEnforcesAEADPolicy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := filepath.Join(dir, "config.ovpn")
	raw := "client\ndev tun\nremote vpn.example.com 1194 udp\nredirect-gateway def1 bypass-dhcp\nblock-outside-dns\ncipher AES-256-GCM\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END CERTIFICATE-----\n</ca>\n"
	if err := os.WriteFile(src, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	resolver := func(_ context.Context, host string) (string, error) {
		if host != "vpn.example.com" {
			t.Fatalf("unexpected resolve host %q", host)
		}
		return "203.0.113.42", nil
	}

	// Legacy CBC config must be rejected at launch as well as import.
	legacySrc := filepath.Join(dir, "legacy.ovpn")
	if err := os.WriteFile(legacySrc, []byte("client\ndev tun\nremote vpn.example.com 1194 udp\ncipher AES-256-CBC\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareOpenVPNRuntimeConfig(context.Background(), legacySrc, dir, "", resolver); err == nil {
		t.Fatalf("expected prepareOpenVPNRuntimeConfig to reject legacy AES-256-CBC")
	}

	// Default / split_gateway strips redirect-gateway and adds pull-filters (without route-nopull).
	launchPath, tempPath, err := prepareOpenVPNRuntimeConfig(context.Background(), src, dir, "", resolver)
	if err != nil {
		t.Fatalf("prepareOpenVPNRuntimeConfig split_gateway: %v", err)
	}
	if tempPath == "" || launchPath != tempPath {
		t.Fatalf("expected rewritten runtime config path, got launch=%q temp=%q", launchPath, tempPath)
	}
	got, err := os.ReadFile(launchPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, want := range []string{
		"remote 203.0.113.42 1194 udp",
		"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA",
		"data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
		"allow-compression no",
		"tls-version-min 1.2",
		"auth SHA256",
		`pull-filter ignore "compress"`,
		`pull-filter ignore "comp-lzo"`,
		`pull-filter ignore "redirect-gateway"`,
		`pull-filter ignore "route-ipv6"`,
		`pull-filter ignore "ifconfig-ipv6"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("split_gateway runtime config missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "redirect-gateway def1 bypass-dhcp") || strings.Contains(text, "block-outside-dns") {
		t.Fatalf("split_gateway should strip redirect-gateway/block-outside-dns:\n%s", text)
	}
	if strings.Contains(text, "\nroute-nopull") {
		t.Fatalf("split_gateway should not inject route-nopull:\n%s", text)
	}

	// proxy_only adds route-nopull in addition to stripping redirect-gateway.
	proxyLaunch, _, err := prepareOpenVPNRuntimeConfig(context.Background(), src, dir, RoutingProxyOnly, resolver)
	if err != nil {
		t.Fatalf("prepareOpenVPNRuntimeConfig proxy_only: %v", err)
	}
	proxyText, err := os.ReadFile(proxyLaunch)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(proxyText), "\nroute-nopull") {
		t.Fatalf("proxy_only missing route-nopull:\n%s", string(proxyText))
	}

	// full_tunnel preserves redirect-gateway and does not filter it.
	fullLaunch, _, err := prepareOpenVPNRuntimeConfig(context.Background(), src, dir, RoutingFullTunnel, resolver)
	if err != nil {
		t.Fatalf("prepareOpenVPNRuntimeConfig full_tunnel: %v", err)
	}
	fullBytes, err := os.ReadFile(fullLaunch)
	if err != nil {
		t.Fatal(err)
	}
	fullText := string(fullBytes)
	if !strings.Contains(fullText, "\nredirect-gateway def1 bypass-dhcp\n") {
		t.Fatalf("full_tunnel must preserve redirect-gateway:\n%s", fullText)
	}
	if strings.Contains(fullText, `pull-filter ignore "redirect-gateway"`) {
		t.Fatalf("full_tunnel must not add pull-filter ignore redirect-gateway:\n%s", fullText)
	}
}

func TestFindOpenVPNBinaryPrecedenceAndRuntimePasswordNotSerialized(t *testing.T) {
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "sw-openvpn")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := findOpenVPNBinary(fakeBin)
	if err != nil || got != fakeBin {
		t.Fatalf("expected explicit override %q, got %q err=%v", fakeBin, got, err)
	}
	if _, err := findOpenVPNBinary(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error for missing explicit openvpn_binary")
	}

	t.Setenv("SOMEWHERE_OPENVPN_BIN", fakeBin)
	got, err = findOpenVPNBinary("")
	if err != nil || got != fakeBin {
		t.Fatalf("expected env override %q, got %q err=%v", fakeBin, got, err)
	}

	// RuntimePassword must never serialize to JSON or disk, yet must feed loadAuth().
	prof := ProfileConfig{
		ID:              "work",
		Driver:          DriverOpenVPN,
		RoutingMode:     RoutingSplitGateway,
		RuntimePassword: "ephemeral-secret-pw",
	}
	encoded, err := json.Marshal(prof)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "ephemeral-secret-pw") {
		t.Fatalf("RuntimePassword leaked into JSON: %s", string(encoded))
	}
	tun := &OpenVPNTunnel{profile: prof}
	if gotAuth := tun.loadAuth(); gotAuth.Password != "ephemeral-secret-pw" {
		t.Fatalf("expected RuntimePassword in loadAuth(), got %+v", gotAuth)
	}
}
