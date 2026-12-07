package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/builtin"
	"github.com/fairly-certain/somewhere-net/pkg/driver/openvpn"
	"github.com/fairly-certain/somewhere-net/pkg/driver/wireguard"
	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/router"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/tsgateway"
)

func TestNativeSocketServesVersionGatewayAndMissingVPNsConfig(t *testing.T) {
	t.Parallel()

	tmpDir, err := os.MkdirTemp("/tmp", "swnetd-nat-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	sockPath := filepath.Join(tmpDir, "control.sock")
	stateDir := filepath.Join(tmpDir, "state")
	missingVPNs := filepath.Join(tmpDir, "does-not-exist", "vpns.yaml")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer
	done := make(chan error, 1)
	go func() {
		// Explicitly pass nonexistent --vpns-config and omit --compat-vpnd.
		done <- run(ctx, []string{
			"serve",
			"--socket", sockPath,
			"--state-dir", stateDir,
			"--run-dir", tmpDir,
			"--vpns-config", missingVPNs,
		}, &stdout, &stderr)
	}()

	waitForSocket(t, sockPath, done, 3*time.Second)

	client := netapi.NewUnixClient(sockPath)
	hello, err := client.Hello(ctx)
	if err != nil {
		t.Fatalf("Hello: %v", err)
	}
	if got := hello.Drivers["tailscale"].Validation; got != driver.ValidationRealHandshake {
		t.Fatalf("tailscale validation = %q, want %q", got, driver.ValidationRealHandshake)
	}

	httpClient := unixHTTPClient(sockPath)

	verResp, err := httpClient.Get("http://unix/v1/version")
	if err != nil {
		t.Fatalf("native GET /v1/version: %v", err)
	}
	defer func() { _ = verResp.Body.Close() }()
	if verResp.StatusCode != http.StatusOK {
		t.Fatalf("native /v1/version status = %d, want 200", verResp.StatusCode)
	}
	var ver netapi.CompatVersionInfo
	if err := json.NewDecoder(verResp.Body).Decode(&ver); err != nil {
		t.Fatalf("decode native /v1/version: %v", err)
	}
	if ver.Protocol != 2 {
		t.Fatalf("native /v1/version protocol = %d, want 2", ver.Protocol)
	}

	gwResp, err := httpClient.Get("http://unix/v1/gateway")
	if err != nil {
		t.Fatalf("native GET /v1/gateway: %v", err)
	}
	defer func() { _ = gwResp.Body.Close() }()
	if gwResp.StatusCode != http.StatusOK {
		t.Fatalf("native /v1/gateway status = %d, want 200", gwResp.StatusCode)
	}
	var gwStatus tsgateway.Status
	if err := json.NewDecoder(gwResp.Body).Decode(&gwStatus); err != nil {
		t.Fatalf("decode native /v1/gateway: %v", err)
	}
	if gwStatus.Enabled || gwStatus.Placement != tsgateway.PlacementOff {
		t.Fatalf("unexpected native /v1/gateway status: %+v", gwStatus)
	}

	// Native POST /v1/gateway/verify must still hit sw.net.v1 server handler.
	verifyResp, err := httpClient.Post("http://unix/v1/gateway/verify", "application/json", http.NoBody)
	if err != nil {
		t.Fatalf("native POST /v1/gateway/verify: %v", err)
	}
	defer func() { _ = verifyResp.Body.Close() }()
	if verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("native POST /v1/gateway/verify status = %d, want 200", verifyResp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("daemon exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not shut down cleanly")
	}
}

func TestHydrateLegacyVPNsRestartRehydrationGhostCleanupAndStripping(t *testing.T) {
	t.Parallel()

	tmpDir, err := os.MkdirTemp("/tmp", "swnetd-rehyd-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	wgSentinel := strings.Repeat("A", 43) + "="
	const ovpnSentinel = "OVPN-FILE-SENTINEL-DO-NOT-PERSIST"
	const commentSentinel = "COMMENTED-SENTINEL-DO-NOT-PERSIST"

	caPath := filepath.Join(tmpDir, "ca.crt")
	keyPath := filepath.Join(tmpDir, "client.key")
	ovpnCfgPath := filepath.Join(tmpDir, "work.ovpn")
	if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("FAKE-KEY-HEADER\n"+ovpnSentinel+"\nFAKE-KEY-FOOTER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ovpnRaw := strings.Join([]string{
		"client",
		"dev tun",
		"proto udp",
		"remote vpn.work.example 1194",
		"# " + commentSentinel,
		"; another comment with secret",
		"script-security 2",
		"up /etc/openvpn/update-resolv-conf",
		"redirect-gateway def1",
		"auth-user-pass",
		"ca ca.crt",
		"key client.key",
		"< auth-user-pass >",
		"bob",
		"super-secret-pass",
		"</ auth-user-pass >",
	}, "\n")
	if err := os.WriteFile(ovpnCfgPath, []byte(ovpnRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	vpnsYAML := `
http_proxy: 127.0.0.1:18118
socks_proxy: 127.0.0.1:11080
default: corp-wg
profiles:
  - id: bad-wg
    driver: wireguard
    enabled: false
    wg_config: |
      [Interface]
      PrivateKey = ` + wgSentinel + `
      PostUp = echo pwned
      [Peer]
      PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
      Endpoint = 198.51.100.10:51820
      AllowedIPs = 10.1.0.0/16
  - id: corp-wg
    driver: wireguard
    enabled: false
    domains:
      - corp.example
    wg_config: |
      [Interface]
      PrivateKey = ` + wgSentinel + `
      Address = 10.77.0.2/32
      DNS = 10.77.0.1
      [Peer]
      PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
      Endpoint = 198.51.100.20:51820
      AllowedIPs = 10.77.0.0/16
  - id: work-ovpn
    driver: openvpn
    enabled: false
    config_file: ` + ovpnCfgPath + `
    domains:
      - work.example
    routes:
      - 10.88.0.0/16
  - id: oc-socks
    driver: openconnect
    enabled: false
    target: 127.0.0.1:1080
    domains:
      - oc.example
  - id: oc-https
    driver: openconnect
    enabled: false
    target: vpn.oc.example
    domains:
      - oc2.example
  - id: ghost-wg
    driver: wireguard
    enabled: false
    domains:
      - ghost.example
    wg_config: |
      [Interface]
      PrivateKey = ` + wgSentinel + `
      Address = 10.66.0.2/32
      [Peer]
      PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
      Endpoint = 198.51.100.30:51820
      AllowedIPs = 10.66.0.0/16
`
	vpnsPath := filepath.Join(tmpDir, "vpns.yaml")
	if err := os.WriteFile(vpnsPath, []byte(vpnsYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(tmpDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	newRouterWithDrivers := func() *router.Router {
		r, err := router.NewRouter(router.RouterOptions{StateDir: stateDir})
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		reg := builtin.NewRegistry(
			newProductionTailscaleDriver(),
			newProductionOpenVPNDriver(serveConfig{runDir: tmpDir}),
		)
		for _, kind := range reg.Kinds() {
			if drv, ok := reg.Get(kind); ok {
				if err := r.RegisterDriver(drv); err != nil {
					t.Fatalf("RegisterDriver(%s): %v", kind, err)
				}
			}
		}
		return r
	}

	// First boot: bad-wg skipped with warning (does not abort startup), valid profiles hydrated.
	r1 := newRouterWithDrivers()
	var stderr1 bytes.Buffer
	res, err := hydrateLegacyVPNsConfig(context.Background(), r1, serveConfig{
		vpnsConfig:  vpnsPath,
		noAutostart: true,
		ownerUID:    os.Geteuid(),
	}, &stderr1)
	if err != nil {
		t.Fatalf("first hydrate failed: %v", err)
	}
	if res.HTTPProxy != "127.0.0.1:18118" || res.SocksProxy != "127.0.0.1:11080" {
		t.Fatalf("unexpected proxy result: %+v", res)
	}
	if !strings.Contains(stderr1.String(), "bad-wg") {
		t.Fatalf("expected warning about skipped bad-wg profile, stderr=%q", stderr1.String())
	}
	if _, ok := r1.GetProfile("bad-wg"); ok {
		t.Fatal("bad-wg with PostUp should have been rejected")
	}

	ovpnMeta, ok := r1.GetProfile("work-ovpn")
	if !ok {
		t.Fatal("expected work-ovpn profile")
	}
	ovpnText, _ := ovpnMeta.Config["ovpn"].(string)
	if !strings.Contains(ovpnText, "auth-user-pass") {
		t.Fatalf("expected bare auth-user-pass preserved in normalized ovpn:\n%s", ovpnText)
	}
	if !strings.Contains(ovpnText, "<ca>") || !strings.Contains(ovpnText, "FAKECA") {
		t.Fatalf("expected ca.crt inlined as <ca>:\n%s", ovpnText)
	}
	for _, forbidden := range []string{"script-security", "update-resolv-conf", "redirect-gateway", commentSentinel, ovpnSentinel, "super-secret-pass"} {
		if strings.Contains(ovpnText, forbidden) {
			t.Fatalf("normalized ovpn leaked/kept forbidden %q:\n%s", forbidden, ovpnText)
		}
	}

	ocSocks, ok := r1.GetProfile("oc-socks")
	if !ok || ocSocks.Config["socks_addr"] != "127.0.0.1:1080" || ocSocks.Endpoint != "" {
		t.Fatalf("unexpected oc-socks meta: %+v", ocSocks)
	}
	ocHTTPS, ok := r1.GetProfile("oc-https")
	if !ok || ocHTTPS.Endpoint != "https://vpn.oc.example" {
		t.Fatalf("unexpected oc-https meta: %+v", ocHTTPS)
	}

	if err := r1.Close(); err != nil {
		t.Fatalf("r1.Close: %v", err)
	}

	// Second boot (simulated restart): remove ghost-wg from vpns.yaml, reload persisted profiles.json.
	updatedYAML := strings.Split(vpnsYAML, "  - id: ghost-wg")[0]
	if err := os.WriteFile(vpnsPath, []byte(updatedYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	r2 := newRouterWithDrivers()
	defer func() { _ = r2.Close() }()

	if _, ok := r2.GetProfile("ghost-wg"); !ok {
		t.Fatal("expected ghost-wg to initially load from persisted profiles.json before reconciliation")
	}

	var stderr2 bytes.Buffer
	if _, err := hydrateLegacyVPNsConfig(context.Background(), r2, serveConfig{
		vpnsConfig:  vpnsPath,
		noAutostart: true,
		ownerUID:    os.Geteuid(),
	}, &stderr2); err != nil {
		t.Fatalf("second hydrate failed: %v", err)
	}

	// Ghost profile removed!
	if _, ok := r2.GetProfile("ghost-wg"); ok {
		t.Fatal("expected ghost-wg deleted from router on restart reconciliation")
	}

	// Existing profiles STILL re-hydrated their RAM vault secrets on restart!
	wgSec, ok := r2.Vault().Load("corp-wg", compatEphemeralVaultSession)
	if !ok || string(wgSec.Values[wireguard.SecretKeyPrivate]) != wgSentinel {
		t.Fatalf("expected corp-wg private key re-hydrated in RAM vault after restart (ok=%v)", ok)
	}
	wgSec.Zero()

	ovpnSec, ok := r2.Vault().Load("work-ovpn", compatEphemeralVaultSession)
	if !ok {
		t.Fatal("expected work-ovpn secrets re-hydrated in RAM vault after restart")
	}
	defer ovpnSec.Zero()
	if !strings.Contains(string(ovpnSec.Values[openvpn.SecretKeyPrivateKey]), ovpnSentinel) {
		t.Fatal("expected work-ovpn private key from client.key in vault")
	}
	if string(ovpnSec.Values[openvpn.SecretKeyUsername]) != "bob" || string(ovpnSec.Values[openvpn.SecretKeyPassword]) != "super-secret-pass" {
		t.Fatalf("expected inline <auth-user-pass> extracted into vault, got user=%q pass=%q",
			string(ovpnSec.Values[openvpn.SecretKeyUsername]), string(ovpnSec.Values[openvpn.SecretKeyPassword]))
	}
}

func TestStripOpenVPNUnclosedBlockAndWireGuardMultiPeerRejected(t *testing.T) {
	t.Parallel()

	if _, err := stripOpenVPNSecrets("client\n<key>\nsecret", "", map[string][]byte{}); err == nil {
		t.Fatal("expected error for unclosed <key> block")
	}
	if _, err := stripOpenVPNSecrets("client\n<ca>\ncertdata", "", map[string][]byte{}); err == nil {
		t.Fatal("expected error for unclosed <ca> block")
	}

	multiPeer := `
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 10.0.0.0/24
[Peer]
PublicKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
AllowedIPs = 10.1.0.0/24
`
	var ep string
	var mtu int
	var routes []netip.Prefix
	var dns []netip.Addr
	var domains []string
	err := stripWireGuardConfig(multiPeer, &ep, &mtu, &routes, &dns, &domains, map[string]any{}, map[string][]byte{})
	if err == nil || !strings.Contains(err.Error(), string(driver.ReasonInvalidArgument)) {
		t.Fatalf("expected %s for multiple [Peer] sections, got %v", driver.ReasonInvalidArgument, err)
	}
}

func TestRouterTunnelAdapterAllowHostsDialHostViaAndRouteFiltering(t *testing.T) {
	t.Parallel()

	r, err := router.NewRouter(router.RouterOptions{})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	var tcpDialed []netip.AddrPort
	fakeDrv := &testStubDriver{
		kind: "wireguard",
		caps: driver.DriverCapabilities{
			TCP:         true,
			UDP:         false,
			DNSUDP:      false,
			DNSTCP:      true,
			IPv6:        false,
			NumericDial: true,
			InnerMTU:    1280,
			Validation:  driver.ValidationFramedLoopback,
		},
		pushedDNS: []netip.Addr{netip.MustParseAddr("10.99.0.53")},
		onDialTCP: func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
			tcpDialed = append(tcpDialed, addr)
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				var lenBuf [2]byte
				if _, rErr := io.ReadFull(c2, lenBuf[:]); rErr != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				req := make([]byte, n)
				if _, rErr := io.ReadFull(c2, req); rErr != nil {
					return
				}
				// Echo back framed DNS reply.
				_, _ = c2.Write(lenBuf[:])
				_, _ = c2.Write(req)
			}()
			return c1, nil
		},
	}
	if err := r.RegisterDriver(fakeDrv); err != nil {
		t.Fatalf("RegisterDriver: %v", err)
	}

	_, err = r.UpsertProfile(driver.ProfileMeta{
		ID:         "corp",
		Driver:     "wireguard",
		Domains:    []string{"corp.example"},
		AllowHosts: []string{"*.allowed.corp.example"},
		DNSServers: []netip.Addr{netip.MustParseAddr("10.99.0.1")},
		Routes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
			netip.MustParsePrefix("fd00::/8"),
			netip.MustParsePrefix("10.99.0.0/16"),
		},
	}, nil)
	if err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if _, err := r.Connect(context.Background(), "corp", os.Geteuid(), driver.SecretMaterial{}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	adapter := newRouterTunnelAdapter(r)

	// Verify WireGuard 0.0.0.0/0 and IPv6 routes are filtered out for tsgateway, and live PushedDNS is populated!
	list := adapter.List()
	if len(list) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(list))
	}
	if len(list[0].Routes) != 1 || list[0].Routes[0] != "10.99.0.0/16" {
		t.Fatalf("expected filtered IPv4 non-default routes [10.99.0.0/16], got %v", list[0].Routes)
	}
	if len(list[0].DNS) != 1 || list[0].DNS[0] != "10.99.0.1" {
		t.Fatalf("unexpected static DNS: %v", list[0].DNS)
	}
	if len(list[0].PushedDNS) != 1 || list[0].PushedDNS[0] != "10.99.0.53" {
		t.Fatalf("unexpected live PushedDNS: %v", list[0].PushedDNS)
	}

	// DialHostVia rejects unlisted domain with SW_NET_POLICY_DENIED.
	_, err = adapter.DialHostVia(context.Background(), "corp", "denied.corp.example", "tcp", "10.99.1.5:443")
	if err == nil || !strings.Contains(err.Error(), string(driver.ReasonPolicyDenied)) {
		t.Fatalf("expected %s for unlisted host, got %v", driver.ReasonPolicyDenied, err)
	}

	// DialHostVia succeeds for allowed domain on AllowHosts-restricted profile.
	conn, err := adapter.DialHostVia(context.Background(), "corp", "api.allowed.corp.example", "tcp", "10.99.1.5:443")
	if err != nil {
		t.Fatalf("DialHostVia allowed host failed: %v", err)
	}
	_ = conn.Close()

	// DialVia UDP port 53 to profile DNS on TCP-only driver falls back transparently to RFC 1035 TCP DNS!
	dnsConn, err := adapter.DialVia(context.Background(), "corp", "udp", "10.99.0.53:53")
	if err != nil {
		t.Fatalf("DialVia UDP/53 TCP-fallback failed: %v", err)
	}
	defer func() { _ = dnsConn.Close() }()
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01}
	if _, err := dnsConn.Write(query); err != nil {
		t.Fatalf("dnsConn.Write: %v", err)
	}
	respBuf := make([]byte, 64)
	n, err := dnsConn.Read(respBuf)
	if err != nil {
		t.Fatalf("dnsConn.Read: %v", err)
	}
	if !bytes.Equal(respBuf[:n], query) {
		t.Fatalf("unexpected TCP-bridged DNS reply: got %x, want %x", respBuf[:n], query)
	}
	if len(tcpDialed) < 2 {
		t.Fatalf("expected TCP dials for app + DNS fallback, got %v", tcpDialed)
	}
}

func TestHelperInstallCompatVPNDRejectsLegacyServiceConflict(t *testing.T) {
	tmpDir := t.TempDir()
	fakeLegacyUnit := filepath.Join(tmpDir, "sw-vpnd-multi.service")
	if err := os.WriteFile(fakeLegacyUnit, []byte("[Unit]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	origFn := legacyVPNDUnitPathFn
	legacyVPNDUnitPathFn = func(string) string { return fakeLegacyUnit }
	defer func() { legacyVPNDUnitPathFn = origFn }()

	var out bytes.Buffer
	err := runHelper(context.Background(), []string{"install", "--compat-vpnd", "--owner-uid", "1000"}, &out)
	if err == nil || !strings.Contains(err.Error(), string(driver.ReasonConflict)) {
		t.Fatalf("expected %s when legacy sw-vpnd unit exists, got %v", driver.ReasonConflict, err)
	}
}

func TestNonRootOpenVPNReturnsHelperRequired(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("test verifies non-root refusal")
	}
	drv := newProductionOpenVPNDriver(serveConfig{runDir: t.TempDir()})
	_, err := drv.Open(context.Background(), driver.SessionSpec{
		Meta: driver.ProfileMeta{
			ID:     "corp-ovpn",
			Driver: "openvpn",
			Mode:   openvpn.ModeTunNetns,
			Config: map[string]any{"ovpn": "client\ndev tun\nproto udp\nremote vpn.example 1194\n"},
		},
	}, driver.SecretMaterial{}, nil)
	if err == nil || !strings.Contains(err.Error(), string(driver.ReasonHelperRequired)) {
		t.Fatalf("expected %s for non-root OpenVPN tun-netns, got %v", driver.ReasonHelperRequired, err)
	}
}

type testStubDriver struct {
	kind      string
	caps      driver.DriverCapabilities
	pushedDNS []netip.Addr
	onDialTCP func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
}

func (d *testStubDriver) Kind() string                            { return d.kind }
func (d *testStubDriver) Capabilities() driver.DriverCapabilities { return d.caps }
func (d *testStubDriver) ValidateConfig(driver.ProfileMeta) error { return nil }
func (d *testStubDriver) Open(_ context.Context, spec driver.SessionSpec, _ driver.SecretMaterial, sink driver.EventSink) (driver.Session, error) {
	sess := &testStubSession{
		id:        "stub-sess-" + spec.Meta.ID,
		caps:      d.caps,
		routes:    spec.Meta.Routes,
		dns:       d.pushedDNS,
		onDialTCP: d.onDialTCP,
	}
	if sink != nil {
		sink.Emit(driver.SessionEvent{
			ProfileID: spec.Meta.ID,
			SessionID: sess.id,
			AttemptID: spec.AttemptID,
			State:     driver.StateConnected,
			At:        time.Now().UTC(),
		})
	}
	return sess, nil
}

type testStubSession struct {
	id        string
	caps      driver.DriverCapabilities
	routes    []netip.Prefix
	dns       []netip.Addr
	onDialTCP func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
}

func (s *testStubSession) ID() string                              { return s.id }
func (s *testStubSession) Capabilities() driver.DriverCapabilities { return s.caps }
func (s *testStubSession) Routes() []netip.Prefix                  { return s.routes }
func (s *testStubSession) DNSServers() []netip.Addr                { return s.dns }
func (s *testStubSession) MTU() int                                { return 1280 }
func (s *testStubSession) Stats() driver.SessionStats              { return driver.SessionStats{} }
func (s *testStubSession) Close() error                            { return nil }
func (s *testStubSession) SupplyAuth(context.Context, string, string, driver.SecretMaterial) error {
	return nil
}

func (s *testStubSession) ExchangeDNS(context.Context, driver.DNSProto, []byte) ([]byte, error) {
	return nil, errors.New("unused")
}

func (s *testStubSession) DialAddr(ctx context.Context, _ string, addr netip.AddrPort) (net.Conn, error) {
	if s.onDialTCP != nil {
		return s.onDialTCP(ctx, addr)
	}
	return nil, errors.New("no dialer")
}

func (s *testStubSession) DialUDP(_ context.Context, _ netip.AddrPort) (driver.DatagramConn, error) {
	return nil, driver.NewError(driver.ReasonDriverUnsupported, "udp unsupported on stub session", "")
}
