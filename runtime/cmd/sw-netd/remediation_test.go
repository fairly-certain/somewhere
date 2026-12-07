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
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/builtin"
	"github.com/fairly-certain/somewhere-net/pkg/driver/openvpn"
	"github.com/fairly-certain/somewhere-net/pkg/driver/wireguard"
	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/router"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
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
			newProductionTailscaleDriver(false),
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
	res, err := hydrateLegacyVPNsConfig(r1, serveConfig{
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
	if _, err := hydrateLegacyVPNsConfig(r2, serveConfig{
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

func TestSyncedCompatHandlerPostControlRoundTrip(t *testing.T) {
	t.Parallel()

	r, err := router.NewRouter(router.RouterOptions{StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	for _, drv := range []driver.Driver{
		&testStubDriver{kind: "wireguard", caps: driver.DriverCapabilities{TCP: true}},
	} {
		if err := r.RegisterDriver(drv); err != nil {
			t.Fatalf("RegisterDriver: %v", err)
		}
	}

	var stderr bytes.Buffer
	compatInner := netapi.NewCompatHandler(netapi.CompatOptions{
		Router:                           r,
		AllowUnauthenticatedTestRequests: true,
	})
	handler := newSyncedCompatHandler(r, compatInner, &stderr)
	ts := httptest.NewServer(handler)
	defer ts.Close()

	postControl := func(payload map[string]any) (int, map[string]any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal control payload: %v", err)
		}
		resp, err := ts.Client().Post(ts.URL+"/v1/control", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST /v1/control: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(body, &out)
		return resp.StatusCode, out
	}

	// 1. upsert two profiles via POST /v1/control (verifies rawBody is NOT prematurely cleared).
	for _, id := range []string{"alpha", "beta"} {
		code, out := postControl(map[string]any{
			"action": "upsert",
			"profile": map[string]any{
				"id":      id,
				"driver":  "wireguard",
				"domains": []string{id + ".corp.example"},
			},
		})
		if code != http.StatusOK {
			t.Fatalf("upsert %s status=%d out=%v", id, code, out)
		}
	}

	// 2. status via POST /v1/control
	if code, out := postControl(map[string]any{"action": "status"}); code != http.StatusOK {
		t.Fatalf("status returned %d: %v", code, out)
	}

	// 3. switch-default to beta and verify compat_default persisted in router metadata
	if code, out := postControl(map[string]any{"action": "switch-default", "vpn": "beta"}); code != http.StatusOK {
		t.Fatalf("switch-default returned %d: %v", code, out)
	}
	betaMeta, ok := r.GetProfile("beta")
	if !ok || !configBool(betaMeta.Config, metaKeyCompatDefault, false) {
		t.Fatalf("expected beta compat_default=true persisted, got %+v (ok=%v)", betaMeta.Config, ok)
	}
	alphaMeta, ok := r.GetProfile("alpha")
	if !ok || configBool(alphaMeta.Config, metaKeyCompatDefault, false) {
		t.Fatalf("expected alpha compat_default cleared, got %+v", alphaMeta.Config)
	}

	// 4. down via POST /v1/control
	if code, out := postControl(map[string]any{"action": "down", "vpn": "beta"}); code != http.StatusOK {
		t.Fatalf("down returned %d: %v", code, out)
	}
}

func TestResolveTunnelInterfaceByAddrAndSessionDialers(t *testing.T) {
	t.Parallel()

	// Invalid tunnel IP fails closed with SW_NET_TUNNEL_DOWN.
	if _, err := resolveTunnelInterfaceByAddr(netip.Addr{}); err == nil || !strings.Contains(err.Error(), string(driver.ReasonTunnelDown)) {
		t.Fatalf("expected %s for invalid addr, got %v", driver.ReasonTunnelDown, err)
	}

	// Synthetic interface table: loopback, down tun, active tun0.
	fakeIfaces := func() ([]net.Interface, error) {
		return []net.Interface{
			{Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
			{Name: "tun-down", Flags: 0},
			{Name: "tun0", Flags: net.FlagUp | net.FlagPointToPoint},
		}, nil
	}
	fakeAddrs := func(iface net.Interface) ([]net.Addr, error) {
		switch iface.Name {
		case "lo":
			return []net.Addr{&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)}}, nil
		case "tun-down":
			return []net.Addr{&net.IPNet{IP: net.ParseIP("10.8.0.99"), Mask: net.CIDRMask(24, 32)}}, nil
		case "tun0":
			return []net.Addr{&net.IPNet{IP: net.ParseIP("10.8.0.2"), Mask: net.CIDRMask(24, 32)}}, nil
		default:
			return nil, nil
		}
	}

	// Loopback and down interfaces are skipped and fail closed with SW_NET_LEAK_BLOCKED.
	for _, blocked := range []string{"127.0.0.1", "10.8.0.99", "192.0.2.55"} {
		_, err := resolveTunnelInterfaceByAddrWith(netip.MustParseAddr(blocked), fakeIfaces, fakeAddrs)
		if err == nil || !strings.Contains(err.Error(), string(driver.ReasonLeakBlocked)) {
			t.Fatalf("ip %s: expected %s, got %v", blocked, driver.ReasonLeakBlocked, err)
		}
	}

	// Matched active non-loopback interface resolves cleanly (including IPv4-mapped IPv6).
	for _, raw := range []string{"10.8.0.2", "::ffff:10.8.0.2"} {
		got, err := resolveTunnelInterfaceByAddrWith(netip.MustParseAddr(raw), fakeIfaces, fakeAddrs)
		if err != nil || got != "tun0" {
			t.Fatalf("ip %s: got (%q, %v), want (tun0, nil)", raw, got, err)
		}
	}

	// Real host lookup: unmatched RFC 5737 test IP fails closed with SW_NET_LEAK_BLOCKED.
	if _, err := dialOpenVPNSessionTCP(context.Background(), "tcp", netip.MustParseAddr("198.51.100.254"), netip.MustParseAddrPort("198.51.100.1:443")); err == nil || !strings.Contains(err.Error(), string(driver.ReasonLeakBlocked)) {
		t.Fatalf("expected %s from dialOpenVPNSessionTCP on unmatched IP, got %v", driver.ReasonLeakBlocked, err)
	}
	if _, err := dialOpenVPNSessionUDP(context.Background(), netip.Addr{}, netip.MustParseAddrPort("198.51.100.1:53")); err == nil || !strings.Contains(err.Error(), string(driver.ReasonTunnelDown)) {
		t.Fatalf("expected %s from dialOpenVPNSessionUDP on empty IP, got %v", driver.ReasonTunnelDown, err)
	}

	// Verify buildOpenVPNDriverOptions wires HostNamespace + SessionDialer + SessionUDPDialer.
	opts := buildOpenVPNDriverOptions(serveConfig{rootMode: false})
	if !opts.HostNamespace || opts.SessionDialer == nil || opts.SessionUDPDialer == nil {
		t.Fatalf("unexpected openvpn DriverOptions: HostNamespace=%v SessionDialer=%v SessionUDPDialer=%v",
			opts.HostNamespace, opts.SessionDialer != nil, opts.SessionUDPDialer != nil)
	}
	drv := newProductionOpenVPNDriver(serveConfig{rootMode: false})
	if caps := drv.Capabilities(); !caps.UDP || !caps.DNSUDP {
		t.Fatalf("expected host-namespace OpenVPN driver to support UDP & DNSUDP, got %+v", caps)
	}
}

func TestTailscaleRouteAdmissionAndLegacyMigration(t *testing.T) {
	t.Parallel()

	subnetRoutes := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("10.50.0.0/16")})
	exitAllowed := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")})
	offlineRoutes := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("10.60.0.0/16")})

	k1 := key.NewNode().Public()
	k2 := key.NewNode().Public()
	k3 := key.NewNode().Public()
	st := &ipnstate.Status{
		BackendState: "Running",
		Self: &ipnstate.PeerStatus{
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			k1: {
				Online:        true,
				TailscaleIPs:  []netip.Addr{netip.MustParseAddr("100.64.0.20"), netip.MustParseAddr("fd7a:115c:a1e0::1")},
				PrimaryRoutes: &subnetRoutes,
			},
			k2: {
				Online:     true,
				ExitNode:   false,
				AllowedIPs: &exitAllowed,
			},
			k3: {
				Online:        false,
				Active:        false,
				TailscaleIPs:  []netip.Addr{netip.MustParseAddr("100.64.0.99")},
				PrimaryRoutes: &offlineRoutes,
			},
		},
	}
	profileRoutes := []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")}

	// Admitted destinations: self IP, online peer CGNAT/ULA IP, online peer subnet route, profile route.
	for _, admitted := range []string{"100.64.0.10", "100.64.0.20", "fd7a:115c:a1e0::1", "10.50.1.5", "172.20.9.9"} {
		if !isAddrAdmittedByTailnetStatus(netip.MustParseAddr(admitted), st, profileRoutes) {
			t.Fatalf("expected %s to be admitted by tailnet status", admitted)
		}
	}

	// Refused destinations: public IP (unselected exit node!), offline peer IP/route, unknown CGNAT IP.
	for _, blocked := range []string{"93.184.216.34", "100.64.0.99", "10.60.1.5", "100.64.0.250"} {
		if isAddrAdmittedByTailnetStatus(netip.MustParseAddr(blocked), st, profileRoutes) {
			t.Fatalf("expected %s to be rejected (fail closed)", blocked)
		}
	}

	// Enabling ExitNode on active peer admits public IP via 0.0.0.0/0.
	st.Peer[k2].ExitNode = true
	if !isAddrAdmittedByTailnetStatus(netip.MustParseAddr("93.184.216.34"), st, nil) {
		t.Fatal("expected public IP admitted when active peer has ExitNode=true with 0.0.0.0/0")
	}

	// Non-Running backend fails closed.
	st.BackendState = "Stopped"
	if isAddrAdmittedByTailnetStatus(netip.MustParseAddr("100.64.0.20"), st, profileRoutes) {
		t.Fatal("expected non-Running tailscale backend to fail closed")
	}

	// Legacy tsnet identity migration: copies regular files (0600) and skips symlinks/existing state.
	tmp := t.TempDir()
	legacyDir := filepath.Join(tmp, "legacy")
	targetDir := filepath.Join(tmp, "target")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const sentinelState = `{"node-key":"preserved-identity"}`
	if err := os.WriteFile(filepath.Join(legacyDir, tsnetStateFileName), []byte(sentinelState), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(legacyDir, "evil-link")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	if err := migrateLegacyTSNetState(targetDir, legacyDir); err != nil {
		t.Fatalf("migrateLegacyTSNetState: %v", err)
	}
	gotState, err := os.ReadFile(filepath.Join(targetDir, tsnetStateFileName))
	if err != nil || string(gotState) != sentinelState {
		t.Fatalf("migrated state = (%q, %v), want %q", string(gotState), err, sentinelState)
	}
	if _, err := os.Lstat(filepath.Join(targetDir, "evil-link")); !os.IsNotExist(err) {
		t.Fatalf("expected symlink skipped during legacy migration, err=%v", err)
	}
}

func TestTSGatewayDialOwnerHostEnforcesExactAllowHostsEndToEnd(t *testing.T) {
	t.Parallel()

	r, err := router.NewRouter(router.RouterOptions{})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	var dialed []netip.AddrPort
	fakeDrv := &testStubDriver{
		kind: "wireguard",
		caps: driver.DriverCapabilities{
			TCP:         true,
			NumericDial: true,
			InnerMTU:    1280,
			Validation:  driver.ValidationFramedLoopback,
		},
		onDialTCP: func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
			dialed = append(dialed, addr)
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				buf := make([]byte, 4)
				if _, rErr := io.ReadFull(c2, buf); rErr != nil {
					return
				}
				_, _ = c2.Write(buf)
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
		Domains:    []string{"corp.internal"},
		AllowHosts: []string{"app.corp.internal"},
		DNSServers: []netip.Addr{netip.MustParseAddr("10.99.0.1")},
		Routes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("10.77.0.0/16"),
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("198.18.0.0/15"),
			netip.MustParsePrefix("10.99.0.0/16"),
			netip.MustParsePrefix("fd00::/8"),
		},
	}, nil)
	if err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if _, err := r.Connect(context.Background(), "corp", os.Geteuid(), driver.SecretMaterial{}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	adapter := newRouterTunnelAdapter(r)
	adapter.SetExplicitDNSUpstream("10.99.0.54")
	if !adapter.isAllowedDNSUpstream("corp", netip.MustParseAddr("10.99.0.54")) {
		t.Fatal("expected explicit --ts-dns-upstream override to be admitted by isAllowedDNSUpstream")
	}

	// Protected/overlapping ranges (10.0.0.0/8, 10.77.0.0/16, 100.64.0.0/10, 127.0.0.0/8, 198.18.0.0/15)
	// are filtered out so tsgateway startup WorkVPNConfig().Validate() succeeds cleanly!
	listed := adapter.List()
	if len(listed) != 1 || !slices.Equal(listed[0].Routes, []string{"10.99.0.0/16"}) {
		t.Fatalf("expected only non-protected route [10.99.0.0/16], got %+v", listed)
	}
	bridge, err := tsgateway.NewBridge(adapter, tsgateway.Options{StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	if err := bridge.WorkVPNConfig().Validate(); err != nil {
		t.Fatalf("WorkVPNConfig().Validate() failed despite protected-prefix filtering: %v", err)
	}

	// Wire workvpn.Proxy identically to tsgateway.Gateway.Run with DialOwnerHost -> routerTunnelAdapter.
	gwCfg := bridge.WorkVPNConfig()
	book, err := workvpn.LoadAddressBook(filepath.Join(t.TempDir(), "addresses.json"), gwCfg.Synthetic())
	if err != nil {
		t.Fatalf("LoadAddressBook: %v", err)
	}
	appSynth, err := book.Assign("app.corp.internal")
	if err != nil {
		t.Fatalf("Assign app: %v", err)
	}
	subSynth, err := book.Assign("sub.app.corp.internal")
	if err != nil {
		t.Fatalf("Assign sub: %v", err)
	}

	var lastDialErr error
	gw := &tsgateway.Gateway{
		Config: bridge.WorkVPNConfig(),
		Owner: func(host string) string {
			id, _, rErr := adapter.Route(host)
			if rErr != nil {
				return ""
			}
			return id
		},
		DialOwnerHost: func(ctx context.Context, ownerID, host, network, address string) (net.Conn, error) {
			c, dErr := adapter.DialHostVia(ctx, ownerID, host, network, address)
			lastDialErr = dErr
			return c, dErr
		},
	}

	makeProxy := func(dst netip.AddrPort) workvpn.Proxy {
		return workvpn.Proxy{
			Config:   gw.Config,
			Name:     book.Name,
			Original: func(net.Conn) (netip.AddrPort, error) { return dst, nil },
			Owner:    gw.Owner,
			ResolveOwner: func(_ context.Context, _, _ string) (workvpn.Answer, error) {
				return workvpn.Answer{Addrs: []netip.Addr{netip.MustParseAddr("10.99.2.10")}}, nil
			},
			DialOwner: func(ctx context.Context, ownerID, host string, address netip.AddrPort) (net.Conn, error) {
				return gw.DialOwnerHost(ctx, ownerID, host, "tcp", address.String())
			},
		}
	}

	// 1. Exact AllowHosts match ("app.corp.internal") succeeds end-to-end through workvpn.Proxy.
	client1, server1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		makeProxy(netip.AddrPortFrom(appSynth, 443)).Handle(context.Background(), tailnetPeerConn{Conn: server1})
	}()
	if _, err := client1.Write([]byte("ping")); err != nil {
		t.Fatalf("client1.Write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(client1, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("client1 echo = (%q, %v), want ping", string(buf), err)
	}
	_ = client1.Close()
	<-done1

	// 2. Subdomain ("sub.app.corp.internal") is rejected with SW_NET_POLICY_DENIED (exact match only!).
	dialCountBefore := len(dialed)
	client2, server2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		makeProxy(netip.AddrPortFrom(subSynth, 443)).Handle(context.Background(), tailnetPeerConn{Conn: server2})
	}()
	_ = client2.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = client2.Read(make([]byte, 1))
	_ = client2.Close()
	<-done2

	if len(dialed) != dialCountBefore {
		t.Fatalf("sub.app.corp.internal should not have dialed tunnel (dials=%v)", dialed)
	}
	if lastDialErr == nil || !strings.Contains(lastDialErr.Error(), string(driver.ReasonPolicyDenied)) {
		t.Fatalf("expected %s for sub.app.corp.internal, got %v", driver.ReasonPolicyDenied, lastDialErr)
	}
}

type tailnetPeerConn struct{ net.Conn }

func (tailnetPeerConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("100.64.0.5"), Port: 54321}
}

func TestHydrateLegacyVPNsRound2EdgeCases(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	authInside := filepath.Join(tmpDir, "creds.txt")
	if err := os.WriteFile(authInside, []byte("alice\ninside-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parentSecret := filepath.Join(filepath.Dir(tmpDir), "outside-creds.txt")
	_ = os.WriteFile(parentSecret, []byte("mallory\noutside-secret\n"), 0o600)
	defer func() { _ = os.Remove(parentSecret) }()

	ovpnRaw := strings.Join([]string{
		"client # trailing comment secret",
		`verify-x509-name "keep#hash;semi" name ; strip comment after quote`,
		"dev tun",
		"proto udp",
		"remote vpn.corp.example 1194",
		"ca [[INLINE]]",
		"cert [[INLINE]]",
		"key [[INLINE]]",
		"tls-auth [[INLINE]] 1",
		"auth-user-pass creds.txt",
		"<ca>",
		"-----BEGIN CERTIFICATE-----",
		"INLINE-CA",
		"-----END CERTIFICATE-----",
		"</ca>",
	}, "\n")
	ovpnPath := filepath.Join(tmpDir, "corp.ovpn")
	if err := os.WriteFile(ovpnPath, []byte(ovpnRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify traversal auth-user-pass outside baseDir is rewritten to bare auth-user-pass without reading outside file.
	travSec := map[string][]byte{}
	travOut, err := stripOpenVPNSecrets("client\nauth-user-pass ../outside-creds.txt\n", tmpDir, travSec)
	if err != nil {
		t.Fatalf("stripOpenVPNSecrets traversal: %v", err)
	}
	if !strings.Contains(travOut, "auth-user-pass") || strings.Contains(travOut, "outside-creds") {
		t.Fatalf("unexpected traversal sanitized ovpn: %q", travOut)
	}
	if len(travSec) != 0 {
		t.Fatalf("expected zero secrets extracted from outside baseDir, got %v", travSec)
	}

	vpnsYAML := `
control_sock: /tmp/custom-compat.sock
default: wg-one
profiles:
  - id: wg-one
    driver: wireguard
    enabled: false
    domains:
      - one.example
    routes:
      - 10.20.30.40
      - fd00::1
    dns:
      - 10.20.30.1
      - ~search.one.example.
    wg_config: |
      [Interface]
      PrivateKey = ` + strings.Repeat("B", 43) + `=
      Address = 10.20.30.2/32
      DNS = 10.20.30.53, ~wg-search.example.
      [Peer]
      PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
      Endpoint = 198.51.100.10:51820
      AllowedIPs = 10.20.30.41
  - id: ovpn-two
    driver: openvpn
    enabled: false
    config_file: ` + ovpnPath + `
    domains:
      - two.example
  - id: oc-socks-only
    driver: openconnect
    enabled: false
    socks_listen: 127.0.0.1:1085
    domains:
      - oc.example
`
	vpnsPath := filepath.Join(tmpDir, "vpns.yaml")
	if err := os.WriteFile(vpnsPath, []byte(vpnsYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(tmpDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	newR := func() *router.Router {
		r, err := router.NewRouter(router.RouterOptions{StateDir: stateDir})
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		reg := builtin.NewRegistry(newProductionTailscaleDriver(false), newProductionOpenVPNDriver(serveConfig{runDir: tmpDir}))
		for _, k := range reg.Kinds() {
			if drv, ok := reg.Get(k); ok {
				if err := r.RegisterDriver(drv); err != nil {
					t.Fatal(err)
				}
			}
		}
		return r
	}

	r1 := newR()
	res, err := hydrateLegacyVPNsConfig(r1, serveConfig{vpnsConfig: vpnsPath, noAutostart: true, ownerUID: os.Geteuid()}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("first hydrate: %v", err)
	}
	if res.ControlSock != "/tmp/custom-compat.sock" {
		t.Fatalf("ControlSock = %q, want /tmp/custom-compat.sock", res.ControlSock)
	}

	wgMeta, ok := r1.GetProfile("wg-one")
	if !ok {
		t.Fatal("missing wg-one")
	}
	for _, wantPfx := range []string{"10.20.30.40/32", "fd00::1/128", "10.20.30.41/32"} {
		if !slices.Contains(wgMeta.Routes, netip.MustParsePrefix(wantPfx)) {
			t.Fatalf("missing normalized route %s in %v", wantPfx, wgMeta.Routes)
		}
	}
	for _, wantDom := range []string{"one.example", "search.one.example", "wg-search.example"} {
		if !slices.Contains(wgMeta.Domains, wantDom) {
			t.Fatalf("missing normalized search domain %q in %v", wantDom, wgMeta.Domains)
		}
	}

	ovpnMeta, ok := r1.GetProfile("ovpn-two")
	if !ok {
		t.Fatal("missing ovpn-two")
	}
	ovpnText, _ := ovpnMeta.Config["ovpn"].(string)
	if strings.Contains(ovpnText, "trailing comment") || strings.Contains(ovpnText, "strip comment") {
		t.Fatalf("inline comments were not stripped:\n%s", ovpnText)
	}
	if !strings.Contains(ovpnText, `"keep#hash;semi"`) || !strings.Contains(ovpnText, "key-direction 1") || !strings.Contains(ovpnText, "auth-user-pass") {
		t.Fatalf("expected quoted #/; preserved, key-direction 1, and bare auth-user-pass:\n%s", ovpnText)
	}
	ovpnSec, ok := r1.Vault().Load("ovpn-two", compatEphemeralVaultSession)
	if !ok || string(ovpnSec.Values[openvpn.SecretKeyUsername]) != "alice" || string(ovpnSec.Values[openvpn.SecretKeyPassword]) != "inside-secret" {
		t.Fatalf("expected creds.txt inside baseDir extracted to vault, ok=%v", ok)
	}
	ovpnSec.Zero()

	ocMeta, ok := r1.GetProfile("oc-socks-only")
	if !ok || ocMeta.Config["socks_addr"] != "127.0.0.1:1085" {
		t.Fatalf("expected socks_listen-only openconnect mapped to socks_addr, got %+v", ocMeta)
	}

	// Simulate native fields + switch-default to ovpn-two before restart.
	wgMeta.AllowHosts = []string{"api.one.example"}
	wgMeta.KillSwitch = true
	wgMeta.AutoReconnect = true
	wgMeta.DNSMode = driver.DNSModeSplit
	wgMeta.SecretRefs = map[string]string{"private_key": "op://vault/wg"}
	delete(wgMeta.Config, metaKeyCompatDefault)
	if _, err := r1.UpsertProfile(wgMeta, nil); err != nil {
		t.Fatalf("update wg-one native fields: %v", err)
	}
	ovpnMeta.Config[metaKeyCompatDefault] = true
	if _, err := r1.UpsertProfile(ovpnMeta, nil); err != nil {
		t.Fatalf("set ovpn-two default: %v", err)
	}
	if err := r1.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart: rehydrate from same vpns.yaml (`default: wg-one`) — verify native fields AND switch-default survived!
	r2 := newR()
	defer func() { _ = r2.Close() }()
	if _, err := hydrateLegacyVPNsConfig(r2, serveConfig{vpnsConfig: vpnsPath, noAutostart: true, ownerUID: os.Geteuid()}, &bytes.Buffer{}); err != nil {
		t.Fatalf("second hydrate: %v", err)
	}
	wgMeta2, _ := r2.GetProfile("wg-one")
	if !slices.Equal(wgMeta2.AllowHosts, []string{"api.one.example"}) || !wgMeta2.KillSwitch || !wgMeta2.AutoReconnect || wgMeta2.SecretRefs["private_key"] != "op://vault/wg" {
		t.Fatalf("native fields were not preserved across rehydration: %+v", wgMeta2)
	}
	if configBool(wgMeta2.Config, metaKeyCompatDefault, false) {
		t.Fatal("vpns.yaml default overwrote durable switch-default choice!")
	}
	ovpnMeta2, _ := r2.GetProfile("ovpn-two")
	if !configBool(ovpnMeta2.Config, metaKeyCompatDefault, false) {
		t.Fatal("durable switch-default on ovpn-two did not survive restart!")
	}
}
