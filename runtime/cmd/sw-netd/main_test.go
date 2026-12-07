package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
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

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/tsgateway"
)

func TestDaemonNativeAndCompatLifecycle(t *testing.T) {
	t.Parallel()

	tmpDir, err := os.MkdirTemp("/tmp", "swnetd-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	sockPath := filepath.Join(tmpDir, "control.sock")
	compatSock := filepath.Join(tmpDir, "vpnd-compat.sock")
	stateDir := filepath.Join(tmpDir, "state")
	emptyVPNs := filepath.Join(tmpDir, "vpns.yaml")
	if err := os.WriteFile(emptyVPNs, []byte("profiles: []\n"), 0o600); err != nil {
		t.Fatalf("write empty vpns.yaml: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"--socket", sockPath,
			"--state-dir", stateDir,
			"--run-dir", tmpDir,
			"--vpns-config", emptyVPNs,
			"--compat-vpnd",
			"--compat-socket", compatSock,
		}, &stdout, &stderr)
	}()

	waitForSocket(t, sockPath, done, 3*time.Second)
	waitForSocket(t, compatSock, done, 3*time.Second)

	client := netapi.NewUnixClient(sockPath)
	hello, err := client.Hello(ctx)
	if err != nil {
		t.Fatalf("Hello: %v", err)
	}
	if hello.Protocol != "sw.net.v1" {
		t.Fatalf("Protocol = %q, want sw.net.v1", hello.Protocol)
	}
	if len(hello.Drivers) < 6 {
		t.Fatalf("expected >= 6 builtin drivers, got %d (%v)", len(hello.Drivers), hello.Drivers)
	}
	if tsCaps, ok := hello.Drivers["tailscale"]; !ok || tsCaps.Validation != driver.ValidationRealHandshake {
		t.Fatalf("expected tailscale driver validation=%q, got %+v (present=%v)", driver.ValidationRealHandshake, tsCaps, ok)
	}

	// PUT /v1/profiles/corp
	prof, err := client.UpsertProfile(ctx, netapi.UpsertProfileRequest{
		ProfileMeta: driver.ProfileMeta{
			ID:       "corp",
			Driver:   "wireguard",
			Endpoint: "198.51.100.10:51820",
			Domains:  []string{"corp.example"},
			Config: map[string]any{
				"peer_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				"local_addresses": []string{"10.99.0.2/32"},
				"allowed_ips":     []string{"10.99.0.0/16"},
			},
		},
	})
	if err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if prof.Meta.ID != "corp" || prof.Meta.Revision != 1 {
		t.Fatalf("unexpected profile status: %+v", prof)
	}

	// GET /v1/status
	st, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(st.Profiles) != 1 || st.Profiles[0].Meta.ID != "corp" {
		t.Fatalf("unexpected status profiles: %+v", st.Profiles)
	}

	// POST /v1/uplinks + GET /v1/uplinks + DELETE /v1/uplinks/{id} (0600 socket lifecycle)
	grant, err := client.CreateUplink(ctx, netapi.CreateUplinkRequest{
		ProfileID:  "corp",
		AllowHosts: []string{"*.corp.example"},
		TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("CreateUplink: %v", err)
	}
	fi, err := os.Lstat(grant.SocketPath)
	if err != nil {
		t.Fatalf("uplink socket missing at %q: %v", grant.SocketPath, err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("uplink socket mode = %04o, want 0600", perm)
	}

	uplinks, err := client.ListUplinks(ctx)
	if err != nil {
		t.Fatalf("ListUplinks: %v", err)
	}
	if len(uplinks) != 1 || uplinks[0].ID != grant.ID {
		t.Fatalf("unexpected uplinks list: %+v", uplinks)
	}

	if err := client.RevokeUplink(ctx, grant.ID); err != nil {
		t.Fatalf("RevokeUplink: %v", err)
	}
	if _, err := os.Lstat(grant.SocketPath); !os.IsNotExist(err) {
		t.Fatalf("expected revoked uplink socket %q to be removed, err=%v", grant.SocketPath, err)
	}

	// Verify --compat-vpnd socket: GET /v1/version, GET /v1/vpns, GET /v1/gateway
	compatHTTP := unixHTTPClient(compatSock)

	verResp, err := compatHTTP.Get("http://unix/v1/version")
	if err != nil {
		t.Fatalf("compat GET /v1/version: %v", err)
	}
	defer func() { _ = verResp.Body.Close() }()
	if verResp.StatusCode != http.StatusOK {
		t.Fatalf("compat /v1/version status = %d, want 200", verResp.StatusCode)
	}
	var ver netapi.CompatVersionInfo
	if err := json.NewDecoder(verResp.Body).Decode(&ver); err != nil {
		t.Fatalf("decode /v1/version: %v", err)
	}
	if ver.Protocol != 2 {
		t.Fatalf("compat protocol = %d, want 2", ver.Protocol)
	}
	if !slices.Contains(ver.Features, "gateway_v1") {
		t.Fatalf("expected gateway_v1 in compat features, got %v", ver.Features)
	}

	vpnsResp, err := compatHTTP.Get("http://unix/v1/vpns")
	if err != nil {
		t.Fatalf("compat GET /v1/vpns: %v", err)
	}
	defer func() { _ = vpnsResp.Body.Close() }()
	if vpnsResp.StatusCode != http.StatusOK {
		t.Fatalf("compat /v1/vpns status = %d, want 200", vpnsResp.StatusCode)
	}
	var vpnsPayload struct {
		Default string                      `json:"default"`
		VPNs    []netapi.CompatTunnelStatus `json:"vpns"`
	}
	if err := json.NewDecoder(vpnsResp.Body).Decode(&vpnsPayload); err != nil {
		t.Fatalf("decode /v1/vpns: %v", err)
	}
	if len(vpnsPayload.VPNs) != 1 || vpnsPayload.VPNs[0].ID != "corp" {
		t.Fatalf("unexpected compat /v1/vpns: %+v", vpnsPayload)
	}

	gwResp, err := compatHTTP.Get("http://unix/v1/gateway")
	if err != nil {
		t.Fatalf("compat GET /v1/gateway: %v", err)
	}
	defer func() { _ = gwResp.Body.Close() }()
	if gwResp.StatusCode != http.StatusOK {
		t.Fatalf("compat /v1/gateway status = %d, want 200", gwResp.StatusCode)
	}
	var gwStatus tsgateway.Status
	if err := json.NewDecoder(gwResp.Body).Decode(&gwStatus); err != nil {
		t.Fatalf("decode /v1/gateway: %v", err)
	}
	if gwStatus.Enabled || gwStatus.Placement != tsgateway.PlacementOff {
		t.Fatalf("unexpected initial /v1/gateway status: %+v", gwStatus)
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

func TestRootModeRejectsCallerPathsAndVPNsConfig(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		args []string
	}{
		{name: "socket", args: []string{"serve", "--root-mode", "--socket", "/tmp/evil.sock"}},
		{name: "vpns-config", args: []string{"serve", "--root-mode", "--vpns-config", "/tmp/vpns.yaml"}},
		{name: "state-dir", args: []string{"serve", "--root-mode", "--state-dir", "/tmp/evil-state"}},
		{name: "run-dir", args: []string{"serve", "--root-mode", "--run-dir", "/tmp/evil-run"}},
		{name: "compat-socket", args: []string{"serve", "--root-mode", "--compat-vpnd", "--compat-socket", "/tmp/evil-compat.sock"}},
		{name: "ts-state-dir", args: []string{"serve", "--root-mode", "--ts-state-dir", "/tmp/evil-ts"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			err := run(context.Background(), tc.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), string(driver.ReasonPolicyDenied)) {
				t.Fatalf("args=%v: expected %s, got %v", tc.args, driver.ReasonPolicyDenied, err)
			}
		})
	}
}

func TestHydrateLegacyVPNsConfigZeroDiskSecrets(t *testing.T) {
	t.Parallel()

	tmpDir, err := os.MkdirTemp("/tmp", "swnetd-hyd-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	const wgPrivateSentinel = "WGPRIVATEKEYSENTINEL1234567890ABCDEFGHIJKLM="
	const wgPSKSentinel = "WGPRESHAREDKEYSENTINEL1234567890ABCDEFGHIJK="
	const ovpnKeySentinel = "OVPN-PRIVATE-KEY-SENTINEL-DO-NOT-PERSIST-9999"
	const ovpnAuthPassSentinel = "OVPN-PASSWORD-SENTINEL-DO-NOT-PERSIST"

	authPath := filepath.Join(tmpDir, "auth.json")
	if err := os.WriteFile(authPath, []byte(`{"username":"alice","password":"`+ovpnAuthPassSentinel+`"}`), 0o600); err != nil {
		t.Fatalf("write auth.json: %v", err)
	}

	vpnsYAML := `
default: corp-wg
profiles:
  - id: corp-wg
    driver: wireguard
    enabled: true
    domains:
      - corp.example
    wg_config: |
      [Interface]
      PrivateKey = ` + wgPrivateSentinel + `
      Address = 10.77.0.2/32
      DNS = 10.77.0.1
      [Peer]
      PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
      PresharedKey = ` + wgPSKSentinel + `
      Endpoint = 198.51.100.20:51820
      AllowedIPs = 10.77.0.0/16
  - id: legacy-ovpn
    driver: openvpn
    enabled: false
    auth_file: ` + authPath + `
    domains:
      - legacy.example
    routes:
      - 10.88.0.0/16
    ovpn: |
      client
      dev tun
      proto udp
      remote vpn.legacy.example 1194
      auth-user-pass /tmp/secret.txt
      <key>
      -----BEGIN PRIVATE KEY-----
      ` + ovpnKeySentinel + `
      -----END PRIVATE KEY-----
      </key>
`
	vpnsPath := filepath.Join(tmpDir, "vpns.yaml")
	if err := os.WriteFile(vpnsPath, []byte(vpnsYAML), 0o600); err != nil {
		t.Fatalf("write vpns.yaml: %v", err)
	}

	stateDir := filepath.Join(tmpDir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}

	r, err := router.NewRouter(router.RouterOptions{StateDir: stateDir})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	reg := builtin.NewRegistry()
	for _, kind := range reg.Kinds() {
		if drv, ok := reg.Get(kind); ok {
			if err := r.RegisterDriver(drv); err != nil {
				t.Fatalf("RegisterDriver(%s): %v", kind, err)
			}
		}
	}

	var stderr bytes.Buffer
	_, err = hydrateLegacyVPNsConfig(context.Background(), r, serveConfig{
		vpnsConfig:  vpnsPath,
		noAutostart: true,
		ownerUID:    os.Geteuid(),
	}, &stderr)
	if err != nil {
		t.Fatalf("hydrateLegacyVPNsConfig: %v", err)
	}

	// Verify both profiles were hydrated.
	if _, ok := r.GetProfile("corp-wg"); !ok {
		t.Fatal("expected corp-wg profile to be registered")
	}
	if _, ok := r.GetProfile("legacy-ovpn"); !ok {
		t.Fatal("expected legacy-ovpn profile to be registered")
	}

	// Verify profiles.json on disk contains ZERO secrets!
	rawDisk, err := os.ReadFile(filepath.Join(stateDir, "profiles.json"))
	if err != nil {
		t.Fatalf("read profiles.json: %v", err)
	}
	diskText := string(rawDisk)
	for _, sentinel := range []string{wgPrivateSentinel, wgPSKSentinel, ovpnKeySentinel, ovpnAuthPassSentinel, "<key>"} {
		if strings.Contains(diskText, sentinel) {
			t.Fatalf("profiles.json leaked secret sentinel %q:\n%s", sentinel, diskText)
		}
	}

	// Verify secrets were stored in RAM vault only.
	wgSec, ok := r.Vault().Load("corp-wg", compatEphemeralVaultSession)
	if !ok {
		t.Fatal("expected corp-wg secrets in RAM vault")
	}
	defer wgSec.Zero()
	if string(wgSec.Values[wireguard.SecretKeyPrivate]) != wgPrivateSentinel {
		t.Fatalf("vault wg private key mismatch")
	}

	ovpnSec, ok := r.Vault().Load("legacy-ovpn", compatEphemeralVaultSession)
	if !ok {
		t.Fatal("expected legacy-ovpn secrets in RAM vault")
	}
	defer ovpnSec.Zero()
	if !strings.Contains(string(ovpnSec.Values[openvpn.SecretKeyPrivateKey]), ovpnKeySentinel) {
		t.Fatalf("vault ovpn private key missing sentinel")
	}
	if string(ovpnSec.Values[openvpn.SecretKeyPassword]) != ovpnAuthPassSentinel {
		t.Fatalf("vault ovpn auth password mismatch")
	}
}

func TestRouterTunnelAdapterListAndRoute(t *testing.T) {
	t.Parallel()

	r, err := router.NewRouter(router.RouterOptions{})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	_, err = r.UpsertProfile(driver.ProfileMeta{
		ID:      "corp",
		Driver:  "wireguard",
		Domains: []string{"corp.example"},
		Config:  map[string]any{metaKeyCompatEnabled: true},
	}, nil)
	if err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	adapter := newRouterTunnelAdapter(r)
	list := adapter.List()
	if len(list) != 1 || list[0].ID != "corp" || list[0].State != multivpn.StateDisconnected || !list[0].Enabled {
		t.Fatalf("unexpected List(): %+v", list)
	}

	// Owned but disconnected profile returns ErrProfileUnavailable; unmatched returns ErrNoRoute.
	if _, _, err := adapter.Route("git.corp.example"); err == nil || !strings.Contains(err.Error(), multivpn.ErrProfileUnavailable.Error()) {
		t.Fatalf("expected ErrProfileUnavailable for disconnected corp domain, got %v", err)
	}
	if _, _, err := adapter.Route("other.example"); err == nil || !strings.Contains(err.Error(), multivpn.ErrNoRoute.Error()) {
		t.Fatalf("expected ErrNoRoute for unmatched domain, got %v", err)
	}

	// Verify tsGatewayBridgeHandler status & verify without panicking.
	gwMgr := tsgateway.NewManager(adapter, tsgateway.Options{StateDir: t.TempDir()})
	defer gwMgr.Shutdown()
	handler := newTSGatewayBridgeHandler(gwMgr, r)
	if gst := handler.Status(); gst.Enabled || gst.State != "stopped" {
		t.Fatalf("unexpected gateway status: %+v", gst)
	}
	vResp, err := handler.Verify(context.Background())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if vResp.Verification != "unverified" || len(vResp.Checks) != 2 {
		t.Fatalf("unexpected Verify response: %+v", vResp)
	}
}

func unixHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

func waitForSocket(t *testing.T, path string, done <-chan error, timeout time.Duration) {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()

	for {
		var d net.Dialer
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		conn, err := d.DialContext(ctx, "unix", path)
		cancel()
		if err == nil {
			_ = conn.Close()
			return
		}
		select {
		case runErr := <-done:
			t.Fatalf("daemon exited before socket %q became ready: %v", path, runErr)
		case <-deadline.C:
			t.Fatalf("timed out waiting for socket %q", path)
		case <-ticker.C:
		}
	}
}
