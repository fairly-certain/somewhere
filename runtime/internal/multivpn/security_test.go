package multivpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type countingStubTunnel struct {
	id     string
	closed atomic.Bool
}

func (c *countingStubTunnel) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return nil, errors.New("stub")
}
func (c *countingStubTunnel) LookupHost(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}
func (c *countingStubTunnel) Status() TunnelStatus {
	st := StateConnected
	if c.closed.Load() {
		st = StateDisconnected
	}
	return TunnelStatus{ID: c.id, Driver: DriverOpenVPN, State: st, UpdatedAt: time.Now().UTC()}
}
func (c *countingStubTunnel) Close() error {
	c.closed.Store(true)
	return nil
}

func TestControlRejectsPathFields(t *testing.T) {
	t.Parallel()

	mgr := NewManager()
	mgr.SetSecurityPolicy(HelperSecurityPolicy{
		StrictRootMode: true,
		HelperStateDir: t.TempDir(),
	})

	badProfiles := []struct {
		name string
		prof ProfileConfig
	}{
		{"config_file", ProfileConfig{ID: "corp", Driver: DriverOpenVPN, ConfigFile: "/etc/passwd"}},
		{"openvpn_binary", ProfileConfig{ID: "corp", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n", OpenVPNBinary: "/tmp/evil"}},
		{"state_dir", ProfileConfig{ID: "corp", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n", StateDir: "/tmp/evil"}},
		{"auth_file", ProfileConfig{ID: "corp", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n", AuthFile: "/etc/shadow"}},
		{"dial_bridge_socket", ProfileConfig{ID: "corp", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n", DialBridgeSocket: "/tmp/sock"}},
		{"control_socket", ProfileConfig{ID: "corp", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n", ControlSocket: "/etc/sudoers"}},
		{"non_loopback_socks", ProfileConfig{ID: "corp", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n", SocksListen: "0.0.0.0:1080"}},
		{"non_loopback_http", ProfileConfig{ID: "corp", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n", HTTPListen: "0.0.0.0:8080"}},
	}

	for _, tc := range badProfiles {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := mgr.Upsert(tc.prof)
			if !errors.Is(err, ErrForbiddenRootField) {
				t.Fatalf("expected ErrForbiddenRootField for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestControlUpsert255KiBInlineOVPNSucceedsAndVersionEndpointWorks(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	sock := filepath.Join(tmp, "control.sock")
	mgr := NewManager()
	mgr.SetSecurityPolicy(HelperSecurityPolicy{
		StrictRootMode:   true,
		HelperStateDir:   filepath.Join(tmp, "state"),
		DesiredStorePath: filepath.Join(tmp, "state", "desired.json"),
		Warning:          "test-warning",
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- ServeControlWithGateway(ctx, sock, -1, mgr, nil)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", sock)
			},
		},
	}

	// Wait for socket.
	var verResp *http.Response
	var err error
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for range 40 {
		verResp, err = client.Get("http://unix/v1/version")
		if err == nil {
			break
		}
		<-ticker.C
	}
	if err != nil {
		t.Fatalf("GET /v1/version failed: %v", err)
	}
	defer func() { _ = verResp.Body.Close() }()
	var ver HelperVersionInfo
	if err := json.NewDecoder(verResp.Body).Decode(&ver); err != nil {
		t.Fatalf("decode version: %v", err)
	}
	if ver.Protocol != 2 || !ver.RootMode || ver.Warning != "test-warning" {
		t.Fatalf("unexpected version info: %+v", ver)
	}

	// Build a ~250 KiB inline .ovpn (64-char PEM lines respecting OpenVPN's 255-byte OPTION_LINE_SIZE)
	// and verify upsert succeeds through the 640 KiB cap.
	certPad := strings.Repeat(strings.Repeat("A", 64)+"\n", 3800)
	bigOVPN := "client\ndev tun\nremote vpn.example 1194\n<ca>\n-----BEGIN CERTIFICATE-----\n" + certPad + "-----END CERTIFICATE-----\n</ca>\n"
	reqBody, err := json.Marshal(controlRequest{
		Action: "upsert",
		Profile: &ProfileConfig{
			ID:      "corp",
			Driver:  DriverOpenVPN,
			OVPN:    bigOVPN,
			Domains: []string{"corp.example"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Post("http://unix/v1/control", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST /v1/control failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for 240 KiB inline .ovpn upsert, got %d", resp.StatusCode)
	}

	cancel()
	_ = <-done
}

func TestControlSocketRejectsForeignPeerUID(t *testing.T) {
	t.Parallel()

	// Verify middleware rejects foreign UID and permits root (0) and enrolled UID.
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mw := peerUIDPolicyMiddleware(501, okHandler)

	cases := []struct {
		name     string
		uid      int
		hasUID   bool
		wantCode int
	}{
		{"enrolled uid", 501, true, http.StatusOK},
		{"root uid", 0, true, http.StatusOK},
		{"foreign uid", 502, true, http.StatusForbidden},
		{"missing uid", -1, false, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "http://unix/v1/vpns", nil)
			if tc.hasUID {
				req = req.WithContext(context.WithValue(req.Context(), peerUIDContextKey{}, tc.uid))
			}
			rr := httptest.NewRecorder()
			mw.ServeHTTP(rr, req)
			if rr.Code != tc.wantCode {
				t.Fatalf("got status %d, want %d (body=%s)", rr.Code, tc.wantCode, rr.Body.String())
			}
		})
	}

	// Verify peerUIDFromConn returns our actual euid on a real Unix socket pair.
	sock := filepath.Join(t.TempDir(), "peer.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	uidCh := make(chan int, 1)
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		uid, credErr := peerUIDFromConn(c)
		if credErr != nil {
			uidCh <- -1
			return
		}
		uidCh <- uid
	}()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	gotUID := <-uidCh
	if gotUID != os.Geteuid() {
		t.Fatalf("peerUIDFromConn returned %d, want euid %d", gotUID, os.Geteuid())
	}
}

func TestStateDirRefusesSymlinkOrNonRootComponent(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	// When running unprivileged, temp dirs are non-root owned; either symlink or non-root fails with ErrInsecureRootPath.
	if err := ValidateRootOwnedPath(link, false); !errors.Is(err, ErrInsecureRootPath) {
		t.Fatalf("expected ErrInsecureRootPath for %s, got %v", link, err)
	}
	if err := ValidateRootOwnedPath("relative/path", false); !errors.Is(err, ErrInsecureRootPath) {
		t.Fatalf("expected ErrInsecureRootPath for relative path, got %v", err)
	}
}

func TestPinnedOpenVPNHashMismatchRefusesSpawn(t *testing.T) {
	t.Parallel()

	binPath := filepath.Join(t.TempDir(), "fake-openvpn")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := resolveManagedOpenVPNBinary(ProfileConfig{
		StrictRootMode:      true,
		PinnedOpenVPNBinary: binPath,
		PinnedOpenVPNSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	})
	if !errors.Is(err, ErrOpenVPNHashMismatch) {
		t.Fatalf("expected ErrOpenVPNHashMismatch, got %v", err)
	}
	realHash, err := SHA256File(binPath)
	if err != nil {
		t.Fatal(err)
	}
	gotBin, err := resolveManagedOpenVPNBinary(ProfileConfig{
		StrictRootMode:      true,
		PinnedOpenVPNBinary: binPath,
		PinnedOpenVPNSHA256: realHash,
	})
	if err != nil || gotBin != binPath {
		t.Fatalf("expected pinned binary %s to succeed, got (%q, %v)", binPath, gotBin, err)
	}
}

func TestLaunchArgsEndWithScriptSecurity1(t *testing.T) {
	t.Parallel()

	args := buildOpenVPNLaunchArgs("/var/db/somewhere/vpnd/runtime.ovpn", "/var/db/somewhere/vpnd/m-1234.sock", RoutingSplitGateway)
	cfgIdx := -1
	ssIdx := -1
	verbIdx := -1
	dnsDisableIdx := -1
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--config" {
			cfgIdx = i
		}
		if args[i] == "--script-security" && args[i+1] == "1" {
			ssIdx = i
		}
		if args[i] == "--verb" && args[i+1] == "3" {
			verbIdx = i
		}
		if args[i] == "--dns-updown" && args[i+1] == "disable" {
			dnsDisableIdx = i
		}
	}
	if cfgIdx < 0 || ssIdx < 0 || verbIdx < 0 || dnsDisableIdx < 0 {
		t.Fatalf("missing required flags in %v", args)
	}
	if ssIdx <= cfgIdx || verbIdx <= cfgIdx || dnsDisableIdx <= cfgIdx {
		t.Fatalf("--script-security 1, --verb 3, and --dns-updown disable must appear AFTER --config: %v", args)
	}
	fullArgs := buildOpenVPNLaunchArgs("/var/db/somewhere/vpnd/runtime.ovpn", "/var/db/somewhere/vpnd/m-1234.sock", RoutingFullTunnel)
	for _, a := range fullArgs {
		if a == "--dns-updown" {
			t.Fatalf("full_tunnel mode should not disable dns-updown: %v", fullArgs)
		}
	}
}

func TestUpsertMetaOnlyKeepsTunnel(t *testing.T) {
	t.Parallel()

	mgr := NewManager()
	base := ProfileConfig{
		ID:       "work",
		Driver:   DriverOpenVPN,
		OVPN:     "client\ndev tun\nremote vpn.example 1194\n",
		Domains:  []string{"a.example"},
		Priority: 10,
	}
	if err := mgr.Upsert(base); err != nil {
		t.Fatal(err)
	}
	stub := &countingStubTunnel{id: "work"}
	if err := mgr.AttachTunnel("work", stub); err != nil {
		t.Fatal(err)
	}

	// Metadata-only update (new domain + DNS + priority): must NOT close the live tunnel!
	metaUpdate := base
	metaUpdate.Domains = []string{"a.example", "b.example"}
	metaUpdate.DNS = []string{"10.0.0.53"}
	metaUpdate.Priority = 20
	if err := mgr.Upsert(metaUpdate); err != nil {
		t.Fatal(err)
	}
	if stub.closed.Load() {
		t.Fatalf("metadata-only Upsert must NOT close live tunnel")
	}
	st, err := mgr.Status("work")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateConnected || len(st.Domains) != 2 || len(st.DNS) != 1 {
		t.Fatalf("expected live tunnel with updated domains/dns, got %+v", st)
	}

	// Tunnel-affecting update (different OVPN remote): MUST close old tunnel.
	specUpdate := metaUpdate
	specUpdate.OVPN = "client\ndev tun\nremote vpn2.example 1194\n"
	if err := mgr.Upsert(specUpdate); err != nil {
		t.Fatal(err)
	}
	if !stub.closed.Load() {
		t.Fatalf("tunnel-spec Upsert must close the previous tunnel")
	}
}

func TestWireGuardRejectsPostUpHooks(t *testing.T) {
	t.Parallel()

	wg := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\nPostUp = /bin/sh -c evil\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nAllowedIPs = 10.0.0.0/24\n"
	if _, err := ParseWireGuardConfig(wg); err == nil {
		t.Fatalf("expected PostUp hook to be rejected")
	}
}

func TestOpenVPNPushReplyDNSAndContinuationNoLeak(t *testing.T) {
	t.Parallel()

	o := &OpenVPNTunnel{
		profile: ProfileConfig{ID: "corp"},
		status:  TunnelStatus{ID: "corp", Driver: DriverOpenVPN, State: StateConnecting},
	}
	// Multi-part push reply containing sensitive auth-token + dhcp-option DNS + OpenVPN 2.6 dns server.
	o.handleLogLine(">LOG:1700000000,,PUSH: Received control message: 'PUSH_REPLY,auth-token SUPERSECRETTOKEN,dhcp-option DNS 10.10.0.2,push-continuation 2'")
	if len(o.Status().PushedDNS) != 0 {
		t.Fatalf("expected pushed DNS to wait for final continuation, got %v", o.Status().PushedDNS)
	}
	o.handleLogLine(">LOG:1700000001,,PUSH: Received control message: 'PUSH_REPLY,dns server 0 address 10.10.0.3 10.10.0.4,push-continuation 1'")
	st := o.Status()
	want := []string{"10.10.0.2", "10.10.0.3", "10.10.0.4"}
	if strings.Join(st.PushedDNS, ",") != strings.Join(want, ",") {
		t.Fatalf("got pushed DNS %v, want %v", st.PushedDNS, want)
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), "SUPERSECRETTOKEN") {
		t.Fatalf("auth-token leaked into TunnelStatus: %s", string(raw))
	}
}
