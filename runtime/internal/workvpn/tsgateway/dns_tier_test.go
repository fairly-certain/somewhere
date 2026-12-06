package tsgateway

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

func TestManagerShutdownPreservesDesiredAndReauthRequiresAuthKey(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	mgr := NewManager(nil, Options{StateDir: tmp})
	mgr.persistDesired(desiredGatewayConfig{Enabled: true, Hostname: "sw-vpn-gw"})

	// Shutdown (SIGTERM/reboot/upgrade) must NOT erase desired-gateway.json.
	mgr.Shutdown()
	raw, err := os.ReadFile(mgr.desiredPath())
	if err != nil {
		t.Fatalf("expected desired-gateway.json after Shutdown: %v", err)
	}
	if string(raw) == "" || !containsSubstring(string(raw), `"enabled": true`) {
		t.Fatalf("Shutdown unexpectedly disabled desired-gateway.json: %s", raw)
	}

	// Reauth without an auth key must fail closed without wiping tsnet/.
	tsnetMarker := filepath.Join(tmp, "tsnet", "tailscaled.state")
	if err := os.MkdirAll(filepath.Dir(tsnetMarker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tsnetMarker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Start(context.Background(), StartRequest{Reauth: true}); err == nil {
		t.Fatal("expected Start(Reauth: true) without AuthKey to fail")
	}
	if _, err := os.Stat(tsnetMarker); err != nil {
		t.Fatalf("tsnet state should remain intact when Reauth lacks AuthKey: %v", err)
	}

	// Explicit Stop DOES persist enabled=false.
	mgr.Stop()
	raw, err = os.ReadFile(mgr.desiredPath())
	if err != nil {
		t.Fatalf("read desired-gateway.json after Stop: %v", err)
	}
	if !containsSubstring(string(raw), `"enabled": false`) {
		t.Fatalf("Stop should persist enabled=false: %s", raw)
	}
}

func containsSubstring(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestTieredDNSUpstreamPrecedenceAndSafety(t *testing.T) {
	t.Parallel()

	profilesWithPushed := []multivpn.TunnelStatus{
		{ID: "corp", PushedDNS: []string{"10.10.0.53"}},
	}
	profilesWithExplicit := []multivpn.TunnelStatus{
		{ID: "corp", DNS: []string{"10.20.0.53"}, PushedDNS: []string{"10.10.0.53"}},
	}

	// Tier 1: explicit override beats everything.
	if got := selectTieredDNSUpstream("10.99.0.53", profilesWithExplicit, ""); got != "10.99.0.53" {
		t.Fatalf("tier 1 explicit override failed: got %q", got)
	}
	// Tier 1b: profile.DNS beats OpenVPN PUSH_REPLY DNS.
	if got := selectTieredDNSUpstream("", profilesWithExplicit, ""); got != "10.20.0.53" {
		t.Fatalf("tier 1b profile.DNS failed: got %q", got)
	}
	// Tier 2: OpenVPN PUSH_REPLY DNS beats fallback.
	if got := selectTieredDNSUpstream("", profilesWithPushed, ""); got != "10.10.0.53" {
		t.Fatalf("tier 2 pushed DNS failed: got %q", got)
	}
	// Unsafe resolvers (MagicDNS/loopback/synthetic) are ignored and fall back to 9.9.9.9.
	if got := selectTieredDNSUpstream("100.100.100.100", nil, ""); got != "9.9.9.9" {
		t.Fatalf("unsafe MagicDNS should fall back to 9.9.9.9, got %q", got)
	}
	// Tier 3: public fallback when neither explicit nor pushed DNS exists.
	if got := selectTieredDNSUpstream("", nil, ""); got != "9.9.9.9" {
		t.Fatalf("tier 3 fallback failed: got %q", got)
	}
}
