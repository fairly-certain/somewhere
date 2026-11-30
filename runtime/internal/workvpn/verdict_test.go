package workvpn

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// The verdict reads the addresses against the gateway's prefix and work routes. A name
// answered outside both is direct when the person turned the VPN off on this computer, and
// not-protected otherwise.
func TestTheVerdictTellsDirectFromNotProtected(t *testing.T) {
	synthetic := netip.MustParsePrefix("198.19.0.0/16")
	public := []netip.Addr{netip.MustParseAddr("87.106.137.120")}
	for _, c := range []struct {
		facts PathFacts
		want  string
	}{
		{PathFacts{Addresses: public, Route: "en0", Off: true}, "direct"},
		{PathFacts{Addresses: public, Route: "en0"}, "not-protected"},
		{PathFacts{Addresses: []netip.Addr{netip.MustParseAddr("198.19.0.205")}, Route: "utun4"}, "via-gateway"},
		{PathFacts{Addresses: []netip.Addr{netip.MustParseAddr("198.19.0.205")}, Route: "en0"}, "not-routed"},
		{PathFacts{Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")}, Route: "tailscale0", WorkRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")}}, "via-work-route"},
		{PathFacts{Addresses: append([]netip.Addr{netip.MustParseAddr("198.19.0.205")}, public...), Route: "utun4"}, "partial"},
		{PathFacts{LookupErr: errors.New("no such host"), Off: true}, "blocked"},
	} {
		c.facts.Synthetic = synthetic
		if got, _, _ := strings.Cut(Verdict(c.facts), ":"); got != c.want {
			t.Errorf("%+v: %s, want %s", c.facts, got, c.want)
		}
	}
}
