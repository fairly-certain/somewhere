package multivpn

import (
	"context"
	"net/netip"
	"strings"
	"syscall"
	"testing"
)

func TestDarwinEndpointSource(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.8")
	host := "destination: 203.0.113.8\n mask: 255.255.255.255\n gateway: 192.168.1.1\n interface: en0\n flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>"
	fallback := "destination: default\n gateway: 192.168.1.1\n interface: en0"
	if gw, ok := redundantEndpointRoute(ip, host, fallback); !ok || gw.String() != "192.168.1.1" {
		t.Fatal("missed redundant static route")
	}
	hostFlag := strings.Replace(strings.Replace(host, " mask: 255.255.255.255\n", "", 1), "STATIC", "STATIC,HOST", 1)
	if _, ok := redundantEndpointRoute(ip, hostFlag, fallback); !ok {
		t.Fatal("missed host route without an explicit mask")
	}
	for _, change := range [][2]string{{"en0", "en1"}, {"192.168.1.1", "192.168.1.2"}, {"255.255.255.255", "255.255.0.0"}, {"STATIC", "REJECT"}, {"STATIC", "STATIC,IFSCOPE"}, {"203.0.113.8", "203.0.113.9"}} {
		if _, ok := redundantEndpointRoute(ip, strings.ReplaceAll(host, change[0], change[1]), fallback); ok {
			t.Errorf("accepted unrelated route %v", change)
		}
	}
}

func TestVPNSourceOnlyBindsSingleUDPClient(t *testing.T) {
	for _, tc := range []struct {
		remote string
		index  int
		source string
		want   bool
	}{
		{"remote 203.0.113.8 1194 udp", 0, "192.168.1.9", true},
		{"remote 203.0.113.8 1194 udp", -2, "192.168.1.9", false},
		{"remote 203.0.113.8 1194 tcp-client", 0, "192.168.1.9", false},
		{"remote vpn.example.org", 0, "192.168.1.9", false},
		{"remote 203.0.113.8", 0, "", false},
	} {
		lines := []string{tc.remote, "nobind"}
		bindVPNSource(lines, tc.index, 1, "", func(netip.Addr) netip.Addr { ip, _ := netip.ParseAddr(tc.source); return ip })
		want := "nobind"
		if tc.want {
			want = "local 192.168.1.9\nlport 0"
		}
		if lines[1] != want || lines[0] != tc.remote {
			t.Errorf("%+v got %v", tc, lines)
		}
	}
}

func TestValidateVPNSourceAfterAddressChange(t *testing.T) {
	endpoint := netip.MustParseAddr("203.0.113.8")
	gateway := netip.MustParseAddr("192.168.1.1")
	current := netip.MustParseAddr("192.168.1.9")
	for _, stale := range []bool{false, true} {
		got := validatedVPNSource(t.Context(), gateway, endpoint, func(_ context.Context, peer, source netip.Addr) (netip.Addr, error) {
			if peer == gateway && !source.IsValid() {
				return current, nil
			}
			if peer != endpoint || source != current {
				t.Fatalf("unexpected probe %v via %v", peer, source)
			}
			if stale {
				return netip.Addr{}, syscall.EADDRNOTAVAIL
			}
			return source, nil
		})
		if (stale && got.IsValid()) || (!stale && got != current) {
			t.Fatalf("stale=%v source=%v", stale, got)
		}
	}
}
