package workvpn

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"golang.org/x/net/dns/dnsmessage"
)

func TestHealthReportsStoppedUnitsUnapprovedRoutesAndVPNDNS(t *testing.T) {
	c := hostnameConfig()
	r := &runner.Keyed{Replies: map[string]runner.KeyedReply{
		"systemctl is-active":                         runner.Stdout("active\n"),
		"systemctl is-active forge-vpn-proxy.service": {Result: runner.Result{Stdout: []byte("failed\n")}, Err: errors.New("exit 3")},
		"tailscale status --json":                     runner.Stdout(`{"Self":{"PrimaryRoutes":["10.101.134.75/32","10.54.98.209/32"]}}`),
	}}
	h := CheckHealth(context.Background(), r, c, func(context.Context, string) (Answer, error) { return Answer{}, errors.New("VPN down") })
	problems := strings.Join(h.Problems, "\n")
	for _, want := range []string{"forge-vpn-proxy is failed", "await approval: 198.18.0.0/16", "work DNS through the VPN failed"} {
		if !strings.Contains(problems, want) {
			t.Errorf("health problems lack %q:\n%s", want, problems)
		}
	}
	if h.Services["sw-vpnd"] != "active" || h.VPNDNS != "failed" || len(h.UnapprovedRoutes) != 1 {
		t.Fatalf("unexpected health: %+v", h)
	}
	ok := CheckHealth(context.Background(), r, c, func(context.Context, string) (Answer, error) {
		return Answer{RCode: dnsmessage.RCodeNameError}, nil
	})
	if ok.VPNDNS != "ok" {
		t.Fatal("an NXDOMAIN answer proves the VPN DNS path works")
	}
	for expiry, warn := range map[string]bool{time.Now().Add(10 * 24 * time.Hour).UTC().Format(time.RFC3339): true, time.Now().Add(100 * 24 * time.Hour).UTC().Format(time.RFC3339): false} {
		r.Replies["tailscale status --json"] = runner.Stdout(`{"Self":{"PrimaryRoutes":[],"KeyExpiry":"` + expiry + `"}}`)
		h := CheckHealth(context.Background(), r, c, func(context.Context, string) (Answer, error) { return Answer{}, nil })
		if got := strings.Contains(strings.Join(h.Problems, "\n"), "key expires"); got != warn {
			t.Errorf("expiry %s: warning=%v, want %v", expiry, got, warn)
		}
	}
}

func TestProxyStatsKeepRecentFailuresBounded(t *testing.T) {
	s := &ProxyStats{}
	for range recentFailures + 5 {
		s.failed("app.example.com", 443, "work DNS failed")
	}
	s.proxied()
	if s.Failed != recentFailures+5 || s.Proxied != 1 || len(s.Recent) != recentFailures {
		t.Fatalf("stats: failed=%d proxied=%d recent=%d", s.Failed, s.Proxied, len(s.Recent))
	}
	var none *ProxyStats
	none.failed("x", 1, "y")
	none.proxied()
}

func TestProxyStatsCopyEncodesEmptyRecentFailuresAsArray(t *testing.T) {
	s := &ProxyStats{Started: time.Unix(1700000000, 0).UTC()}
	raw, err := json.Marshal(s.Copy())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"recent_failures":[]`) {
		t.Fatalf("expected non-null empty array for recent_failures, got %s", raw)
	}
}
