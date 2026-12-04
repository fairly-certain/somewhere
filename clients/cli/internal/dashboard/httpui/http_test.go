package httpui

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHostAllowedLoopbackAndExplicitAllowlist(t *testing.T) {
	for _, host := range []string{
		"127.0.0.1",
		"127.0.0.1:7070",
		"localhost",
		"localhost:7070",
		"LOCALHOST:7070",
		"[::1]",
		"[::1]:7070",
	} {
		if !HostAllowed(host, nil) {
			t.Fatalf("expected loopback host %q to be allowed", host)
		}
	}
	for _, host := range []string{
		"",
		"rebind.example",
		"rebind.example:7070",
		"127.0.0.1.evil.example:7070",
		"localhost.evil.example:7070",
		"127.0.0.1:0",
		"127.0.0.1:99999",
		"127.0.0.1/path",
		"user@127.0.0.1:7070",
		"::1",
	} {
		if HostAllowed(host, nil) {
			t.Fatalf("expected host %q to be refused", host)
		}
	}
	if !HostAllowed("dash.tailnet.ts.net:443", []string{"dash.tailnet.ts.net"}) {
		t.Fatal("explicitly allowlisted host should be accepted")
	}
	if HostAllowed("rebind.example:7070", []string{"0.0.0.0", "::", "*"}) {
		t.Fatal("wildcard listen addresses must never allow arbitrary Host headers")
	}
}

func TestActionRefusesDNSRebindingEvenWithMatchingOrigin(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://rebind.example:7070/api/hosts/gate/machines/m1/wake", nil)
	req.Header.Set("Origin", "http://rebind.example:7070")
	req.Header.Set("X-Sw-Action", "1")
	rec := httptest.NewRecorder()
	if Action(rec, req) {
		t.Fatal("DNS-rebound action with matching foreign Host and Origin must be refused")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", rec.Code)
	}

	// Loopback with matching Origin succeeds.
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/api/hosts/gate/machines/m1/wake", nil)
	okReq.Header.Set("Origin", "http://127.0.0.1:7070")
	okReq.Header.Set("X-Sw-Action", "1")
	okRec := httptest.NewRecorder()
	if !Action(okRec, okReq) {
		t.Fatalf("loopback action refused: %d %s", okRec.Code, okRec.Body.String())
	}

	// Explicit allowlist in context permits configured tailnet host + Origin.
	tailReq := httptest.NewRequest(http.MethodPost, "https://dash.tailnet.ts.net/api/hosts/gate/machines/m1/wake", nil)
	tailReq.Header.Set("Origin", "https://dash.tailnet.ts.net")
	tailReq.Header.Set("X-Sw-Action", "1")
	tailReq = WithAllowedHosts(tailReq, []string{"dash.tailnet.ts.net"})
	tailRec := httptest.NewRecorder()
	if !Action(tailRec, tailReq) {
		t.Fatalf("allowlisted tailnet action refused: %d %s", tailRec.Code, tailRec.Body.String())
	}
}
