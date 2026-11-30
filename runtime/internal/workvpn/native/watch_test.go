package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/netmon"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

func TestChangesThatCanBreakTheTunnel(t *testing.T) {
	for name, tc := range map[string]struct {
		delta netmon.ChangeDelta
		kind  string
	}{
		"initial":     {netmon.ChangeDelta{IsInitialState: true, JumpDuration: time.Hour}, ""},
		"wake":        {netmon.ChangeDelta{JumpDuration: 20 * time.Minute}, "wake"},
		"new network": {netmon.ChangeDelta{DefaultInterfaceChanged: true, DefaultRouteInterface: "en0"}, "network"},
		"own tunnel":  {netmon.ChangeDelta{InterfaceIPsChanged: true}, ""},
	} {
		change, ok := changeOf(&tc.delta)
		if ok != (tc.kind != "") || change.Kind != tc.kind {
			t.Errorf("%s: %+v, %v", name, change, ok)
		}
	}
}

// journal collects the watch's JSON lines.
type journal struct {
	mu    sync.Mutex
	lines strings.Builder
}

func (j *journal) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.lines.Write(p)
}

func (j *journal) text() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.lines.String()
}

func (j *journal) await(t *testing.T, want string) string {
	t.Helper()
	var text string
	if !wait.For(3*time.Second, func() bool { text = j.text(); return strings.Contains(text, want) }) {
		t.Fatalf("journal lacks %s:\n%s", want, text)
	}
	return text
}

// TestWatchProbesAfterAWakeAndJournalsStates runs in a synctest bubble: the
// watch's settle timer and state ticker move on a fake clock.
func TestWatchProbesAfterAWakeAndJournalsStates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		state, failing := "connected", false
		tunnel := &Tunnel{}
		tunnel.set("utun10")
		var out journal
		restarts := 0
		w := &Watch{
			Restart: func() error { mu.Lock(); defer mu.Unlock(); restarts++; return nil },
			Lookup: func(context.Context, string) (workvpn.Answer, error) {
				mu.Lock()
				defer mu.Unlock()
				if failing {
					return workvpn.Answer{}, errors.New("i/o timeout")
				}
				return workvpn.Answer{RCode: dnsmessage.RCodeNameError}, nil
			},
			Name:   "work.test",
			State:  func() workvpn.Status { mu.Lock(); defer mu.Unlock(); return workvpn.Status{State: state} },
			Tunnel: tunnel, Journal: &out, Interval: time.Hour, Settle: 20 * time.Millisecond,
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		changes := make(chan Change, 1)
		go w.Run(ctx, changes)

		changes <- Change{Kind: "wake", Detail: "slept about 20m0s"}
		out.await(t, `"event":"wake"`)
		out.await(t, `"event":"probe","ok":true,"time"`)
		out.await(t, `"trigger":"wake"`)
		out.await(t, `"event":"restart","reason":"wake"`)

		mu.Lock()
		failing, state = true, "needs-code"
		mu.Unlock()
		out.await(t, `"event":"vpn","state":"needs-code"`)
		// No probe while the VPN is not connected.
		changes <- Change{Kind: "network", Detail: "default route now on en0"}
		out.await(t, `"event":"network"`)
		// Past the settle time, when a probe for the change would have run.
		wait.Advance(50 * time.Millisecond)
		synctest.Wait()
		if text := out.text(); strings.Contains(text, `"trigger":"network"`) {
			t.Fatalf("probed while disconnected:\n%s", text)
		}
		// A wake while the VPN already waits for a code needs no second restart.
		changes <- Change{Kind: "wake", Detail: "slept about 1m0s"}
		out.await(t, `"detail":"slept about 1m0s"`)
		mu.Lock()
		if restarts != 1 {
			t.Fatalf("%d restarts; want one, for the wake while connected", restarts)
		}
		mu.Unlock()
		if h := w.Health(ctx); h.VPNDNS != "failed" || len(h.Problems) != 1 {
			t.Fatalf("health with failing DNS: %+v", h)
		}
		tunnel.set("")
		if h := w.Health(ctx); h.Tunnel != "missing" {
			t.Fatalf("health with no tunnel: %+v", h)
		}
		for line := range strings.Lines(out.await(t, `"trigger":"health"`)) {
			if !strings.HasPrefix(line, "{") {
				t.Fatalf("journal line %q", line)
			}
		}
	})
}

func TestWatchHealthReportsUnapprovedRoutesKeyExpiryAndPoolSaturation(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	dnsStats := &workvpn.DNSStats{}
	dnsStats.RecordFailure("app.work.test", "assign", "synthetic prefix has no free addresses")
	w := &Watch{
		Tunnel:    &Tunnel{},
		DNS:       dnsStats,
		Advertise: []string{"198.19.0.0/16"},
		Now:       func() time.Time { return now },
		AddressPool: func() *workvpn.AddressPoolStats {
			return &workvpn.AddressPoolStats{Prefix: "198.19.0.0/24", Used: 254, Capacity: 254, UtilizationPct: 100, ExhaustedCount: 1}
		},
		TailnetStatus: func(context.Context) ([]string, time.Time, error) {
			return []string{"198.19.0.0/24"}, now.Add(10 * 24 * time.Hour), nil
		},
	}
	h := w.Health(context.Background())
	joined := strings.Join(h.Problems, "\n")
	for _, want := range []string{"await approval: 198.19.0.0/16", "key expires", "pool exhausted", "work VPN tunnel is down"} {
		if !strings.Contains(joined, want) {
			t.Errorf("health problems missing %q:\n%s", want, joined)
		}
	}
	if len(h.UnapprovedRoutes) != 1 || h.UnapprovedRoutes[0] != "198.19.0.0/16" {
		t.Fatalf("unapproved routes = %v", h.UnapprovedRoutes)
	}
	if h.AddressPool == nil || h.AddressPool.Used != 254 || h.DNS == nil || h.DNS.AssignFailed != 1 {
		t.Fatalf("missing pool or dns telemetry: pool=%+v dns=%+v", h.AddressPool, h.DNS)
	}
}

func TestWatchFlushesDNSOnTransitionsAndRateLimitsBlockedNeedsCode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		state := "needs-code"
		flushes := 0
		var out journal
		dnsStats := &workvpn.DNSStats{}
		w := &Watch{
			State:    func() workvpn.Status { mu.Lock(); defer mu.Unlock(); return workvpn.Status{State: state} },
			DNS:      dnsStats,
			Journal:  &out,
			Interval: time.Hour,
			Settle:   time.Hour,
			FlushDNS: func(context.Context) { mu.Lock(); flushes++; mu.Unlock() },
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		changes := make(chan Change, 1)
		go w.Run(ctx, changes)
		synctest.Wait()

		// Two immediate blocked queries for the same host count in DNSStats but emit one journal alert.
		w.RecordBlockedFrom("qa.work.test", "100.64.0.2")
		w.RecordBlockedFrom("qa.work.test", "100.64.0.2")
		snap := dnsStats.Copy()
		if snap.BlockedNeedsCode != 2 {
			t.Fatalf("blocked_needs_code = %d, want 2", snap.BlockedNeedsCode)
		}
		if len(snap.Recent) == 0 || snap.Recent[0].Client != "100.64.0.2" {
			t.Fatalf("blocked_needs_code missing client IP: %+v", snap.Recent)
		}
		if count := strings.Count(out.text(), `"event":"blocked_needs_code"`); count != 1 {
			t.Fatalf("blocked_needs_code journal alerts = %d, want 1", count)
		}
		if !strings.Contains(out.text(), `"client":"100.64.0.2"`) {
			t.Fatalf("blocked_needs_code journal missing client IP:\n%s", out.text())
		}

		// needs-code -> connected flushes DNS cache; connected -> off flushes DNS cache.
		mu.Lock()
		state = "connected"
		mu.Unlock()
		out.await(t, `"event":"dns_flush","from":"needs-code"`)

		mu.Lock()
		state = "off"
		mu.Unlock()
		out.await(t, `"event":"dns_flush","from":"connected"`)

		mu.Lock()
		if flushes != 2 {
			t.Fatalf("flushes = %d, want 2", flushes)
		}
		mu.Unlock()
	})
}

func TestNativeAddressHTTPHandlersListAndPrune(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	book, err := workvpn.LoadAddressBook("", netip.MustParsePrefix("198.19.0.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	book.SetClock(func() time.Time { return now })
	a1, _ := book.Assign("old.staging.corp.example.com")
	a2, _ := book.Assign("active.staging.corp.example.com")
	book.Acquire(a2)
	now = now.Add(2 * time.Hour)

	var ptr atomic.Pointer[workvpn.AddressBook]
	ptr.Store(book)
	mux := http.NewServeMux()
	registerAddressHandlers(mux, &ptr)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/v1/addresses")
	if err != nil {
		t.Fatal(err)
	}
	var snap workvpn.AddressSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if snap.Stats.Used != 2 || snap.Stats.ActiveFlows != 1 || len(snap.Entries) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	pruneResp, err := srv.Client().Post(srv.URL+"/v1/addresses/prune", "application/json", bytes.NewBufferString(`{"older_than":"1h","match":"*.staging.*"}`))
	if err != nil {
		t.Fatal(err)
	}
	var pruned workvpn.PruneAddressesResponse
	if err := json.NewDecoder(pruneResp.Body).Decode(&pruned); err != nil {
		t.Fatal(err)
	}
	_ = pruneResp.Body.Close()
	if pruned.Removed != 1 || pruned.Stats.Used != 1 {
		t.Fatalf("unexpected prune response: %+v", pruned)
	}
	if _, ok := book.Name(a1); ok {
		t.Fatal("idle matching address was not pruned")
	}
	if _, ok := book.Name(a2); !ok {
		t.Fatal("active address was wrongly pruned")
	}

	badResp, err := srv.Client().Post(srv.URL+"/v1/addresses/prune", "application/json", bytes.NewBufferString(`{"older_than":"not-a-duration"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid duration status = %d, want 400", badResp.StatusCode)
	}
}
