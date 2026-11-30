package native

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/netmon"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// Change is a wake or a network change that can break the work tunnel.
type Change struct {
	Kind   string // wake or network
	Detail string
}

// changeOf describes a network monitor event, or returns false for one that cannot
// affect the tunnel, such as the tunnel's own interface appearing.
func changeOf(delta *netmon.ChangeDelta) (Change, bool) {
	switch {
	case delta.IsInitialState:
		return Change{}, false
	case delta.TimeJumped():
		return Change{Kind: "wake", Detail: fmt.Sprintf("slept about %s", delta.JumpDuration.Round(time.Second))}, true
	case delta.DefaultInterfaceChanged:
		return Change{Kind: "network", Detail: "default route now on " + delta.DefaultRouteInterface}, true
	}
	return Change{}, false
}

// Probe is one check of work DNS through the tunnel.
type Probe struct {
	Trigger string
	OK      bool
	Took    time.Duration
	Problem string
}

const (
	keyExpiryWarning   = 30 * 24 * time.Hour
	blockedLogCooldown = 30 * time.Second
	dnsErrorCooldown   = 10 * time.Second
)

// Watch records what a laptop does to the work VPN: wakes, network changes, probes
// through the tunnel and VPN state changes, as JSON lines in a journal, so a working
// day can be measured. The work VPN drops every session across a sleep, so on wake
// Watch restarts OpenVPN at once and the service asks for a code, instead of waiting
// for OpenVPN's keepalive to notice. A network change alone keeps the session, so it
// is only probed.
type Watch struct {
	// Lookup asks work DNS through the tunnel.
	Lookup func(ctx context.Context, name string) (workvpn.Answer, error)
	// Name is the work name probed; any answer from the work DNS server proves the path.
	Name string
	// State reads the VPN service's status.
	State func() workvpn.Status
	// Restart starts the VPN session again; it is called on wake.
	Restart func() error
	Tunnel  *Tunnel
	Stats   *workvpn.ProxyStats
	// DNS, when set, holds DNS responder failure counts and recent failures.
	DNS *workvpn.DNSStats
	// AddressPool, when set, returns the live synthetic address pool stats.
	AddressPool func() *workvpn.AddressPoolStats
	// TailnetStatus, when set, returns the native node's approved primary routes and key expiry.
	TailnetStatus func(ctx context.Context) (approved []string, expiry time.Time, err error)
	// Advertise lists the prefixes the native gateway expects Tailscale to approve.
	Advertise []string
	// FlushDNS, when set, clears the host DNS cache on VPN state transitions so stale
	// SERVFAIL answers do not outlive reconnects or on/off switches.
	FlushDNS func(ctx context.Context)
	// Conflicts, when set, lists other tunnels that can break the work VPN.
	Conflicts func(ctx context.Context) []string
	// Journal receives one JSON line per event. It never sees a code.
	Journal io.Writer
	// Log receives a readable line for each wake, network change and failed probe.
	Log io.Writer
	// Interval is the time between probes while connected; Settle is the wait after a
	// change before probing, while the network finishes changing.
	Interval, Settle time.Duration
	// Now, when set, overrides time.Now in tests.
	Now func() time.Time

	mu        sync.Mutex // serialises journal lines
	alertMu   sync.Mutex
	lastAlert map[string]time.Time
}

func (w *Watch) clockNow() time.Time {
	if w.Now != nil {
		return w.Now().UTC()
	}
	return time.Now().UTC()
}

func shouldFlushDNS(from, to string) bool {
	if from == to {
		return false
	}
	if to == "connected" && from != "" {
		return true
	}
	return (from == "off") != (to == "off")
}

// Run watches until ctx ends.
func (w *Watch) Run(ctx context.Context, changes <-chan Change) {
	periodic := time.NewTicker(w.Interval)
	defer periodic.Stop()
	states := time.NewTicker(time.Second)
	defer states.Stop()
	settle := time.NewTimer(0)
	<-settle.C
	var pending []Change
	lastState := w.State().State
	for {
		select {
		case <-ctx.Done():
			return
		case change := <-changes:
			w.record(map[string]any{"event": change.Kind, "detail": change.Detail, "vpn": w.State().State})
			w.logf("%s: %s", change.Kind, change.Detail)
			if state := w.State().State; change.Kind == "wake" && w.Restart != nil && (state == "connected" || state == "reconnecting") {
				err := w.Restart()
				problem := ""
				if err != nil {
					problem = err.Error()
				}
				w.record(map[string]any{"event": "restart", "reason": "wake", "problem": problem})
				w.logf("restarted the work VPN after waking; enter a fresh code with sw vpn connect")
			}
			pending = append(pending, change)
			settle.Reset(w.Settle)
		case <-settle.C:
			trigger := pending[len(pending)-1].Kind
			pending = nil
			if w.State().State == "connected" {
				w.probe(ctx, trigger)
			}
		case <-periodic.C:
			if w.State().State == "connected" {
				w.probe(ctx, "periodic")
			}
		case <-states.C:
			if status := w.State(); status.State != lastState {
				prev := lastState
				lastState = status.State
				w.record(map[string]any{"event": "vpn", "state": status.State, "problem": status.Problem})
				if status.State == "connected" {
					w.DNS.ResetNeedsCode()
				}
				if shouldFlushDNS(prev, status.State) && w.FlushDNS != nil {
					w.FlushDNS(ctx)
					w.record(map[string]any{"event": "dns_flush", "from": prev, "to": status.State})
				}
			}
		}
	}
}

// RecordDNSErrorFrom logs and journals a rate-limited DNS failure event, including the
// querying client IP when known.
func (w *Watch) RecordDNSErrorFrom(name, stage, client string, err error) {
	if err == nil {
		return
	}
	if !w.allowAlert("dns:"+stage+":"+name+":"+client, dnsErrorCooldown) {
		return
	}
	w.record(map[string]any{"event": "dns_error", "stage": stage, "host": name, "client": client, "problem": err.Error()})
	if client != "" {
		w.logf("DNS %s failed for %s (from %s): %v", stage, name, client, err)
	} else {
		w.logf("DNS %s failed for %s: %v", stage, name, err)
	}
}

// RecordBlockedFrom records a rate-limited blocked-needs-code alert along with the
// querying client IP when known.
func (w *Watch) RecordBlockedFrom(host, client string) {
	if w.State == nil || w.State().State != "needs-code" {
		return
	}
	w.DNS.RecordNeedsCodeFrom(host, client)
	if !w.allowAlert("blocked:"+host+":"+client, blockedLogCooldown) {
		return
	}
	w.record(map[string]any{"event": "blocked_needs_code", "host": host, "client": client})
	if client != "" {
		w.logf("blocked %s (from %s) — work VPN needs an MFA code; run sw vpn connect or sw vpn off", host, client)
	} else {
		w.logf("blocked %s — work VPN needs an MFA code; run sw vpn connect or sw vpn off", host)
	}
}

func (w *Watch) allowAlert(key string, cooldown time.Duration) bool {
	now := w.clockNow()
	w.alertMu.Lock()
	defer w.alertMu.Unlock()
	if w.lastAlert == nil {
		w.lastAlert = map[string]time.Time{}
	}
	if prev, ok := w.lastAlert[key]; ok && now.Sub(prev) < cooldown {
		return false
	}
	w.lastAlert[key] = now
	return true
}

// probe checks work DNS through the tunnel and records the outcome.
func (w *Watch) probe(ctx context.Context, trigger string) Probe {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	started := w.clockNow()
	answer, err := w.Lookup(ctx, w.Name)
	p := Probe{Trigger: trigger, Took: w.clockNow().Sub(started).Round(time.Millisecond), OK: true}
	switch {
	case err != nil:
		p.OK, p.Problem = false, err.Error()
	case answer.RCode != dnsmessage.RCodeSuccess && answer.RCode != dnsmessage.RCodeNameError:
		p.OK, p.Problem = false, "work DNS returned "+answer.RCode.String()
	}
	w.record(map[string]any{"event": "probe", "trigger": p.Trigger, "ok": p.OK, "took_ms": p.Took.Milliseconds(), "problem": p.Problem})
	if !p.OK {
		w.logf("work DNS through the tunnel failed after a %s check: %s", trigger, p.Problem)
	}
	return p
}

// Health checks the gateway now, in the cloud gateway's report format.
func (w *Watch) Health(ctx context.Context) workvpn.Health {
	build := workvpn.BuildContract(version.CurrentBuild())
	h := workvpn.Health{Services: map[string]string{"native-gateway": "active"}, Daemon: &build, ControlService: &build, Tunnel: "up", VPNDNS: "not-checked"}
	if w.Stats != nil {
		h.Proxy = w.Stats.Copy()
	}
	if w.DNS != nil {
		h.DNS = w.DNS.Copy()
	}
	if w.AddressPool != nil {
		h.AddressPool = w.AddressPool()
	}
	if w.Conflicts != nil {
		h.Problems = append(h.Problems, w.Conflicts(ctx)...)
	}
	if w.TailnetStatus != nil {
		if approved, expiry, err := w.TailnetStatus(ctx); err != nil {
			h.Problems = append(h.Problems, "cannot read Tailscale route approval")
		} else {
			if !expiry.IsZero() {
				exp := expiry.UTC()
				h.KeyExpiry = &exp
				if exp.Sub(w.clockNow()) < keyExpiryWarning {
					h.Problems = append(h.Problems, "the gateway's Tailscale key expires on "+exp.Format("2 January 2006")+"; re-authenticate it before then")
				}
			}
			for _, route := range w.Advertise {
				if !slices.Contains(approved, route) {
					h.UnapprovedRoutes = append(h.UnapprovedRoutes, route)
				}
			}
			if len(h.UnapprovedRoutes) > 0 {
				h.Problems = append(h.Problems, "Tailscale routes await approval: "+strings.Join(h.UnapprovedRoutes, ", ")+" — update tailnet policy or approve in Tailscale Admin Console")
			}
		}
	}
	h.Problems = append(h.Problems, workvpn.EvaluatePoolProblems(h.AddressPool, h.DNS)...)
	if w.Tunnel == nil || w.Tunnel.Name() == "" {
		h.Tunnel = "missing"
		h.Problems = append(h.Problems, "work VPN tunnel is down")
		return h
	}
	if p := w.probe(ctx, "health"); p.OK {
		h.VPNDNS = "ok"
	} else {
		h.VPNDNS = "failed"
		h.Problems = append(h.Problems, "work DNS through the VPN failed")
	}
	return h
}

func (w *Watch) record(event map[string]any) {
	if w.Journal == nil {
		return
	}
	event["time"] = w.clockNow().Format(time.RFC3339)
	for key, value := range event {
		if value == "" {
			delete(event, key)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = json.NewEncoder(w.Journal).Encode(event)
}

func (w *Watch) logf(format string, args ...any) {
	if w.Log != nil {
		_, _ = fmt.Fprintf(w.Log, format+"\n", args...)
	}
}
