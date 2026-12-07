package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/router"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/tsgateway"
)

// tsGatewayBridgeHandler wraps *tsgateway.Manager to implement both netapi.GatewayHandler
// (native sw.net.v1 /v1/gateway*) and netapi.CompatGatewayHandler (legacy --compat-vpnd /v1/gateway*).
type tsGatewayBridgeHandler struct {
	mgr     *tsgateway.Manager
	router  *router.Router
	adapter *routerTunnelAdapter

	mu       sync.Mutex
	verified bool
}

var (
	_ netapi.GatewayHandler       = (*tsGatewayBridgeHandler)(nil)
	_ netapi.CompatGatewayHandler = (*tsGatewayBridgeHandler)(nil)
)

func newTSGatewayBridgeHandler(mgr *tsgateway.Manager, r *router.Router, adapter *routerTunnelAdapter) *tsGatewayBridgeHandler {
	return &tsGatewayBridgeHandler{mgr: mgr, router: r, adapter: adapter}
}

func (h *tsGatewayBridgeHandler) setVerified(ok bool) {
	h.mu.Lock()
	h.verified = ok
	h.mu.Unlock()
}

func (h *tsGatewayBridgeHandler) isVerified() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.verified
}

func (h *tsGatewayBridgeHandler) Status() netapi.GatewayStatus {
	st := h.mgr.Status()
	state := "stopped"
	verification := "unverified"
	detail := st.LastError
	switch {
	case st.LastError != "":
		h.setVerified(false)
		verification = "failed"
		if st.Enabled {
			state = "degraded"
		}
	case st.Enabled && st.TailnetIP != "":
		state = "running"
		detail = st.TailnetIP
		if h.isVerified() {
			verification = "verified"
		}
	case st.Enabled:
		h.setVerified(false)
		state = "starting"
		if st.AuthURL != "" {
			detail = st.AuthURL
		}
	default:
		h.setVerified(false)
	}
	return netapi.GatewayStatus{
		Enabled:      st.Enabled,
		State:        state,
		Placement:    string(st.Placement),
		Verification: verification,
		Detail:       detail,
		UpdatedAt:    time.Now(),
	}
}

func (h *tsGatewayBridgeHandler) Reconcile(ctx context.Context, req netapi.GatewayReconcileRequest) (netapi.GatewayStatus, error) {
	if req.DryRun {
		return h.Status(), nil
	}
	var startReq tsgateway.StartRequest
	if len(req.Config) > 0 && string(req.Config) != "null" {
		if err := json.Unmarshal(req.Config, &startReq); err != nil {
			return h.Status(), driver.NewError(driver.ReasonInvalidArgument, fmt.Sprintf("invalid gateway reconcile config: %v", err), "supply valid gateway JSON config")
		}
	}
	if req.ProfileID != "" && startReq.ProfileID == "" {
		startReq.ProfileID = req.ProfileID
	}
	if startReq.DNSUpstream != "" && h.adapter != nil {
		h.adapter.SetExplicitDNSUpstream(startReq.DNSUpstream)
	}
	h.setVerified(false)
	if _, err := h.mgr.Start(ctx, startReq); err != nil {
		return h.Status(), err
	}
	return h.Status(), nil
}

func (h *tsGatewayBridgeHandler) Verify(_ context.Context) (netapi.GatewayVerifyResponse, error) {
	st := h.mgr.Status()
	checks := make([]netapi.GatewayVerifyCheck, 0, 2)

	gwCheck := netapi.GatewayVerifyCheck{Name: "gateway_running", Status: "unverified", Detail: "gateway is stopped"}
	switch {
	case st.LastError != "":
		gwCheck.Status = "fail"
		gwCheck.Detail = st.LastError
	case st.Enabled && st.TailnetIP != "":
		gwCheck.Status = "pass"
		gwCheck.Detail = fmt.Sprintf("tailnet_ip=%s hostname=%s", st.TailnetIP, st.Hostname)
	case st.Enabled:
		gwCheck.Status = "unverified"
		gwCheck.Detail = "gateway starting; waiting for tailnet IP"
	}
	checks = append(checks, gwCheck)

	profCheck := h.verifyConnectedProfiles(strings.TrimSpace(st.ActiveProfile))
	checks = append(checks, profCheck)

	overall := "verified"
	for _, c := range checks {
		if c.Status == "fail" {
			overall = "failed"
			break
		}
		if c.Status != "pass" {
			overall = "unverified"
		}
	}
	h.setVerified(overall == "verified")
	return netapi.GatewayVerifyResponse{
		Verification: overall,
		Checks:       checks,
		Detail:       gwCheck.Detail,
		CheckedAt:    time.Now(),
	}, nil
}

func (h *tsGatewayBridgeHandler) verifyConnectedProfiles(pinnedProfile string) netapi.GatewayVerifyCheck {
	if pinnedProfile != "" {
		ps, ok := h.router.ProfileState(pinnedProfile)
		if !ok {
			return netapi.GatewayVerifyCheck{
				Name:   "connected_profiles",
				Status: "unverified",
				Detail: fmt.Sprintf("pinned profile %q is not registered", pinnedProfile),
			}
		}
		if ps == driver.StateConnected {
			return netapi.GatewayVerifyCheck{
				Name:   "connected_profiles",
				Status: "pass",
				Detail: fmt.Sprintf("pinned profile %q is connected", pinnedProfile),
			}
		}
		return netapi.GatewayVerifyCheck{
			Name:   "connected_profiles",
			Status: "unverified",
			Detail: fmt.Sprintf("pinned profile %q is not connected (state=%s)", pinnedProfile, ps),
		}
	}

	connected := 0
	for _, p := range h.router.ListProfiles() {
		if ps, ok := h.router.ProfileState(p.ID); ok && ps == driver.StateConnected {
			connected++
		}
	}
	if connected > 0 {
		return netapi.GatewayVerifyCheck{
			Name:   "connected_profiles",
			Status: "pass",
			Detail: fmt.Sprintf("%d connected profile(s)", connected),
		}
	}
	return netapi.GatewayVerifyCheck{
		Name:   "connected_profiles",
		Status: "unverified",
		Detail: "no VPN profiles currently connected",
	}
}

func (h *tsGatewayBridgeHandler) StatusAny() any {
	return h.mgr.StatusAny()
}

func (h *tsGatewayBridgeHandler) StartJSON(ctx context.Context, raw json.RawMessage) (any, error) {
	if len(raw) > 0 && h.adapter != nil {
		var peek struct {
			DNSUpstream string `json:"dns_upstream"`
		}
		if json.Unmarshal(raw, &peek) == nil && strings.TrimSpace(peek.DNSUpstream) != "" {
			h.adapter.SetExplicitDNSUpstream(peek.DNSUpstream)
		}
	}
	h.setVerified(false)
	return h.mgr.StartJSON(ctx, raw)
}

func (h *tsGatewayBridgeHandler) StopAny() any {
	h.setVerified(false)
	return h.mgr.StopAny()
}
