package main

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/router"
	"github.com/fairly-certain/somewhere-net/pkg/uplink"
)

const maxAdapterUplinkTTLSeconds = 31536000 // 365 days

// uplinkAdapter adapts *uplink.Manager to netapi.UplinkService, validates TTL bounds,
// and forwards ManagerConfig.OnRevoke notifications via an atomic callback pointer.
type uplinkAdapter struct {
	mgr       *uplink.Manager
	onRevoked atomic.Pointer[func(grant netapi.UplinkGrant, reason string)]
}

func newManagedUplinkAdapter(r *router.Router, runDir string, mgrCfg uplink.ManagerConfig) (*uplinkAdapter, error) {
	a := &uplinkAdapter{}
	userOnRevoke := mgrCfg.OnRevoke
	mgrCfg.OnRevoke = func(g uplink.UplinkGrant, reason string) {
		if userOnRevoke != nil {
			userOnRevoke(g, reason)
		}
		if reason != uplink.RevokeReasonExpired {
			return
		}
		if fnPtr := a.onRevoked.Load(); fnPtr != nil && *fnPtr != nil {
			(*fnPtr)(toNetAPIGrant(g), reason)
		}
	}
	mgr, err := uplink.NewManagerWithConfig(r, runDir, nil, mgrCfg)
	if err != nil {
		return nil, err
	}
	a.mgr = mgr
	return a, nil
}

func (a *uplinkAdapter) SetOnRevoked(fn func(grant netapi.UplinkGrant, reason string)) {
	if fn == nil {
		a.onRevoked.Store(nil)
		return
	}
	a.onRevoked.Store(&fn)
}

func (a *uplinkAdapter) Close() error {
	if a.mgr != nil {
		return a.mgr.Close()
	}
	return nil
}

func (a *uplinkAdapter) Create(ctx context.Context, req netapi.CreateUplinkRequest) (netapi.UplinkGrant, error) {
	if req.TTLSeconds < 0 || req.TTLSeconds > maxAdapterUplinkTTLSeconds {
		return netapi.UplinkGrant{}, driver.NewError(
			driver.ReasonInvalidArgument,
			fmt.Sprintf("ttl_seconds %d out of range [0, %d]", req.TTLSeconds, maxAdapterUplinkTTLSeconds),
			"omit ttl_seconds or supply a value between 0 and 31536000",
		)
	}
	uReq := uplink.CreateGrantRequest{
		ID:                   req.ID,
		ProfileID:            req.ProfileID,
		AllowHosts:           req.AllowHosts,
		AllowCIDRs:           req.AllowCIDRs,
		AllowDiagnosticAddrs: req.AllowDiagnosticAddrs,
		RejectQUIC:           req.RejectQUIC,
	}
	if req.TTLSeconds > 0 {
		uReq.TTL = time.Duration(req.TTLSeconds) * time.Second
	}
	grant, err := a.mgr.Create(ctx, uReq)
	if err != nil {
		return netapi.UplinkGrant{}, err
	}
	return toNetAPIGrant(grant), nil
}

func (a *uplinkAdapter) Get(id string) (netapi.UplinkGrant, bool) {
	grant, ok := a.mgr.Get(id)
	if !ok {
		return netapi.UplinkGrant{}, false
	}
	return toNetAPIGrant(grant), true
}

func (a *uplinkAdapter) List() []netapi.UplinkGrant {
	grants := a.mgr.List()
	out := make([]netapi.UplinkGrant, len(grants))
	for i, g := range grants {
		out[i] = toNetAPIGrant(g)
	}
	return out
}

func (a *uplinkAdapter) Revoke(id string) error {
	return a.mgr.Revoke(id)
}

func (a *uplinkAdapter) RevokeByProfile(profileID string) int {
	return a.mgr.RevokeByProfile(profileID)
}

func toNetAPIGrant(g uplink.UplinkGrant) netapi.UplinkGrant {
	return netapi.UplinkGrant{
		ID:                   g.ID,
		ProfileID:            g.ProfileID,
		SocketPath:           g.SocketPath,
		AllowHosts:           g.AllowHosts,
		AllowCIDRs:           g.AllowCIDRs,
		AllowDiagnosticAddrs: g.AllowDiagnosticAddrs,
		RejectQUIC:           g.RejectQUIC,
		CreatedAt:            g.CreatedAt,
		ExpiresAt:            g.ExpiresAt,
	}
}
