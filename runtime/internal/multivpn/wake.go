package multivpn

import (
	"context"
	"time"
)

// WatchClockWake detects host sleep/wake transitions by comparing elapsed wall-clock
// time against a 5-second monotonic ticker. Whenever wall time jumps ahead of monotonic
// time by more than 15 seconds, onWake is invoked so tunnels can refresh interface-scoped
// routes and recover smoothly from sleep.
func WatchClockWake(ctx context.Context, onWake func()) {
	if onWake == nil {
		return
	}
	const interval = 5 * time.Second
	const jumpThreshold = 15 * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastWall := time.Now().Round(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			nowWall := time.Now().Round(0)
			if nowWall.Sub(lastWall) > interval+jumpThreshold {
				onWake()
			}
			lastWall = nowWall
		}
	}
}

// ReapplyRoutes refreshes OS-level interface-scoped routes for all currently connected
// tunnels (called after host sleep/wake transitions).
func (m *Manager) ReapplyRoutes() {
	m.mu.RLock()
	tunnels := make([]Tunnel, 0, len(m.vpns))
	for _, entry := range m.vpns {
		if entry.tunnel != nil {
			tunnels = append(tunnels, entry.tunnel)
		}
	}
	m.mu.RUnlock()
	for _, t := range tunnels {
		if ovpn, ok := t.(*OpenVPNTunnel); ok {
			ovpn.ReapplyInterfaceRoute()
		}
	}
}
