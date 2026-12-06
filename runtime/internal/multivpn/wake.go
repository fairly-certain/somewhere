package multivpn

import (
	"context"
	"fmt"
	"os"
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
	type tunnelEntry struct {
		id     string
		tunnel Tunnel
	}
	m.mu.RLock()
	tunnels := make([]tunnelEntry, 0, len(m.vpns))
	for id, entry := range m.vpns {
		if entry.tunnel != nil {
			tunnels = append(tunnels, tunnelEntry{id: id, tunnel: entry.tunnel})
		}
	}
	m.mu.RUnlock()
	for _, item := range tunnels {
		if ovpn, ok := item.tunnel.(*OpenVPNTunnel); ok {
			if err := ovpn.ReapplyInterfaceRoute(); err != nil {
				m.mu.Lock()
				if cur, exists := m.vpns[item.id]; exists {
					cur.problem = err.Error()
					cur.updatedAt = time.Now().UTC()
				}
				m.mu.Unlock()
				_, _ = fmt.Fprintf(os.Stderr, "multivpn: reapply route for %q failed: %v\n", item.id, err)
			}
		}
	}
}
