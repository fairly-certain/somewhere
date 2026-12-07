package cli

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
)

// dashboardFleet is the fleet the dashboard's /, /fragment/fleet and /api/fleet show: the
// daemon's machines View and hosts View, read through the CLI's daemon client and grouped
// into hosts as forge fleet groups them.
type dashboardFleet struct {
	daemon    daemonPaths
	report    io.Writer
	localName string
	version   string
	localOnly bool
	now       func() time.Time
}

// Snapshot reads the fleet and active alerts concurrently from the daemon.
func (f dashboardFleet) Snapshot(ctx context.Context) (dashboard.FleetSnapshot, error) {
	access := newDaemonAccess(f.daemon.socket, f.daemon.intents, f.report)
	var (
		view   machinesView
		err    error
		alerts []fleetAlert
		wg     sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		view, err = access.machines(ctx)
	}()
	go func() {
		defer wg.Done()
		alerts = access.fleetAlerts(ctx)
	}()
	wg.Wait()
	if err != nil {
		return dashboard.FleetSnapshot{}, err
	}
	snapshot := view.snapshot(f.localName, f.version, f.now())
	if f.localOnly {
		local := snapshot.Hosts[:0]
		for _, host := range snapshot.Hosts {
			if host.Local {
				local = append(local, host)
			}
		}
		snapshot.Hosts = local
	}
	snapshot.Issues = dashboard.DeriveFleetIssues(snapshot, toFleetAlertInputs(alerts))
	return snapshot, nil
}
