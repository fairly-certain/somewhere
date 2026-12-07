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
	daemon      daemonPaths
	report      io.Writer
	localName   string
	version     string
	localOnly   bool
	allContexts bool
	contextName string
	now         func() time.Time
}

// Snapshot reads the fleet and common issues View concurrently from the daemon.
func (f dashboardFleet) Snapshot(ctx context.Context) (dashboard.FleetSnapshot, error) {
	access := newDaemonAccess(f.daemon.socket, f.daemon.intents, f.report)
	if !f.allContexts && f.contextName != "" && f.contextName != "default" {
		access.contextName = f.contextName
		access.client = access.client.withContext(f.contextName)
	}
	readOpts := fleetReadOptions{AllContexts: f.allContexts}
	var (
		view         machinesView
		err          error
		daemonIssues []dashboard.FleetIssue
		issuesOK     bool
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		view, err = access.machinesWithOptions(ctx, readOpts)
	}()
	go func() {
		defer wg.Done()
		daemonIssues, issuesOK = access.fleetIssuesWithOptions(ctx, readOpts)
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
	if issuesOK {
		if f.localOnly {
			snapshot.Issues = filterIssuesForLocalHosts(daemonIssues, snapshot.Hosts)
		} else {
			snapshot.Issues = daemonIssues
		}
	} else {
		// Graceful fallback for older daemons that do not yet serve /v1/views/issues.
		alerts := access.fleetAlerts(ctx)
		snapshot.Issues = dashboard.DeriveFleetIssues(snapshot, toFleetAlertInputs(alerts))
	}
	return snapshot, nil
}

func filterIssuesForLocalHosts(issues []dashboard.FleetIssue, localHosts []dashboard.FleetHost) []dashboard.FleetIssue {
	if len(issues) == 0 {
		return nil
	}
	allowed := make(map[string]bool, len(localHosts))
	for _, h := range localHosts {
		if h.Name != "" {
			allowed[h.Name] = true
		}
	}
	out := make([]dashboard.FleetIssue, 0, len(issues))
	for _, issue := range issues {
		if issue.Host == "" || allowed[issue.Host] {
			out = append(out, issue)
		}
	}
	return out
}
