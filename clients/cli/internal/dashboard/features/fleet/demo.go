package fleetview

import (
	"context"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
)

type demoSnapshotter struct {
	version string
	now     func() time.Time
}

// NewDemoSnapshotter returns a Snapshotter that emits a deterministic fictional fleet
// through the same rendering, issue derivation, and ETag pipeline as live data.
func NewDemoSnapshotter(version string, now func() time.Time) Snapshotter {
	if version == "" {
		version = "dev"
	}
	if now == nil {
		now = time.Now
	}
	return demoSnapshotter{version: version, now: now}
}

func (d demoSnapshotter) Snapshot(_ context.Context) (Snapshot, error) {
	ts := d.now().UTC()
	hourAnchor := ts.Truncate(time.Hour)
	measuredMem := uint64(3_800_000_000)
	savedLogical := uint64(1_200_000_000)
	savedPhysical := uint64(420_000_000)
	verifiedAt := hourAnchor.Add(-2 * time.Hour).Format(time.RFC3339)

	snap := Snapshot{
		Source:      SourceDemo,
		GeneratedAt: ts,
		Hosts: []Host{
			{
				Name:        "mac-studio",
				Local:       true,
				Backend:     "apple",
				OS:          "darwin",
				Arch:        "arm64",
				SwVersion:   d.version,
				CollectedAt: ts,
				Elapsed:     "14ms",
				Status:      StatusOK,
				Resources: &capacity.Report{
					TotalMiB:     65536,
					AvailableMiB: 28672,
					StorageTotal: 1_000_000_000_000,
					StorageUsed:  410_000_000_000,
				},
				Machines: []Machine{
					{
						Name:          "api-dev",
						Provider:      "apple",
						State:         "running",
						Ticket:        "ENG-412",
						Title:         "ENG-412 — OAuth token refresh",
						Address:       "192.168.64.11",
						SwVersion:     d.version,
						VersionStatus: "current",
						Idle:          "3m",
						IdleReason:    "active terminal session",
						SleepAction:   "kept",
						FrontendURL:   "http://api-dev.localhost:3000/",
						MISURL:        "http://api-dev.localhost:8080/api/",
						SSH:           "sw sh api-dev",
						Health: &Health{
							API:           "up",
							Frontend:      "up",
							Tmux:          true,
							MemoryUsedMB:  4915,
							MemoryTotalMB: 12288,
							Branch:        "feat/oauth-refresh",
							Top: []TopProcess{
								{PID: 1402, Command: "api-server", Role: "api", RSSMB: 1420, CPU: 8.4},
								{PID: 1588, Command: "vite", Role: "web", RSSMB: 410, CPU: 2.1},
								{PID: 1704, Command: "postgres", Role: "db", RSSMB: 312, CPU: 0.7},
							},
						},
					},
					{
						Name:          "billing-fix",
						Provider:      "apple",
						State:         "running",
						Ticket:        "ENG-398",
						Title:         "ENG-398 — Invoice retry backoff",
						Address:       "192.168.64.12",
						SwVersion:     "v0.19.0",
						VersionStatus: "drift",
						SwDrift:       true,
						Idle:          "4h12m",
						IdleReason:    "no host activity",
						SleepAction:   "would-stop",
						SSH:           "sw sh billing-fix",
					},
					{
						Name:            "docs-site",
						Provider:        "apple",
						State:           "stopped",
						Ticket:          "ENG-375",
						Title:           "ENG-375 — CLI reference refresh",
						SwVersion:       d.version,
						VersionStatus:   "current",
						ForgeVerifiedAt: verifiedAt,
						SSH:             "sw sh docs-site",
					},
					{
						Name:     "stuck-worker",
						Provider: "apple",
						State:    "stopping",
						Stuck:    true,
						StuckFor: "9m",
						SSH:      "sw sh stuck-worker",
					},
				},
			},
			{
				Name:        "linux-builder",
				Local:       false,
				Backend:     "firecracker",
				OS:          "linux",
				Arch:        "amd64",
				SwVersion:   d.version,
				Gateway:     "forward",
				CollectedAt: ts,
				Elapsed:     "22ms",
				Status:      StatusOK,
				Resources: &capacity.Report{
					TotalMiB:     131072,
					AvailableMiB: 96256,
					StorageTotal: 2_000_000_000_000,
					StorageUsed:  680_000_000_000,
				},
				Machines: []Machine{
					{
						Name:          "ml-eval",
						Provider:      "firecracker",
						State:         "running",
						Ticket:        "ENG-420",
						Title:         "ENG-420 — Eval harness matrix",
						Address:       "10.200.0.14",
						SwVersion:     d.version,
						VersionStatus: "current",
						Idle:          "1m",
						SleepAction:   "kept",
						SSH:           "sw sh ml-eval",
						Resources: &guestinfo.MachineResources{
							ObservedAt:               hourAnchor,
							ConfiguredCPUs:           8,
							ConfiguredMemoryBytes:    16 << 30,
							LimitBytes:               16 << 30,
							MeasuredMemoryBytes:      &measuredMem,
							ReservationBytes:         4 << 30,
							SnapshotReservationBytes: 1 << 30,
							SavedStateBytes:          &savedLogical,
							SavedStatePhysicalBytes:  &savedPhysical,
						},
						Health: &Health{
							API:           "up",
							Frontend:      "up",
							Tmux:          true,
							MemoryUsedMB:  3712,
							MemoryTotalMB: 16384,
							Branch:        "feat/eval-matrix",
						},
					},
					{
						Name:        "legacy-vm",
						Provider:    "firecracker",
						State:       "running",
						Address:     "10.200.0.19",
						Unaccounted: true,
						SSH:         "sw sh legacy-vm",
					},
				},
			},
			{
				Name:        "boat-dev",
				Local:       false,
				Backend:     "boat",
				OS:          "linux",
				Arch:        "amd64",
				CollectedAt: ts,
				Elapsed:     "48ms",
				Status:      StatusOK,
				Machines: []Machine{
					{
						Name:          "ci-runner-1",
						Provider:      "boat",
						State:         "running",
						Title:         "Remote build sandbox",
						SwVersion:     d.version,
						VersionStatus: "current",
						Idle:          "12m",
						SleepAction:   "kept",
						SSH:           "sw sh boat/ci-runner-1",
					},
				},
			},
			{
				Name:        "workstation-home",
				Local:       false,
				Backend:     "firecracker",
				CollectedAt: ts.Add(-18 * time.Minute),
				Status:      StatusUnreachable,
				Error:       "peer daemon last seen 18m ago",
				Hint:        "Check swd on workstation-home",
				Machines:    []Machine{},
			},
		},
	}
	snap.Issues = DeriveIssues(snap, nil)
	return snap, nil
}
