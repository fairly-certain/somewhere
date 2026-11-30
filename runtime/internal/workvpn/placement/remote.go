package placement

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/gcp"
)

const daemon = "/usr/local/sbin/sw-vpnd"

// RemoteGateway is the gateway on a Google Cloud machine, controlled over Tailscale SSH.
type RemoteGateway struct {
	// Target is the gateway's Tailscale DNS name.
	Target string
	Runner runner.Runner
	// Open locks and loads the Google Cloud record; the returned function unlocks it.
	Open func(ctx context.Context) (*gcp.Service, func(), error)
}

var _ Gateway = RemoteGateway{}

// Placement implements Gateway.
func (RemoteGateway) Placement() Name { return Remote }

// Up starts the machine, reusing its retained boot disk.
func (g RemoteGateway) Up(ctx context.Context) (Status, error) {
	return g.infrastructure(ctx, (*gcp.Service).Up)
}

// Down stops the machine and deletes it, keeping its boot disk.
func (g RemoteGateway) Down(ctx context.Context) (Status, error) {
	return g.infrastructure(ctx, (*gcp.Service).Down)
}

// Ensure implements Gateway. Starting a cloud machine costs money, so it is left to Up.
func (RemoteGateway) Ensure(context.Context) error { return nil }

// Status reads the machine, and the VPN service and health when the machine runs.
func (g RemoteGateway) Status(ctx context.Context) (Status, error) {
	service, unlock, err := g.Open(ctx)
	if err != nil {
		return Status{}, err
	}
	defer unlock()
	status, err := service.Status(ctx)
	if err != nil {
		return Status{}, err
	}
	var vpn *workvpn.Status
	if status.State == "RUNNING" {
		check, cancel := context.WithTimeout(ctx, 8*time.Second)
		response, remoteErr := g.Control(check, workvpn.Request{Protocol: workvpn.Protocol, Action: "status"})
		cancel()
		status.VPN = "unreachable"
		if remoteErr == nil && response.Error == "" {
			vpn = &response.Status
			status.VPN = response.Status.State
			status.Health = g.Health(ctx)
		}
	}
	return remoteStatus(status, vpn), nil
}

func (g RemoteGateway) infrastructure(ctx context.Context, operation func(*gcp.Service, context.Context) (gcp.Status, error)) (Status, error) {
	service, unlock, err := g.Open(ctx)
	if err != nil {
		return Status{}, err
	}
	defer unlock()
	status, err := operation(service, ctx)
	if err != nil {
		return Status{}, err
	}
	return remoteStatus(status, nil), nil
}

// RemoteStatus describes a Google Cloud status, for callers that drive the machine directly.
func RemoteStatus(status gcp.Status) Status { return remoteStatus(status, nil) }

func remoteStatus(status gcp.Status, vpn *workvpn.Status) Status {
	report := []string{"project: " + status.Project, "zone: " + status.Zone, "infrastructure: " + status.State, "vpn: " + status.VPN}
	if status.Disk != nil {
		report = append(report, fmt.Sprintf("retained disk: %s (id=%s)", status.Disk.Name, status.Disk.ID))
	}
	return Status{Infrastructure: status.Infrastructure(), VPN: vpn, VPNState: status.VPN, Health: status.Health, Report: report}
}

// Control implements Gateway over Tailscale SSH, passing codes on stdin only.
func (g RemoteGateway) Control(ctx context.Context, request workvpn.Request) (workvpn.Response, error) {
	return workvpn.Remote(ctx, g.Runner, g.Target, request)
}

// Health implements Gateway.
func (g RemoteGateway) Health(ctx context.Context) *workvpn.Health {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	data, err := workvpn.RemoteCommand(ctx, g.Runner, g.Target, nil, daemon, "health")
	if err != nil {
		return &workvpn.Health{Problems: []string{"gateway health check unavailable; upgrade the gateway daemon"}}
	}
	var health workvpn.Health
	if err := json.Unmarshal(data, &health); err != nil {
		return &workvpn.Health{Problems: []string{"gateway returned an invalid health report"}}
	}
	return &health
}

// Rules implements Gateway.
func (g RemoteGateway) Rules(ctx context.Context, args ...string) (workvpn.Rules, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	data, err := workvpn.RemoteCommand(ctx, g.Runner, g.Target, nil, append([]string{daemon, "rules"}, args...)...)
	if err != nil {
		return workvpn.Rules{}, err
	}
	return decodeRules(data)
}

func decodeRules(data []byte) (workvpn.Rules, error) {
	var rules workvpn.Rules
	if err := json.Unmarshal(data, &rules); err != nil {
		return rules, fmt.Errorf("gateway returned invalid hostname rules: %w", err)
	}
	return rules, nil
}

// Events implements Gateway.
func (g RemoteGateway) Events(ctx context.Context, out io.Writer) error {
	_, err := g.Runner.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"ssh", "root@" + g.Target, daemon, "events"}, Stdout: out})
	return err
}
