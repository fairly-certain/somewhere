// Package placement puts each place the work VPN gateway can run behind one interface,
// so forge vpn and the Mac app drive a cloud machine, a local machine or a native
// process the same way.
package placement

import (
	"context"
	"fmt"
	"io"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// Name is a placement, as vpn.placement spells it.
type Name string

// Placements. Remote is the default.
const (
	Remote Name = "remote"
	Local  Name = "local"
	Native Name = "native"
)

// Parse reads vpn.placement. Empty means remote, for configurations written before it existed.
func Parse(value string) (Name, error) {
	switch Name(value) {
	case "", Remote:
		return Remote, nil
	case Local, Native:
		return Name(value), nil
	}
	return "", fmt.Errorf("unknown VPN placement %q; use remote, local or native", value)
}

// Status is the gateway's infrastructure, its VPN state and its own health check.
type Status struct {
	Infrastructure contract.Infrastructure
	// VPN is nil when the gateway's VPN service did not answer.
	VPN *workvpn.Status
	// VPNState is VPN's state, or why it is missing, such as not-checked or unreachable.
	VPNState string
	Health   *workvpn.Health
	// Report is the plain-text report in the placement's own terms, one line each.
	Report []string
}

// Gateway is one place the work VPN gateway runs.
type Gateway interface {
	Placement() Name
	// Up starts the gateway's infrastructure; Down stops it and keeps what it needs to start again.
	Up(ctx context.Context) (Status, error)
	Down(ctx context.Context) (Status, error)
	// Ensure starts a gateway that is installed but not running, when that costs nothing,
	// and waits for it to answer. A gateway it cannot start is left for Up.
	Ensure(ctx context.Context) error
	Status(ctx context.Context) (Status, error)
	// Control sends a status, connect, disconnect or code request to the VPN service.
	Control(ctx context.Context, request workvpn.Request) (workvpn.Response, error)
	// Health is the gateway's own check. A failed check is reported as a problem, not an error.
	Health(ctx context.Context) *workvpn.Health
	// Rules reads the hostname rules, or applies one change such as "add NAME".
	Rules(ctx context.Context, args ...string) (workvpn.Rules, error)
	// Events streams the VPN service's state changes as JSON lines until ctx ends.
	Events(ctx context.Context, out io.Writer) error
}

// Unavailable reports a placement that Forge cannot run yet.
func Unavailable(name Name) error {
	return fmt.Errorf("the %s VPN placement is not available yet; set vpn.placement to remote or native", name)
}
