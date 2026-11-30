package placement

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// NativeGateway is the gateway running as a process on this computer, controlled
// through its control socket. It runs in the foreground until it gets a service of its own.
type NativeGateway struct {
	// Socket is the gateway's control socket, in its state folder.
	Socket string
	// Locate, when set, finds the control socket at each call in place of Socket, so a
	// gateway whose state folder moves is still reached by a daemon that started before.
	Locate func() (string, error)
	// Start, when set, starts the gateway's LaunchAgent.
	Start func(ctx context.Context) error
}

var _ Gateway = NativeGateway{}

var errNativeForeground = errors.New("the native gateway runs on this computer: sw vpn setup installs and starts it, and sw vpn native agent --uninstall stops it")

// Placement implements Gateway.
func (NativeGateway) Placement() Name { return Native }

// Up implements Gateway. The native gateway has no infrastructure of its own yet.
func (NativeGateway) Up(context.Context) (Status, error) { return Status{}, errNativeForeground }

// Down implements Gateway.
func (NativeGateway) Down(context.Context) (Status, error) { return Status{}, errNativeForeground }

// Ensure implements Gateway: it starts the gateway's LaunchAgent if the gateway does not
// answer, and waits up to 30 seconds for it.
func (g NativeGateway) Ensure(ctx context.Context) error {
	answers := func() bool {
		check, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, err := g.Control(check, workvpn.Request{Protocol: workvpn.Protocol, Action: "status"})
		return err == nil
	}
	if answers() {
		return nil
	}
	if g.Start == nil {
		return errNativeUnreachable{}
	}
	if err := g.Start(ctx); err != nil {
		return err
	}
	deadline := time.Now().Add(30 * time.Second)
	for !answers() {
		if time.Now().After(deadline) || ctx.Err() != nil {
			return errNativeUnreachable{}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return nil
}

// Status reports whether the gateway answers, and its VPN state.
func (g NativeGateway) Status(ctx context.Context) (Status, error) {
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	status := Status{VPNState: "unreachable", Report: []string{"placement: native"}}
	response, err := g.Control(check, workvpn.Request{Protocol: workvpn.Protocol, Action: "status"})
	if err != nil {
		status.Report = append(status.Report, "gateway: not running; run sw vpn setup", "vpn: unreachable")
		return status, nil
	}
	status.VPN, status.VPNState = &response.Status, response.Status.State
	status.Report = append(status.Report, "gateway: running on "+g.socket(), "vpn: "+response.Status.State)
	if response.Status.Problem != "" {
		status.Report = append(status.Report, "problem: "+response.Status.Problem)
	}
	status.Health = g.Health(ctx)
	return status, nil
}

// Control implements Gateway through the control socket, which only this user can open.
func (g NativeGateway) Control(ctx context.Context, request workvpn.Request) (workvpn.Response, error) {
	response, err := workvpn.CallAt(ctx, g.socket(), request)
	if err != nil {
		return response, errNativeUnreachable{}
	}
	return response, nil
}

// errNativeUnreachable is workvpn.ErrGatewayUnreachable for apps, with a message that
// fits a gateway on this computer.
type errNativeUnreachable struct{}

func (errNativeUnreachable) Error() string {
	return "the native gateway is not running; run sw vpn setup"
}

func (errNativeUnreachable) Is(target error) bool { return target == workvpn.ErrGatewayUnreachable }

// Health implements Gateway.
func (g NativeGateway) Health(ctx context.Context) *workvpn.Health {
	health, err := workvpn.HealthAt(ctx, g.socket())
	if err != nil {
		return &workvpn.Health{Problems: []string{"native gateway health check unavailable: " + err.Error()}}
	}
	return &health
}

// Rules implements Gateway. The gateway saves a change to its settings file and uses it
// at once.
func (g NativeGateway) Rules(ctx context.Context, args ...string) (workvpn.Rules, error) {
	rules, err := workvpn.RulesAt(ctx, g.socket(), args...)
	return rules, g.reachable(err)
}

// reachable explains an unreachable gateway the way Control does.
func (NativeGateway) reachable(err error) error {
	if errors.Is(err, workvpn.ErrControlServiceUnavailable) {
		return errNativeUnreachable{}
	}
	return err
}

// Events implements Gateway.
func (g NativeGateway) Events(ctx context.Context, out io.Writer) error {
	return workvpn.EventsAt(ctx, g.socket(), out)
}

// socket is the control socket: Locate's when it finds one, else Socket.
func (g NativeGateway) socket() string {
	if g.Locate != nil {
		if path, err := g.Locate(); err == nil {
			return path
		}
	}
	return g.Socket
}
