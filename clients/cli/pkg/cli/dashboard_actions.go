package cli

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// dashboardActions are the dashboard's machine buttons. Wake and sleep are Intents to
// forged, resolved against its machines View and followed until they settle, as forge fleet
// wake and sleep send them, so the dashboard is no second mutation path (core-and-
// federation.md, "Clients"). Kill uses forged's machine.exec.v1 by default, or an injected
// Actor in tests.
type dashboardActions struct {
	daemon         daemonPaths
	report         io.Writer
	localName      string
	defaultContext string
	kill           dashboard.Actor
}

var _ dashboard.Actor = dashboardActions{}

func (a dashboardActions) openAccess(ctx context.Context) daemonAccess {
	access := newDaemonAccess(a.daemon.socket, a.daemon.intents, a.report)
	targetCtx := strings.TrimSpace(dashboard.ActionContextFrom(ctx))
	if targetCtx == "" {
		targetCtx = strings.TrimSpace(a.defaultContext)
	}
	if targetCtx != "" && targetCtx != "default" {
		access.contextName = targetCtx
		access.client = access.client.withContext(targetCtx)
	}
	return access
}

// ActOn wakes or sleeps a machine through forged and returns what the settled Operation
// says it did, or kills a guest process through forged's machine.exec.v1 (or an injected actor).
func (a dashboardActions) ActOn(ctx context.Context, host, name, action string, pid int) (dashboard.ActionResult, error) {
	if action == dashboard.ActionKill {
		if a.kill != nil {
			return a.kill.ActOn(ctx, host, name, action, pid)
		}
		if pid <= 1 {
			return dashboard.ActionResult{}, clierror.New("SW_STACK_KILL_REFUSED", "refusing to signal PID 1 or an invalid PID")
		}
		access := a.openAccess(ctx)
		if err := access.reconcile(ctx); err != nil {
			return dashboard.ActionResult{}, refusedAt(err)
		}
		execRes, err := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:   name,
			Argv:      []string{"sh", "-c", guestKillScript, "sw-kill", strconv.Itoa(pid), "TERM"},
			LocalHost: a.localName,
		})
		if err != nil {
			return dashboard.ActionResult{}, err
		}
		if execRes.Status != 0 {
			msg := strings.TrimSpace(execRes.Stderr)
			if msg == "" {
				msg = fmt.Sprintf("guest kill exited %d", execRes.Status)
			}
			return dashboard.ActionResult{}, clierror.New("SW_MACHINE_KILL_FAILED", msg).WithExitCode(execRes.Status)
		}
		return dashboard.ActionResult{Host: host, Machine: name, Action: action, PID: pid, State: "running", Changed: true}, nil
	}
	if _, ok := fleetCapabilities[action]; !ok {
		return dashboard.ActionResult{}, clierror.New("SW_FLEET_ACTION_INVALID", "the dashboard wakes, sleeps and kills; it cannot "+action+" a machine")
	}
	access := a.openAccess(ctx)
	if err := access.reconcile(ctx); err != nil {
		return dashboard.ActionResult{}, refusedAt(err)
	}
	key, err := newIntentKey()
	if err != nil {
		return dashboard.ActionResult{}, err
	}
	op, row, _, authority, err := access.submitAction(ctx, a.localName, action, name, host, key, false)
	if err != nil {
		return dashboard.ActionResult{}, err
	}
	settled, err := followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
	if err != nil {
		return dashboard.ActionResult{}, refusedAt(err)
	}
	return actionResult(settled, row, action)
}
