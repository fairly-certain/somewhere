package firecracker

import (
	"context"
	"errors"
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"strconv"
)

func (Backend) StartableState(state string) bool {
	switch state {
	case "stopped", "defined", "starting", "preparing", "suspended", "resuming":
		return true
	}
	return false
}
func (b Backend) Start(ctx context.Context, r runner.Runner, name string) error {
	target, err := b.resolve(ctx, r, name)
	if err != nil {
		return err
	}
	m, o := target.Instance, target.Observation
	if m.State == "running" && o.ControlReady {
		return b.ping(ctx, r, m.ID)
	}
	if !b.StartableState(m.State) {
		return fmt.Errorf("application machine %q is %s; inspect its retained operation", name, m.State)
	}
	if m.State == "suspended" || m.State == "resuming" {
		request := ""
		if o.Resume != nil && o.Resume.Stage != "ready" {
			var resumes []machined.MachineResume
			if err := b.read(ctx, r, "resumes", &resumes); err != nil {
				return err
			}
			for _, p := range resumes {
				if p.ID == o.Resume.ID && p.MachineID == m.ID {
					request = p.RequestID
				}
			}
		} else if o.Suspension != nil {
			request = operationID("resume", m.ID, o.Suspension.ID)
		}
		if !validID(request) {
			return errors.New("saved machine has no checked resumable operation")
		}
		var resumed machined.MachineResume
		if err := b.read(ctx, r, "resume", &resumed, m.ID, "--request-id", request); err != nil {
			return err
		}
		if resumed.MachineID != m.ID || resumed.RequestID != request || resumed.Stage != "ready" {
			return errors.New("runtime returned a different resumed machine")
		}
	} else {
		request := operationID("start", m.ID, o.AttemptID)
		if o.AttemptID != "" {
			var launches []machined.LaunchAttempt
			if err := b.read(ctx, r, "launches", &launches); err != nil {
				return err
			}
			found := false
			for _, a := range launches {
				if a.ID == o.AttemptID && a.MachineID == m.ID {
					found = true
					switch a.Stage {
					case "stopped", "exited", "failed":
					default:
						if a.Desired != "running" {
							return errors.New("a retained stop must finish before starting")
						}
						request = a.RequestID
					}
				}
			}
			if !found {
				return errors.New("current application boot is absent from retained history")
			}
		}
		var started machined.LaunchAttempt
		if err := b.read(ctx, r, "start", &started, m.ID, "--request-id", request); err != nil {
			return err
		}
		if started.MachineID != m.ID || started.RequestID != request || started.Stage != "running" {
			return errors.New("runtime returned a different started machine")
		}
	}
	return b.ping(ctx, r, m.ID)
}
func (b Backend) ping(ctx context.Context, r runner.Runner, id string) error {
	_, err := r.Run(ctx, runner.Command{Name: b.options.Binary, Args: []string{"host", "runtime", "exec", "--runtime-socket", b.options.Socket, "--ping", "--", id}})
	return err
}
func (b Backend) Stop(ctx context.Context, r runner.Runner, name string) error {
	target, err := b.resolve(ctx, r, name)
	if err != nil {
		return err
	}
	m := target.Instance
	if m.State == "stopped" {
		return nil
	}
	if m.State == "suspended" {
		return errors.New("machine has retained RAM state; wake it before a cold stop, or use checked destruction")
	}
	var result machined.MachineStopReceipt
	if err := b.read(ctx, r, "stop", &result, m.ID); err != nil {
		return err
	}
	if result.MachineID != m.ID {
		return errors.New("runtime stopped a different machine")
	}
	return nil
}
func (b Backend) Sleep(ctx context.Context, r runner.Runner, name string) (string, error) {
	target, err := b.resolve(ctx, r, name)
	if err != nil {
		return "", err
	}
	m, o := target.Instance, target.Observation
	if m.State == "suspended" {
		return "suspended", nil
	}
	request := operationID("suspend", m.ID, o.AttemptID)
	if o.Suspension != nil && o.Suspension.Stage != "ready" {
		var saved []machined.MachineSuspension
		if err := b.read(ctx, r, "suspensions", &saved); err != nil {
			return "", err
		}
		found := false
		for _, s := range saved {
			if s.ID == o.Suspension.ID && s.Machine.ID == m.ID {
				request = s.RequestID
				found = true
			}
		}
		if !found {
			return "", errors.New("pending suspension is absent from retained history")
		}
	} else if m.State != "running" || !validID(o.AttemptID) {
		return "", fmt.Errorf("cannot suspend %s machine %q", m.State, name)
	}
	var result machined.MachineSuspension
	if err := b.read(ctx, r, "suspend", &result, m.ID, "--request-id", request); err != nil {
		return "", err
	}
	if result.Machine.ID != m.ID || result.RequestID != request || result.Stage != "ready" {
		return "", errors.New("runtime returned a different saved machine")
	}
	return "suspended", nil
}
func (b Backend) Delete(ctx context.Context, r runner.Runner, name string) error {
	target, err := b.resolve(ctx, r, name)
	if err != nil {
		return err
	}
	return b.DeleteInstance(ctx, r, target.Instance, false)
}
func (b Backend) DeleteInstance(ctx context.Context, r runner.Runner, m backend.Instance, force bool) error {
	if err := validateTarget(m); err != nil {
		return err
	}
	target, err := b.resolve(ctx, r, m.Name)
	if err != nil {
		return err
	}
	if target.Instance.ID != m.ID {
		return errors.New("reviewed application machine identity changed before destruction")
	}
	var result machined.MachineDestructionReceipt
	request := operationID("destroy", m.ID, strconv.FormatBool(force))
	args := []string{m.ID, "--request-id", request}
	if force {
		args = append(args, "--force")
	}
	if err := b.read(ctx, r, "destroy", &result, args...); err != nil {
		return err
	}
	if result.Retirement.Machine.ID != m.ID || result.Retirement.RequestID != request || result.Force != force {
		return errors.New("runtime returned a different retired application machine")
	}
	return nil
}
