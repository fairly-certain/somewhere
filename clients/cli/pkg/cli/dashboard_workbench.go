package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/internal/forward"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// daemonWorkbench implements dashboard.Workbench directly against forged, keeping
// internal/workbench, internal/onboarding, and internal/providers out of cmd/forge.
type daemonWorkbench struct {
	daemon    daemonPaths
	report    io.Writer
	localName string
	options   *globalOptions
}

var _ dashboard.Workbench = daemonWorkbench{}

func (w daemonWorkbench) validateLocal(host, name string) error {
	if !validFleetHost(host) {
		return fmt.Errorf("invalid host")
	}
	if host != w.localName {
		return fmt.Errorf("host is not in this fleet")
	}
	provider, raw, qualified := strings.Cut(name, "/")
	if !qualified {
		raw = name
	}
	if qualified && !slices.Contains(knownBackendNames(), provider) {
		return fmt.Errorf("invalid provider")
	}
	return validateMachineName(raw)
}

func isWorkbenchSeed(name string) bool {
	_, raw, qualified := strings.Cut(name, "/")
	if !qualified {
		raw = name
	}
	return raw == "base" || raw == "seed"
}

func (w daemonWorkbench) open(ctx context.Context) (daemonAccess, error) {
	access := newDaemonAccess(w.daemon.socket, w.daemon.intents, w.report)
	if ctxName := w.daemon.resolveContextAtDir(nil, ""); ctxName != "" && ctxName != "default" {
		access.contextName = ctxName
		access.client = access.client.withContext(ctxName)
	}
	if err := access.reconcile(ctx); err != nil {
		return access, refusedAt(err)
	}
	return access, nil
}

func (w daemonWorkbench) Detail(ctx context.Context, host, name string) (dashboard.MachineDetail, error) {
	if err := w.validateLocal(host, name); err != nil {
		return dashboard.MachineDetail{}, err
	}
	access, err := w.open(ctx)
	if err != nil {
		return dashboard.MachineDetail{}, err
	}
	detail, err := daemonMachineDetail(ctx, access, w.localName, name)
	detail.Local = true
	return detail, err
}

func (w daemonWorkbench) Component(ctx context.Context, host, name, action, component string) error {
	if err := w.validateLocal(host, name); err != nil {
		return err
	}
	if isWorkbenchSeed(name) {
		return fmt.Errorf("seed service actions are refused")
	}
	access, err := w.open(ctx)
	if err != nil {
		return err
	}
	return daemonMachineComponent(ctx, access, w.localName, name, action, component)
}

func (w daemonWorkbench) Connect(_ context.Context, host, name, _ string, _ []forward.Port) (forward.Session, error) {
	if !strings.Contains(name, "/") {
		name = "firecracker/" + name
	}
	if err := w.validateLocal(host, name); err != nil {
		return forward.Session{}, err
	}
	return forward.Session{}, fmt.Errorf("local guests are directly reachable; SSH forwards are for remote hosts")
}

func (w daemonWorkbench) Resources(ctx context.Context, host string) (capacity.Report, error) {
	if err := w.validateLocal(host, "base"); err != nil {
		return capacity.Report{}, err
	}
	if runtime.GOOS != "linux" {
		return capacity.Report{}, nil
	}
	return capacity.Read(ctx, runner.ExecRunner{}, nil)
}

func (w daemonWorkbench) Wake(ctx context.Context, host, name string) (dashboard.WakeResult, error) {
	if isWorkbenchSeed(name) {
		return dashboard.WakeResult{}, fmt.Errorf("seed wake actions are refused")
	}
	if err := w.validateLocal(host, name); err != nil {
		return dashboard.WakeResult{}, err
	}
	access, err := w.open(ctx)
	if err != nil {
		return dashboard.WakeResult{}, err
	}
	key, err := newIntentKey()
	if err != nil {
		return dashboard.WakeResult{}, err
	}
	op, row, _, authority, err := access.submitAction(ctx, w.localName, dashboard.ActionWake, name, host, key, false)
	if err != nil {
		return dashboard.WakeResult{}, err
	}
	settled, err := followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
	if err != nil {
		return dashboard.WakeResult{}, refusedAt(err)
	}
	res, err := actionResult(settled, row, dashboard.ActionWake)
	if err != nil {
		return dashboard.WakeResult{}, err
	}
	return dashboard.WakeResult{Machine: row.Fleet.Name, State: res.State, Started: res.Changed}, nil
}

func (w daemonWorkbench) Logs(ctx context.Context, host, name string, options dashboard.LogOptions) (dashboard.LogBatch, error) {
	if err := w.validateLocal(host, name); err != nil {
		return dashboard.LogBatch{}, err
	}
	if err := dashboard.ValidateLogOptions(options); err != nil {
		return dashboard.LogBatch{}, err
	}
	query := url.Values{"components": {strings.Join(options.Components, ",")}}
	if options.Filter != "" {
		query.Set("filter", options.Filter)
	}
	if len(options.Cursors) > 0 {
		wire := make(map[string]contract.OutputCursor, len(options.Cursors))
		for k, v := range options.Cursors {
			wire[k] = contract.OutputCursor{ID: v.ID, Offset: v.Offset}
		}
		if encoded, err := json.Marshal(wire); err == nil {
			query.Set("cursor", string(encoded))
		}
	}
	batch := dashboard.LogBatch{Events: []dashboard.LogEvent{}, Cursors: map[string]dashboard.LogCursor{}}
	cursors, err := w.daemon.clientForCmd(nil).output(ctx, name, query, false, func(f contract.OutputFrame) error {
		if f.Kind == contract.OutputFrameKindLine && f.Component != nil && f.Message != nil {
			batch.Events = append(batch.Events, dashboard.LogEvent{Component: *f.Component, Message: *f.Message})
		}
		return nil
	})
	if err != nil {
		return dashboard.LogBatch{}, err
	}
	for k, v := range cursors {
		batch.Cursors[k] = dashboard.LogCursor{ID: v.ID, Offset: v.Offset}
	}
	return batch, nil
}

func (w daemonWorkbench) Setup(ctx context.Context, host string) (dashboard.SetupPlan, error) {
	if host == "" {
		host = w.localName
	}
	if err := w.validateLocal(host, "base"); err != nil {
		return dashboard.SetupPlan{}, err
	}
	if runtime.GOOS != "linux" {
		return dashboard.SetupPlan{}, nil
	}
	access, err := w.open(ctx)
	if err != nil {
		return dashboard.SetupPlan{}, err
	}
	selectedBackend := resolveBackendName(w.options.backend, w.options.config.Backend, os.LookupEnv)
	args := map[string]any{"backend": selectedBackend}
	if w.options.configPath != "" {
		args["config_path"] = w.options.configPath
	}
	key, err := newIntentKey()
	if err != nil {
		return dashboard.SetupPlan{}, err
	}
	op, _, authority, err := access.submitRoot(ctx, capability.HostSetupCheckV1, key, false, args)
	if err != nil {
		return dashboard.SetupPlan{}, refusedAt(err)
	}
	if !terminal(op.State) {
		op, err = followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
		if err != nil {
			return dashboard.SetupPlan{}, refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return dashboard.SetupPlan{}, operationFailureError(op)
	}
	op, _, err = access.client.hydrateOutputPointer(ctx, op)
	if err != nil {
		return dashboard.SetupPlan{}, err
	}
	var plan dashboard.SetupPlan
	if op.Result != nil {
		data, err := json.Marshal(*op.Result)
		if err != nil {
			return dashboard.SetupPlan{}, err
		}
		if err := json.Unmarshal(data, &plan); err != nil {
			return dashboard.SetupPlan{}, err
		}
	}
	return plan, nil
}
