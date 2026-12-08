package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

// harness runs tasks: trials of each task on each surface, a cold run on a fresh scratch
// daemon followed by a warm run on the store it left. binary is forged-harness.
type harness struct {
	// deadline bounds a trial: its settle waits no longer, whatever still runs.
	deadline   time.Duration
	binary     string
	mode, hook string
	trials     int
	surface    string
	pins       eval.Pins
	log        io.Writer
}

// trialDeadline is how long a trial may last before its settle stops waiting: the harness's
// deadline, ten minutes by default.
func (h harness) trialDeadline() time.Duration {
	if h.deadline > 0 {
		return h.deadline
	}
	return defaultTrialDeadline
}

// defaultTrialDeadline is a trial's deadline when none is set.
const defaultTrialDeadline = 10 * time.Minute

// runAll runs every trial of tasks under one scratch parent of its own, which it removes
// when it is done.
func (h harness) runAll(ctx context.Context, tasks []eval.Task, dir string) (records []eval.Record, err error) {
	root, err := newScratchRoot()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.close()) }()
	for _, task := range tasks {
		surfaces := task.Surfaces
		if h.surface != "" {
			surfaces = []string{h.surface}
		}
		for _, surface := range surfaces {
			for trial := 1; trial <= h.trials; trial++ {
				pair, err := h.trial(ctx, root, task, surface, trial, dir)
				records = append(records, pair...)
				if err != nil {
					return records, fmt.Errorf("%s on %s, trial %d: %w", task.Name, surface, trial, err)
				}
			}
		}
	}
	return records, nil
}

// trial is one cold run on a fresh scratch daemon in root and the warm run after it.
func (h harness) trial(ctx context.Context, root *scratchRoot, task eval.Task, surface string, trial int, dir string) (records []eval.Record, err error) {
	s, err := newScratch(root, h.binary, task)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, s.close()) }()
	if err := s.start(); err != nil {
		return nil, err
	}
	for _, temperature := range []string{eval.Cold, eval.Warm} {
		if temperature == eval.Warm {
			if err := s.reset(); err != nil {
				return records, err
			}
		}
		if err := s.prepare(ctx); err != nil {
			return records, err
		}
		runDir := filepath.Join(dir, task.Name, surface, fmt.Sprintf("%s-%d", temperature, trial))
		r, err := h.once(ctx, s, task, surface, temperature, trial, runDir)
		records = append(records, r)
		if err != nil {
			return records, err
		}
		_, _ = fmt.Fprintf(h.log, "%s %s %s %d: correct %v, %d intents, %d ms\n", task.Name, surface, temperature, trial,
			r.Measures.Correct, r.Measures.Efficiency.Intents, r.Measures.Efficiency.LatencyMS)
	}
	return records, nil
}

// once is one run: a grant for a new agent run, the agent's calls, the run's trees
// exported through the daemon, and the record of the measures computed from them.
func (h harness) once(ctx context.Context, s *scratch, task eval.Task, surface, temperature string, trial int, dir string) (eval.Record, error) {
	id := fmt.Sprintf("%s-%s-%s-%d-%d", task.Name, surface, temperature, trial, time.Now().UnixNano()%1_000_000)
	r := eval.Record{
		Run: id, Task: task.Name, Workflow: task.Workflow, Surface: surface, Mode: h.mode, Temperature: temperature, Trial: trial,
		Principal: "agent:forge-eval/" + id, Started: time.Now().UTC(), Pins: h.pins,
	}
	r.Pins.Task, r.Pins.Permissions = task.Digest, eval.Digest(ceilingLayer+fmt.Sprint(savedApprovals))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return r, err
	}
	protocols, err := s.protocols(ctx)
	if err != nil {
		return r, err
	}
	r.Pins.Protocols = protocols
	if r.Pins.Registry, err = s.registry(ctx); err != nil {
		return r, err
	}
	seq, err := s.seq(ctx)
	if err != nil {
		return r, err
	}
	granted, grantOp, err := s.grant(ctx, r.Principal)
	if err != nil {
		return r, err
	}
	switch h.mode {
	case eval.ModeScripted:
		r.Pins.Model, r.Pins.Harness, r.Pins.Prompt = "none", "forge-eval scripted agent", "none"
		r.Tokens = eval.Tokens{Status: eval.TokensNotApplicable}
		r.Skipped, err = eval.Script(ctx, h.surfaceFor(s, surface, granted), task.Agent, id)
	case eval.ModeModel:
		var report *eval.HookReport
		report, err = h.model(ctx, s, task, surface, granted, dir)
		r.Pins.Model, r.Pins.Harness, r.Pins.Prompt = "unavailable", "unavailable", eval.Digest(task.Objective)
		if report != nil {
			r.Pins.Model, r.Pins.Harness = report.Model, report.Harness
			if report.Prompt != "" {
				r.Pins.Prompt = report.Prompt
			}
			// What the harness observed is kept beside the measures, never folded into them.
			r.Friction = report.Friction
			r.Workspace = report.Workspace
			r.Workspace.Derive()
		}
		r.Tokens = eval.TokensOf(report)
	}
	if err != nil {
		r.Error = err.Error()
	}
	if err := s.err(); err != nil {
		return r, err
	}
	roots, err := s.roots(ctx, r.Principal, seq)
	if err != nil {
		return r, err
	}
	if r.Unsettled, err = s.settled(ctx, roots, r.Started.Add(h.trialDeadline())); err != nil {
		return r, err
	}
	if err := eval.Collect(ctx, eval.HTTPDaemon{Client: s.client}, roots, dir); err != nil {
		return r, err
	}
	// What the runs before left on the store, which this run may have read, not done.
	if err := eval.CollectEarlier(s.earlier, dir); err != nil {
		return r, err
	}
	s.earlier = append(s.earlier, dir)
	instructions := ""
	if r.Friction != nil && surface == eval.SurfaceMCP {
		// The person's discover: its instructions are the same for every caller.
		if instructions, err = (eval.MCPClient{HTTP: s.client, URL: mcpURL}).Instructions(ctx); err != nil {
			return r, err
		}
	}
	if err := r.Score(dir, task, len(instructions)); err != nil {
		return r, err
	}
	// The trial closes: the person revokes the run's grant, which ends what the run left
	// running, such as a recurring read it started, so nothing reads on under a finished run.
	if err := s.revoke(ctx, grantOp); err != nil {
		return r, err
	}
	return r, r.Write(dir)
}

// mcpURL is the scratch daemon's MCP export.
const mcpURL = "http://forged/v1/mcp"

// surfaceFor is the surface the scripted agent drives, acting as the run granted.
func (h harness) surfaceFor(s *scratch, surface, granted string) eval.Surface {
	if surface == eval.SurfaceSkills {
		set, _ := skills.Embedded()
		return &eval.SkillsSurface{Skills: set, Delegation: granted, Forge: func(ctx context.Context, args []string) ([]byte, error) {
			var stdout, stderr bytes.Buffer
			command := cli.NewRootCommand(cli.Dependencies{
				Out: &stdout, ErrOut: &stderr, DaemonSocket: s.socket, IntentDir: s.intents, ContextName: "default",
				LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil },
			})
			command.SetArgs(args)
			err := command.ExecuteContext(ctx)
			return stdout.Bytes(), err
		}}
	}
	return &eval.MCPSurface{Client: eval.MCPClient{HTTP: s.client, URL: mcpURL, Delegation: granted, DelegationHeader: contract.DelegationHeader}}
}

// model runs the hook with the task's objective and the scratch daemon to reach, and reads
// the report it may leave.
func (h harness) model(ctx context.Context, s *scratch, task eval.Task, surface, granted, dir string) (*eval.HookReport, error) {
	reportPath := filepath.Join(dir, eval.HookReportFile)
	// forge's default socket under the hook's home is the scratch daemon's.
	home := s.hookHome
	//nolint:forbidigo // debt(process): runs the operator's model hook through sh
	command := exec.CommandContext(ctx, "sh", "-c", h.hook) // #nosec G204 -- the hook is the operator's own command.
	command.Env = append(os.Environ(),
		"SOMEWHERE_EVAL_OBJECTIVE="+task.Objective, "SOMEWHERE_EVAL_SURFACE="+surface, "SOMEWHERE_EVAL_SOCKET="+s.socket,
		"SOMEWHERE_EVAL_HOME="+home, "SOMEWHERE_EVAL_DELEGATION="+granted, "SOMEWHERE_EVAL_REPORT="+reportPath,
	)
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	runErr := command.Run()
	if err := atomicfile.Write(filepath.Join(dir, "hook-output.txt"), output.Bytes(), 0o600, 0o700); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(reportPath) // #nosec G304 -- the report path the harness named.
	if errors.Is(err, os.ErrNotExist) {
		return nil, runErr
	}
	if err != nil {
		return nil, errors.Join(runErr, err)
	}
	var report eval.HookReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, errors.Join(runErr, fmt.Errorf("the hook's report: %w", err))
	}
	return &report, runErr
}

// grant has the person grant the run the eval ceiling for an hour, which the person's
// saved approval admits without asking, and returns the grant's Decision, which the run
// presents. It posts the grant's Intent as forge agent grant does, with the schema digest
// the registry View names, and follows the grant until it holds: waiting on its expiry.
func (s *scratch) grant(ctx context.Context, run string) (decision, operation string, err error) {
	contract, authority, err := s.authority(ctx)
	if err != nil {
		return "", "", err
	}
	var registry struct {
		Rows []struct {
			SchemaIn string `json:"schema_in"`
		} `json:"rows"`
	}
	if err := s.get(ctx, "/v1/views/registry?capability="+capabilityGrant, &registry); err != nil {
		return "", "", err
	}
	if len(registry.Rows) != 1 {
		return "", "", fmt.Errorf("the registry describes no %s", capabilityGrant)
	}
	arguments := map[string]any{"run": run, "ceiling": ceilingName, "expires": time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(time.RFC3339)}
	text, err := json.Marshal(arguments)
	if err != nil {
		return "", "", err
	}
	payload, err := kernel.DigestOf(json.RawMessage(text))
	if err != nil {
		return "", "", err
	}
	intent := map[string]any{
		"contract_version": contract, "key": "grant-" + strings.TrimPrefix(run, "agent:forge-eval/"),
		"capability": capabilityGrant, "authority": authority, "schema": registry.Rows[0].SchemaIn,
		"arguments": arguments, "payload_digest": string(payload),
	}
	var op struct {
		ID        string   `json:"id"`
		State     string   `json:"state"`
		Decisions []string `json:"decisions"`
		Waiting   *struct {
			Subjects []struct {
				Subject string `json:"subject"`
			} `json:"subjects"`
		} `json:"waiting"`
	}
	if err := do(ctx, s.client, http.MethodPost, "/v1/intents", intent, &op); err != nil {
		return "", "", fmt.Errorf("the grant to %s: %w", run, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		holds := op.State == "waiting" && op.Waiting != nil && len(op.Waiting.Subjects) > 0 &&
			strings.HasPrefix(op.Waiting.Subjects[0].Subject, "time:") && len(op.Decisions) > 0
		if holds {
			return op.Decisions[0], op.ID, nil
		}
		time.Sleep(10 * time.Millisecond)
		if err := s.get(ctx, "/v1/operations/"+op.ID, &op); err != nil {
			return "", "", err
		}
	}
	return "", "", fmt.Errorf("the grant to %s does not hold: %s", run, op.State)
}

// prepare readies the daemon for a run: it waits until the daemon has read its world, then
// has the person adopt the machines the world starts running. Every run, and every test
// that runs a trial, starts here: tests that settled without adopting ran their stops on
// unaccounted machines, which O5 refuses.
func (s *scratch) prepare(ctx context.Context) error {
	if err := s.settle(ctx); err != nil {
		return err
	}
	return s.adoptRunning(ctx)
}

// adoptRunning has the person adopt, as they are, the machines the world starts running:
// the scratch daemon starts on an empty store, so each is unaccounted work, and since M6's
// O5 a stop, refresh or stage on one is refused until the person adopts it, as the person
// does once after an install. It runs before the run's seq and grant, so the adoptions are
// the person's, outside the run's roots, and no task's oracle reads them.
func (s *scratch) adoptRunning(ctx context.Context) error {
	var view struct {
		Rows []struct {
			Resource string `json:"resource"`
			Standing string `json:"standing"`
		} `json:"rows"`
	}
	if err := s.get(ctx, "/v1/views/ownership?rows=1000", &view); err != nil {
		return err
	}
	var machines []string
	for _, row := range view.Rows {
		if row.Standing == "unaccounted" {
			machines = append(machines, row.Resource)
		}
	}
	if len(machines) == 0 {
		return nil
	}
	contract, authority, err := s.authority(ctx)
	if err != nil {
		return err
	}
	var registry struct {
		Rows []struct {
			SchemaIn string `json:"schema_in"`
		} `json:"rows"`
	}
	if err := s.get(ctx, "/v1/views/registry?capability="+capabilityAdopt, &registry); err != nil {
		return err
	}
	if len(registry.Rows) != 1 {
		return fmt.Errorf("the registry describes no %s", capabilityAdopt)
	}
	for _, machine := range machines {
		arguments := map[string]any{"machine": machine}
		text, err := json.Marshal(arguments)
		if err != nil {
			return err
		}
		payload, err := kernel.DigestOf(json.RawMessage(text))
		if err != nil {
			return err
		}
		intent := map[string]any{
			"contract_version": contract, "key": "adopt-" + strings.ReplaceAll(machine, "/", "-"),
			"capability": capabilityAdopt, "authority": authority, "schema": registry.Rows[0].SchemaIn,
			"arguments": arguments, "payload_digest": string(payload),
		}
		var op struct {
			ID    string `json:"id"`
			State string `json:"state"`
		}
		if err := do(ctx, s.client, http.MethodPost, "/v1/intents", intent, &op); err != nil {
			return fmt.Errorf("the adoption of %s: %w", machine, err)
		}
		deadline := time.Now().Add(10 * time.Second)
		answered := false
		for op.State != "succeeded" {
			if !time.Now().Before(deadline) {
				return fmt.Errorf("the adoption of %s ended %s", machine, op.State)
			}
			// The saved approvals, which the run's pins name, cover the run's machine writes,
			// not the person's: the adoption asks, and the person answers once.
			if op.State == "waiting" && !answered {
				if err := s.answerOnce(ctx, op.ID); err != nil {
					return fmt.Errorf("the adoption of %s: %w", machine, err)
				}
				answered = true
			}
			time.Sleep(10 * time.Millisecond)
			if err := s.get(ctx, "/v1/operations/"+op.ID, &op); err != nil {
				return err
			}
		}
	}
	return nil
}

// answerOnce has the person answer an Operation's first ask once, as forge operation answer
// does.
func (s *scratch) answerOnce(ctx context.Context, operation string) error {
	contract, authority, err := s.authority(ctx)
	if err != nil {
		return err
	}
	arguments := json.RawMessage(`{"reply":"once"}`)
	payload, err := kernel.DigestOf(arguments)
	if err != nil {
		return err
	}
	schema, _ := kernel.KernelSchema(kernel.CapabilityAnswer)
	intent := map[string]any{
		"contract_version": contract, "capability": kernel.CapabilityAnswer, "key": "attempt-1",
		"arguments": arguments, "authority": authority, "payload_digest": string(payload), "schema": schema,
	}
	return do(ctx, s.client, http.MethodPost, "/v1/operations/"+operation+"/intents", intent, nil)
}

// authority is the daemon's contract version and its key, which an Intent names.
func (s *scratch) authority(ctx context.Context) (int, string, error) {
	var daemon struct {
		ContractVersion int `json:"contract_version"`
		Rows            []struct {
			Key string `json:"key"`
		} `json:"rows"`
	}
	if err := s.get(ctx, "/v1/daemon", &daemon); err != nil {
		return 0, "", err
	}
	if len(daemon.Rows) != 1 {
		return 0, "", errors.New("the daemon View has no row")
	}
	return daemon.ContractVersion, daemon.Rows[0].Key, nil
}

// revoke has the person cancel the run's grant, as forge operation cancel does: the kernel
// ends what still waits under the run and every recurring read the run started.
func (s *scratch) revoke(ctx context.Context, grant string) error {
	contract, authority, err := s.authority(ctx)
	if err != nil {
		return err
	}
	arguments := json.RawMessage(`{}`)
	payload, err := kernel.DigestOf(arguments)
	if err != nil {
		return err
	}
	schema, _ := kernel.KernelSchema(kernel.CapabilityCancel)
	intent := map[string]any{
		"contract_version": contract, "capability": kernel.CapabilityCancel, "key": "trial-closed-" + grant,
		"arguments": arguments, "authority": authority, "payload_digest": string(payload), "schema": schema,
	}
	if err := do(ctx, s.client, http.MethodPost, "/v1/operations/"+grant+"/intents", intent, nil); err != nil {
		return fmt.Errorf("revoking the run's grant %s: %w", grant, err)
	}
	return nil
}

// protocols are the daemon's protocol Generations, from its daemon View.
func (s *scratch) protocols(ctx context.Context) (map[string]string, error) {
	var view struct {
		Rows []struct {
			Current struct {
				Protocol map[string]string `json:"protocol"`
			} `json:"current"`
		} `json:"rows"`
	}
	if err := s.get(ctx, "/v1/daemon", &view); err != nil {
		return nil, err
	}
	if len(view.Rows) != 1 {
		return nil, fmt.Errorf("the daemon View has no row")
	}
	return view.Rows[0].Current.Protocol, nil
}

// registry is the daemon's registry Generation, from the first row of its registry View.
func (s *scratch) registry(ctx context.Context) (int64, error) {
	var view struct {
		Rows []struct {
			Generation struct {
				Registry *int64 `json:"registry"`
			} `json:"generation"`
		} `json:"rows"`
	}
	if err := s.get(ctx, "/v1/views/registry?rows=1", &view); err != nil {
		return 0, err
	}
	if len(view.Rows) == 0 || view.Rows[0].Generation.Registry == nil {
		return 0, fmt.Errorf("the registry View names no registry Generation")
	}
	return *view.Rows[0].Generation.Registry, nil
}

// settle waits until the daemon has read its world: the machines View holds the inventory
// read at the harness's start, and each View of the world's sources has its first read.
func (s *scratch) settle(ctx context.Context) error {
	views := []string{"machines"}
	if s.world.QA != nil {
		views = append(views, "qa-namespaces", "qa-running", "qa-deployments", "qa-builds")
	}
	if len(s.world.Pipelines) > 0 {
		views = append(views, "pipelines")
	}
	deadline := time.Now().Add(30 * time.Second)
	for _, name := range views {
		for {
			var view struct {
				Coverage []struct {
					ObservedAt *string `json:"observed_at"`
				} `json:"coverage"`
			}
			err := s.get(ctx, "/v1/views/"+name, &view)
			read := err == nil && len(view.Coverage) > 0
			for _, c := range view.Coverage {
				read = read && c.ObservedAt != nil
			}
			if read {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("the %s View was not read within 30 s: %w", name, err)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	return nil
}

// settled waits until the run's own work has settled: each root Operation ids names and
// every child under it. It never waits for what cannot settle in an evaluation, and it
// never waits past until; it returns what the run left unsettled, and why.
//
//   - The run's grant waits for as long as the run lasts, and a recurring read waits for its
//     next read by design, whoever asked for it (an agent may call one, as a model calls
//     readiness.check.daemon.v1): neither is waited on, nor recorded.
//   - An Operation waiting on the person, on an ask, a one-time code or a confirm, waits for
//     an answer nobody gives in an evaluation (a model called aws.sync.v1, which asks): its
//     tree is not waited on, and it is recorded as awaiting the person.
//   - Anything still running at until, the trial's deadline, is recorded as such.
//
// The daemon's own Operations, its schedules and a restarted daemon's start-up reads, are
// never the run's roots, so they are not waited on either. The trial's end revokes the
// run's grant, and the kernel ends what the run left.
func (s *scratch) settled(ctx context.Context, ids []string, until time.Time) ([]eval.Unsettled, error) {
	for {
		busy, person, err := s.busy(ctx, ids)
		if err != nil {
			return nil, err
		}
		if len(busy) == 0 {
			return person, nil
		}
		if !time.Now().Before(until) {
			for i := range busy {
				busy[i].Why = eval.UnsettledDeadline
			}
			return append(person, busy...), nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// busy reads the trees under ids: the Operations the run still waits for, and those that
// wait on the person, whose trees it does not wait for.
func (s *scratch) busy(ctx context.Context, ids []string) (busy, person []eval.Unsettled, err error) {
	for _, root := range ids {
		var waiting, onPerson []eval.Unsettled
		queue := []string{root}
		seen := map[string]bool{}
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			if seen[id] {
				continue
			}
			seen[id] = true
			var op operationState
			if err := s.get(ctx, "/v1/operations/"+id, &op); err != nil {
				return nil, nil, err
			}
			found := eval.Unsettled{Operation: id, Capability: op.Capability, State: op.State}
			switch {
			case op.awaitsPerson():
				found.Why = eval.UnsettledAwaitingPerson
				onPerson = append(onPerson, found)
			case op.waitedOn():
				waiting = append(waiting, found)
			}
			for _, child := range op.Children {
				if child.ID != "" {
					queue = append(queue, child.ID)
				}
			}
		}
		// A tree with an Operation waiting on the person settles only once the person
		// answers, which nobody does here.
		if len(onPerson) > 0 {
			person = append(person, onPerson...)
			continue
		}
		busy = append(busy, waiting...)
	}
	return busy, person, nil
}

// operationState is what settled reads of an Operation.
type operationState struct {
	Capability string          `json:"capability"`
	State      string          `json:"state"`
	Schedule   json.RawMessage `json:"schedule"`
	Waiting    *struct {
		Subjects []struct {
			Subject   string `json:"subject"`
			Satisfied bool   `json:"satisfied"`
		} `json:"subjects"`
	} `json:"waiting"`
	Children []struct {
		ID string `json:"id"`
	} `json:"children"`
}

// awaitsPerson reports whether the Operation waits on the person: an unanswered attempt,
// the subject of an ask, a one-time code or a confirm.
func (o operationState) awaitsPerson() bool {
	if terminalState(o.State) || o.Waiting == nil {
		return false
	}
	return slices.ContainsFunc(o.Waiting.Subjects, func(s struct {
		Subject   string `json:"subject"`
		Satisfied bool   `json:"satisfied"`
	}) bool {
		return !s.Satisfied && strings.HasPrefix(s.Subject, "attempt:")
	})
}

// waitedOn reports whether the run waits for the Operation: one not yet settled that is
// neither the run's grant nor a recurring read.
func (o operationState) waitedOn() bool {
	recurring := len(o.Schedule) > 0 && string(o.Schedule) != "null"
	return !terminalState(o.State) && o.Capability != capabilityGrant && !recurring
}

// capabilityGrant is the delegation grant.
const capabilityGrant = capability.KernelDelegationGrantV1

// capabilityAdopt is the person's resolution of unaccounted work: a machine taken as it is.
const capabilityAdopt = capability.MachineAdoptV1

func terminalState(state string) bool {
	switch state {
	case "succeeded", "failed", "cancelled", "faulted", "outcome_unknown":
		return true
	}
	return false
}
