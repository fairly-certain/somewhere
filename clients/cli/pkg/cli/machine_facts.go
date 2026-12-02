package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// MachineFactsSchema versions the document forge machine facts prints: the actions it
// took and the facts View they read into.
const MachineFactsSchema = "sw.machine-facts/2"

// factsResult is what forge machine facts prints: each Operation it ran, the explicit
// start first when --wake asked for one, and the facts View, every page of it.
type factsResult struct {
	Schema  string          `json:"schema" yaml:"schema"`
	Machine string          `json:"machine" yaml:"machine"`
	Actions []factsAction   `json:"actions" yaml:"actions"`
	View    json.RawMessage `json:"view" yaml:"view"`
}

// factsAction is one Operation the command ran: its capability, ID, state and summary.
type factsAction struct {
	Capability string `json:"capability" yaml:"capability"`
	Operation  string `json:"operation" yaml:"operation"`
	State      string `json:"state" yaml:"state"`
	Summary    string `json:"summary,omitempty" yaml:"summary,omitempty"`
}

// newMachineFacts reads a machine's focused facts through forged: a facts.observe.v1 read
// through the passive probe path, then the facts View. A stopped machine is reported as
// stopped and left alone; --wake submits machine.start.v1 first, as its own action.
func newMachineFacts(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repo string
	var groups []string
	var wake bool
	command := &cobra.Command{
		Use:   "facts <machine>",
		Short: "Print a machine's focused facts (checkout, toolchain, listeners, readiness, database, configuration) without waking it",
		Long: "Asks swd to read the machine's facts (facts.observe.v1) through the passive probe path and prints the facts View: one row " +
			"per fact with its collector's coverage and freshness, and the next actions. --repo reads one repository's checkout and " +
			"--groups only the groups named. A stopped machine is reported as stopped and left alone; --wake first submits " +
			"machine.start.v1, reported as its own action, which the person's policy decides like any start.",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true", streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			result, failed, err := runMachineFacts(cmd, daemon, args[0], repo, groups, wake)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) || options.format == output.JSONL {
				if err := output.Encode(cmd.OutOrStdout(), jsonForStream(options.format), result); err != nil {
					return err
				}
			} else if options.format != output.Quiet {
				if err := printPacket(cmd.OutOrStdout(), result.Actions, result.View); err != nil {
					return err
				}
			}
			return failed
		},
	}
	command.Flags().StringVar(&repo, "repo", "", "Repository whose checkout to read: manifest path, alias or unique directory name")
	command.Flags().StringSliceVar(&groups, "groups", nil, "Read only these groups: "+strings.Join(guestinfo.FactGroups, ", ")+" (default all)")
	command.Flags().BoolVar(&wake, "wake", false, "Submit machine.start.v1 first for a stopped machine, reported as its own action")
	return command
}

// runMachineFacts runs the start when asked, the read, and reads every page of the View. The
// error it returns second is the command's failure after the result is printed: a collector
// that was unavailable or unsupported.
func runMachineFacts(cmd *cobra.Command, daemon daemonPaths, target, repo string, groups []string, wake bool) (factsResult, error, error) {
	access, err := daemon.open(cmd)
	if err != nil {
		return factsResult{}, nil, err
	}
	ctx := cmd.Context()
	result := factsResult{Schema: MachineFactsSchema, Machine: target, Actions: []factsAction{}}
	if wake {
		qualified, err := qualifiedMachine(ctx, access.client, target)
		if err != nil {
			return factsResult{}, nil, err
		}
		action, err := runCapability(cmd, access, capabilityStart, map[string]any{"machine": qualified})
		result.Actions = append(result.Actions, action)
		if err != nil {
			return factsResult{}, nil, err
		}
		target = qualified
	}
	arguments := map[string]any{"machine": target}
	if repo != "" {
		arguments["repo"] = repo
	}
	if len(groups) > 0 {
		arguments["fields"] = groups
	}
	action, err := runCapability(cmd, access, capabilityFactsObserve, arguments)
	result.Actions = append(result.Actions, action)
	if err != nil {
		return factsResult{}, nil, err
	}
	query := url.Values{"machine": {target}}
	if repo != "" {
		query.Set("repo", repo)
	}
	if len(groups) > 0 {
		query.Set("fields", strings.Join(groups, ","))
	}
	view, err := readPages(ctx, access.client, viewFacts, query)
	if err != nil {
		return factsResult{}, nil, err
	}
	result.View = view.raw
	var failed error
	for _, c := range view.Coverage {
		if c.Status == contract.CoverageEntryStatusUnavailable || c.Status == contract.CoverageEntryStatusUnsupported {
			failed = clierror.New("SW_MACHINE_FACTS_INCOMPLETE", c.Source+" is "+string(c.Status)+": "+deref(c.Detail)).
				WithOperation(action.Operation)
			break
		}
	}
	return result, failed, nil
}

// qualifiedMachine is target as provider/name from the machines View: a qualified target as
// given, or the one machine a bare name names. A name two providers share is refused.
func qualifiedMachine(ctx context.Context, client daemonClient, target string) (string, error) {
	if strings.Contains(target, "/") {
		return target, nil
	}
	view, err := readPages(ctx, client, viewMachines, nil)
	if err != nil {
		return "", err
	}
	rows, err := values[struct {
		Machine string `json:"machine"`
	}](view)
	if err != nil {
		return "", err
	}
	var found []string
	for _, r := range rows {
		if _, name, ok := strings.Cut(r.Machine, "/"); ok && name == target {
			found = append(found, r.Machine)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", clierror.New("SW_MACHINE_NOT_FOUND", "the machines View lists no machine "+target)
	}
	return "", clierror.New("SW_MACHINE_PROVIDER_AMBIGUOUS", target+" names more than one machine: "+strings.Join(found, ", ")).
		WithHint("Name one as provider/name.")
}

// runCapability submits a root Intent for capability under a fresh key, follows it until
// it settles and returns it as an action, or the error it ended with.
func runCapability(cmd *cobra.Command, access daemonAccess, capability string, arguments map[string]any) (factsAction, error) {
	ctx := cmd.Context()
	key, err := newIntentKey()
	if err != nil {
		return factsAction{}, err
	}
	op, _, authority, err := access.submitRoot(ctx, capability, key, false, arguments)
	if err != nil {
		return factsAction{}, refusedAt(err)
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Accepted %s: %s %v\n", op.ID, capability, arguments["machine"])
	settled, err := followWithApproval(ctx, cmd, access.client, op.ID, authority, nil)
	if err != nil {
		return factsAction{}, refusedAt(err)
	}
	action := factsAction{Capability: capability, Operation: settled.ID, State: string(settled.State)}
	var result struct {
		Summary string                `json:"summary"`
		Error   *contract.ErrorDetail `json:"error"`
	}
	if settled.Result != nil {
		if text, err := json.Marshal(*settled.Result); err == nil {
			_ = json.Unmarshal(text, &result)
		}
	}
	action.Summary = result.Summary
	if settled.State != contract.OperationStateSucceeded {
		if result.Error != nil {
			if result.Error.Message != "" {
				return action, (&daemonRefusal{operation: settled.ID, detail: *result.Error}).asCLIError()
			}
			typed := clierror.New(cmp.Or(deref(result.Error.Reason), "SW_OPERATION_FAILED"), capability+" "+settled.ID+" ended "+string(settled.State)).
				WithOperation(settled.ID)
			if result.Error.Hint != nil {
				typed = typed.WithHint(*result.Error.Hint)
			}
			return action, typed
		}
		return action, clierror.New("SW_OPERATION_FAILED", capability+" "+settled.ID+" ended "+string(settled.State)).
			WithOperation(settled.ID)
	}
	return action, nil
}

// readPages reads a View and every continuation page after it into one View: the first
// page's document with every page's rows and no omissions.
func readPages(ctx context.Context, client daemonClient, name string, query url.Values) (observedView, error) {
	var (
		first map[string]json.RawMessage
		rows  []json.RawMessage
		view  observedView
	)
	cursor := ""
	for page := 0; page < 100; page++ {
		q := url.Values{"rows": {"1000"}}
		for key, values := range query {
			q[key] = values
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var raw json.RawMessage
		if _, err := client.do(ctx, http.MethodGet, "/v1/views/"+url.PathEscape(name)+"?"+q.Encode(), nil, &raw); err != nil {
			return observedView{}, refusedAt(err)
		}
		var members map[string]json.RawMessage
		var part struct {
			Rows      []json.RawMessage `json:"rows"`
			Omissions struct {
				Continuation *string `json:"continuation"`
			} `json:"omissions"`
		}
		if err := json.Unmarshal(raw, &members); err != nil {
			return observedView{}, err
		}
		if err := json.Unmarshal(raw, &part); err != nil {
			return observedView{}, err
		}
		if first == nil {
			first = members
		}
		rows = append(rows, part.Rows...)
		if part.Omissions.Continuation == nil {
			break
		}
		cursor = *part.Omissions.Continuation
	}
	if rows == nil {
		rows = []json.RawMessage{}
	}
	first["rows"], _ = json.Marshal(rows)
	first["omissions"] = json.RawMessage(`{"rows":0,"continuation":null}`)
	raw, err := json.Marshal(first)
	if err != nil {
		return observedView{}, err
	}
	view.raw = raw
	return view, json.Unmarshal(raw, &view)
}

// printPacket is the Operations run, one line per row of an evidence packet (a finding
// marked inferred), the sources that were not checked and the next actions.
func printPacket(w io.Writer, actions []factsAction, raw json.RawMessage) error {
	for _, a := range actions {
		_, _ = fmt.Fprintf(w, "%s %s: %s %s\n", a.Capability, a.Operation, a.State, a.Summary)
	}
	var view struct {
		Rows []struct {
			Field          string `json:"field"`
			Value          any    `json:"value"`
			Status         string `json:"status"`
			Freshness      string `json:"freshness"`
			Detail         string `json:"detail"`
			Interpretation bool   `json:"interpretation"`
		} `json:"rows"`
		Coverage []contract.CoverageEntry `json:"coverage"`
		Actions  []contract.ErrorAction   `json:"actions"`
	}
	if err := json.Unmarshal(raw, &view); err != nil {
		return err
	}
	table := output.NewHumanTable(w, true, "FACT", "VALUE", "STATUS", "FRESHNESS")
	for _, r := range view.Rows {
		var value string
		switch v := r.Value.(type) {
		case nil:
			value = "- (" + cmp.Or(r.Detail, "not reported") + ")"
		case string:
			value = v
		case bool, float64:
			value = fmt.Sprint(v)
		default:
			text, _ := json.Marshal(v)
			value = string(text)
		}
		if r.Interpretation {
			r.Status = "inferred"
			if r.Detail != "" {
				value += ": " + r.Detail
			}
		}
		table.AddRow(r.Field, value, r.Status, r.Freshness)
	}
	if err := table.Render(); err != nil {
		return err
	}
	if err := printCoverage(w, view.Coverage); err != nil {
		return err
	}
	for _, a := range view.Actions {
		line := "next: " + a.Title
		if a.Capability != nil {
			line += " (" + *a.Capability
			if a.Effect != nil {
				line += ", " + string(*a.Effect)
			}
			line += ")"
		}
		if a.Args != nil && len(*a.Args) > 0 {
			line += ": " + strconv.Quote((*a.Args)[0])
		}
		if a.Reason != nil {
			line += " — " + *a.Reason
		}
		_, _ = fmt.Fprintln(w, line)
	}
	return nil
}
