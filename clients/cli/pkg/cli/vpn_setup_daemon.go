package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// forge vpn setup runs first-time setup in forged as vpn.setup.v1 (families/vpn): it
// submits the Intent, or follows a setup already running, and answers what the setup's
// Operations ask of the person while it waits. A Decision's ask is answered in the
// terminal, once or rejected. A step that needs root waits on a local_admin_password
// request: where forged shows the operating system's own prompt this command only says
// what it is for; a prompt the person dismissed is shown again when they say so; and a
// request whose place is the terminal is answered only under --privileged, which runs the
// step's sudo path here, sudo asking for the password, and then answers the attempt so
// forged's check observes the result. Without --privileged such a request is left
// waiting, and the command says how to answer it.

// setupPoll is how often forge vpn setup looks at the setup's Operations and what they
// ask, a hypothesis like the daemon's own.
const setupPoll = 500 * time.Millisecond

// setupThroughDaemon runs vpn.setup.v1 for the configured placement and returns its
// settled record.
func (v *vpnOptions) setupThroughDaemon(cmd *cobra.Command, privileged bool) (contract.Operation, error) {
	op, _, err := v.setupThroughDaemonWithClient(cmd, privileged)
	return op, err
}

func (v *vpnOptions) setupThroughDaemonWithClient(cmd *cobra.Command, privileged bool) (contract.Operation, daemonClient, error) {
	ctx := cmd.Context()
	access, err := v.daemon.open(cmd)
	if err != nil {
		return contract.Operation{}, daemonClient{}, err
	}
	client := access.client
	id, err := runningSetup(ctx, client)
	if err != nil {
		return contract.Operation{}, daemonClient{}, refusedAt(err)
	}
	if id == "" {
		key, err := newIntentKey()
		if err != nil {
			return contract.Operation{}, daemonClient{}, err
		}
		// A setup already running that asks nothing now holds the vpn-setup Lease, and the
		// refusal names it.
		op, _, _, err := access.submitRoot(ctx, capabilityVPNSetup, key, false, map[string]any{})
		if err != nil {
			return contract.Operation{}, daemonClient{}, refusedAt(err)
		}
		id = op.ID
	}
	handled := map[string]bool{}
	for {
		op, err := client.operation(ctx, id)
		if err != nil {
			return contract.Operation{}, daemonClient{}, refusedAt(err)
		}
		if terminal(op.State) {
			op, _, _ = client.hydrateOutputPointer(ctx, op)
			return op, client, nil
		}
		read, err := client.view(ctx, "decisions")
		if err != nil {
			return contract.Operation{}, daemonClient{}, refusedAt(err)
		}
		for _, raw := range read.Rows {
			var row decisionRow
			if err := json.Unmarshal(raw, &row); err != nil {
				return contract.Operation{}, daemonClient{}, err
			}
			if row.TreeRoot != id || handled[row.Operation+"/"+row.AnswerKey] {
				continue
			}
			handled[row.Operation+"/"+row.AnswerKey] = true
			if err := v.answerSetup(cmd, client, row, privileged); err != nil {
				return contract.Operation{}, daemonClient{}, err
			}
		}
		select {
		case <-ctx.Done():
			return contract.Operation{}, daemonClient{}, ctx.Err()
		case <-time.After(setupPoll):
		}
	}
}

// runningSetup is the vpn.setup.v1 Operation a pending ask of the caller belongs to, so a
// second forge vpn setup follows the first, and empty when none asks anything.
func runningSetup(ctx context.Context, client daemonClient) (string, error) {
	read, err := client.view(ctx, "decisions")
	if err != nil {
		return "", err
	}
	for _, raw := range read.Rows {
		var row decisionRow
		if err := json.Unmarshal(raw, &row); err != nil {
			return "", err
		}
		if strings.HasPrefix(row.Action, "vpn.setup.") {
			return row.TreeRoot, nil
		}
	}
	return "", nil
}

// answerSetup answers one ask of the setup: a Decision's in the terminal, or a step's
// administrator password request as its place and --privileged say.
func (v *vpnOptions) answerSetup(cmd *cobra.Command, client daemonClient, row decisionRow, privileged bool) error {
	if row.Interaction == nil {
		op, err := client.operation(cmd.Context(), row.Operation)
		if err != nil {
			return refusedAt(err)
		}
		return v.answerAsk(cmd, client, op, row.AnswerKey, codeSource{})
	}
	it := row.Interaction
	if it.Kind != contract.InteractionKindLocalAdminPassword {
		return clierror.New("SW_VPN_SETUP_INTERACTION", row.Operation+" asks for "+string(it.Kind)+", which sw vpn setup does not answer").
			WithOperation(row.Operation)
	}
	stderr := cmd.ErrOrStderr()
	_, _ = fmt.Fprintf(stderr, "somewhere: %s\n", it.Purpose)
	request := ""
	if it.Request != nil {
		request = *it.Request
	}
	switch {
	case request == "os-prompt":
		// swd shows the operating system's prompt itself.
		return nil
	case privileged:
		if err := v.runPrivileged(cmd, it.Subject); err != nil {
			return err
		}
	case it.Place == contract.InteractionPlaceOsPrompt && askAgain(cmd):
	default:
		return clierror.New("SW_VPN_SETUP_WAITING", row.Operation+" waits for "+row.AnswerKey+": "+it.Purpose).
			WithOperation(row.Operation).
			WithHint("Run sw vpn setup --privileged in a terminal, or answer it in the Somewhere app.")
	}
	return refusedAt(client.answer(cmd.Context(), row.Operation, row.AnswerKey, map[string]any{}))
}

// askAgain asks in the terminal whether to show the operating system's prompt again.
func askAgain(cmd *cobra.Command) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer func() { _ = tty.Close() }()
	if !term.IsTerminal(int(tty.Fd())) {
		return false
	}
	_, _ = fmt.Fprint(cmd.ErrOrStderr(), "sw: Show the administrator prompt again? [y/N] ")
	var line string
	_, _ = fmt.Fscanln(tty, &line)
	line = strings.TrimSpace(line)
	return strings.EqualFold(line, "y") || strings.EqualFold(line, "yes")
}

// runPrivileged runs, in this terminal, the sudo path of the setup step whose request
// subject names it, via sibling sw-machined.
func (v *vpnOptions) runPrivileged(cmd *cobra.Command, subject string) error {
	binary := "sw-machined"
	if exe, err := os.Executable(); err == nil {
		if sibling := filepath.Join(filepath.Dir(exe), "sw-machined"); fileExists(sibling) {
			binary = sibling
		}
	}
	var args []string
	if v.options != nil && v.options.configPath != "" {
		args = append(args, "--config", v.options.configPath)
	}
	args = append(args, "vpn", "setup-privileged", subject)
	_, err := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{
		Name: binary, Args: args,
		Stdin: os.Stdin, Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr(), Interactive: true,
	})
	return err
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// printSetup prints a settled vpn.setup.v1: the record under -o json or yaml, else each
// step, and its failure as forge reports it.
func printSetup(ctx context.Context, client daemonClient, cmd *cobra.Command, format output.Format, op contract.Operation) error {
	op, _, err := client.hydrateOutputPointer(ctx, op)
	if err != nil && op.State == contract.OperationStateSucceeded {
		return err
	}
	var result struct {
		Machine struct {
			Steps []struct {
				Step   string `json:"step"`
				Detail string `json:"detail"`
			} `json:"steps"`
		} `json:"machine"`
		Error *contract.ErrorDetail `json:"error"`
	}
	if op.Result != nil {
		data, err := json.Marshal(*op.Result)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &result); err != nil {
			return err
		}
	}
	if structured(format) {
		if err := output.Encode(cmd.OutOrStdout(), format, op); err != nil {
			return err
		}
	} else {
		for _, step := range result.Machine.Steps {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "✓ %s: %s\n", step.Step, step.Detail)
		}
	}
	switch {
	case op.State == contract.OperationStateSucceeded && !structured(format):
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "Ready. Connect with sw vpn connect.")
		return err
	case op.State == contract.OperationStateSucceeded:
		return nil
	case result.Error != nil:
		return (&daemonRefusal{operation: op.ID, detail: *result.Error}).asCLIError()
	}
	return clierror.New("SW_OPERATION_"+strings.ToUpper(string(op.State)), fmt.Sprintf("%s ended %s", op.ID, op.State)).
		WithOperation(op.ID)
}
