package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/spf13/cobra"
)

// A person answers what forged asks through the CLI as the apps do (kernel.md, Decision;
// capabilities.md, "Interaction requests"): an answer is an Intent under the waiting
// Operation, keyed by the attempt it answers, posted to /v1/operations/{id}/intents. It is
// not a root Intent and is never persisted: an answer to a code request carries the code,
// which goes once to the daemon and is held nowhere else.

// answerCapability is the kernel's answer Intent.
const answerCapability = capability.KernelOperationAnswerV1

// decisionRow is what the CLI reads of a decisions View row.
type decisionRow struct {
	Operation   string                `json:"operation"`
	TreeRoot    string                `json:"tree_root"`
	Action      string                `json:"action"`
	Summary     string                `json:"summary"`
	AnswerKey   string                `json:"answer_key"`
	Interaction *contract.Interaction `json:"interaction"`
	Replies     []string              `json:"replies"`
	SavePattern *string               `json:"save_pattern"`
}

// askRow is the decisions View's row for attempt of the Operation id, and false when the
// View does not list it.
func (c daemonClient) askRow(ctx context.Context, id, attempt string) (decisionRow, bool) {
	read, err := c.view(ctx, "decisions")
	if err != nil {
		return decisionRow{}, false
	}
	for _, raw := range read.Rows {
		var row decisionRow
		if json.Unmarshal(raw, &row) == nil && row.Operation == id && row.AnswerKey == attempt {
			return row, true
		}
	}
	return decisionRow{}, false
}

// pendingAsk is the caller's oldest pending ask in the decisions View for capability, and
// false when there is none.
func (c daemonClient) pendingAsk(ctx context.Context, capability string) (decisionRow, bool, error) {
	read, err := c.view(ctx, "decisions")
	if err != nil {
		return decisionRow{}, false, err
	}
	for _, raw := range read.Rows {
		var row decisionRow
		if err := json.Unmarshal(raw, &row); err != nil {
			return decisionRow{}, false, err
		}
		if row.Action == capability {
			return row, true, nil
		}
	}
	return decisionRow{}, false, nil
}

// answer posts an answer Intent for attempt of the Operation id, with arguments: a code,
// a reply to an ask, or nothing.
func (c daemonClient) answer(ctx context.Context, id, attempt string, arguments map[string]any) error {
	schema, err := c.schemaIn(ctx, answerCapability)
	if err != nil {
		return err
	}
	authority, err := c.authority(ctx)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(arguments)
	if err != nil {
		return err
	}
	payload, err := kernel.DigestOf(json.RawMessage(raw))
	clear(raw)
	if err != nil {
		return err
	}
	body, err := json.Marshal(contract.Intent{
		ContractVersion: contract.ContractVersionV9, Key: attempt, Capability: answerCapability, Authority: authority,
		Schema: schema, Arguments: arguments, PayloadDigest: string(payload),
	})
	if err != nil {
		return err
	}
	defer clear(body)
	_, err = c.do(ctx, http.MethodPost, "/v1/operations/"+url.PathEscape(id)+"/intents", body, nil)
	return withRefusalOperation(err, id)
}

// waitEntry is what the CLI reads of a journal entry that may be a wait on a person.
type waitEntry struct {
	Kind     string `json:"kind"`
	Intent   string `json:"intent"`
	Subjects []struct {
		Subject string `json:"subject"`
	} `json:"subjects"`
	Interaction *contract.Interaction `json:"interaction"`
}

// asked is the attempt a wait entry asks a person to answer, and whether it asks: the
// interaction's attempt, or the attempt of a Decision's ask, whose wait has no
// interaction.
func (w waitEntry) asked() (string, bool) {
	if w.Kind != "admitted" || w.Intent != "wait" {
		return "", false
	}
	if w.Interaction != nil {
		return w.Interaction.Attempt, true
	}
	for _, s := range w.Subjects {
		if rest, ok := strings.CutPrefix(s.Subject, "attempt:"); ok {
			_, key, _ := strings.Cut(rest, "/")
			return key, true
		}
	}
	return "", false
}

// read decodes data as a wait entry and returns what it asks, if it asks anything; an
// entry it cannot decode asks nothing.
func (w *waitEntry) read(data json.RawMessage) (string, bool) {
	if json.Unmarshal(data, w) != nil {
		return "", false
	}
	return w.asked()
}

// errAsked stops a follow at a wait on a person.
var errAsked = errors.New("the Operation is waiting on a person")

// followAnswering follows the Operation until it settles, calling ask once for each
// attempt it waits on a person for, with the Operation record and the attempt's
// interaction, nil for a Decision's ask. ask answers it or returns an error that ends the
// follow, the Operation still waiting.
func (c daemonClient) followAnswering(ctx context.Context, id, authority string, ask func(op contract.Operation, attempt string, interaction *contract.Interaction) error) (contract.Operation, error) {
	return c.followAnsweringEntries(ctx, id, authority, nil, ask)
}

// followAnsweringEntries is followAnswering that also calls entry, when set, with each
// journal entry as it arrives, as follow does.
func (c daemonClient) followAnsweringEntries(ctx context.Context, id, authority string, entry func(kind string, data json.RawMessage) error, ask func(op contract.Operation, attempt string, interaction *contract.Interaction) error) (contract.Operation, error) {
	return c.followAnsweringScope(ctx, id, authority, entry, ask, false)
}

// followAnsweringPlan also surfaces pending asks on the plan's descendants. The parent's
// journal only streams entries for the parent itself.
func (c daemonClient) followAnsweringPlan(ctx context.Context, id, authority string, entry func(kind string, data json.RawMessage) error, ask func(op contract.Operation, attempt string, interaction *contract.Interaction) error) (contract.Operation, error) {
	return c.followAnsweringScope(ctx, id, authority, entry, ask, true)
}

// followWithApproval follows an Operation (and any child Operations it spawns) until it
// settles. When swd pauses on a Decision ask, it prompts interactively in the terminal
// when cmd is non-nil and interactive, or fails immediately with SW_APPROVAL_REQUIRED
// instead of hanging silently on an unanswered wait.
func followWithApproval(ctx context.Context, cmd *cobra.Command, client daemonClient, id, authority string, entry func(kind string, data json.RawMessage) error) (contract.Operation, error) {
	return client.followAnsweringPlan(ctx, id, authority, entry, func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
		if interaction != nil || cmd == nil {
			return errAskPending(waiting, attempt)
		}
		return askInTerminal(cmd, client, waiting, attempt)
	})
}

type waitingAttempt struct {
	operation string
	key       string
}

func (c daemonClient) followAnsweringScope(ctx context.Context, id, authority string, entry func(kind string, data json.RawMessage) error, ask func(op contract.Operation, attempt string, interaction *contract.Interaction) error, includeChildren bool) (contract.Operation, error) {
	handled := map[waitingAttempt]bool{}
	after := ""
	for {
		awaiting := waitingAttempt{operation: id}
		var interaction *contract.Interaction
		readEntry := func(kind string, data json.RawMessage) error {
			if entry != nil {
				if err := entry(kind, data); err != nil {
					return err
				}
			}
			var wait waitEntry
			if key, ok := wait.read(data); ok && !handled[waitingAttempt{id, key}] {
				awaiting.key, interaction = key, wait.Interaction
				return errAsked
			}
			return nil
		}
		var settled contract.Operation
		var err error
		if includeChildren {
			var child decisionRow
			settled, child, err = c.followWithChildAsk(ctx, id, authority, &after, handled, readEntry)
			if child.Operation != "" {
				awaiting = waitingAttempt{child.Operation, child.AnswerKey}
				interaction = child.Interaction
			}
		} else {
			settled, err = c.followFrom(ctx, id, authority, &after, readEntry)
		}
		if !errors.Is(err, errAsked) {
			return settled, err
		}
		handled[awaiting] = true
		op, err := c.operation(ctx, awaiting.operation)
		if err != nil {
			return contract.Operation{}, err
		}
		if op.ID == id && terminal(op.State) {
			return op, nil
		}
		if op.State != contract.OperationStateWaiting {
			continue
		}
		if err := ask(op, awaiting.key, interaction); err != nil {
			return op, err
		}
	}
}

// pendingRefusal reads the Operation and attempt a decision-pending refusal names.
func pendingRefusal(err error) (string, string, bool) {
	var refused *daemonRefusal
	if !errors.As(err, &refused) || refused.detail.Code != contract.ErrorCodeDecisionPending || refused.detail.Actions == nil {
		return "", "", false
	}
	for _, action := range *refused.detail.Actions {
		if action.Kind != contract.ErrorActionKindInteraction || action.Operation == nil || action.Arguments == nil {
			continue
		}
		if attempt, ok := (*action.Arguments)["attempt"].(string); ok {
			return *action.Operation, attempt, true
		}
	}
	return "", "", false
}

// errAskPending is an Operation waiting on a Decision's ask that this command cannot
// answer interactively (non-TTY stdin, --non-interactive, or SOMEWHERE_NON_INTERACTIVE=1).
func errAskPending(op contract.Operation, attempt string) error {
	decisionID := ""
	if op.Decisions != nil && len(*op.Decisions) > 0 {
		decisionID = (*op.Decisions)[len(*op.Decisions)-1]
	}
	onceCmd := fmt.Sprintf("sw operation answer %s --attempt %s --once", op.ID, attempt)
	alwaysCmd := fmt.Sprintf("sw operation answer %s --attempt %s --always", op.ID, attempt)
	msg := fmt.Sprintf("swd requires approval before running %s (op_id=%s, attempt=%s", op.Capability, op.ID, attempt)
	if decisionID != "" {
		msg += ", decision_id=" + decisionID
	}
	msg += ")"
	return clierror.New("SW_APPROVAL_REQUIRED", msg).
		WithOperation(op.ID).
		WithHint(fmt.Sprintf("Approve once with `%s`, or approve and save with `%s` (or allow %s in saved-approvals.yaml beside ~/.config/somewhere/config.toml).", onceCmd, alwaysCmd, op.Capability)).
		WithSuggestions(onceCmd, alwaysCmd)
}
