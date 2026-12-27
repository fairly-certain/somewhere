package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// forge operation sends the kernel's Operation Intents that act on one Operation
// (fixtures decision 17) through forged, as the apps do: each is posted to
// /v1/operations/{id}/intents under a key derived from the Operation, so running the same
// command again names the same Intent. An Operation Intent is not a root Intent and is not
// persisted before it is sent; the kernel deduplicates it by its key.

func newOperationCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "operation", Short: "List swd Operations, or act on one: follow, answer its ask, cancel, steer, queue, undo, migrate or abandon it, or read its resume View and exports", Args: cobra.NoArgs}
	command.AddCommand(newOperationList(options, daemon), newOperationFollow(options, daemon), newOperationAnswer(options, daemon), newOperationCancel(options, daemon), newOperationSteer(options, daemon, kernel.CapabilitySteer), newOperationSteer(options, daemon, kernel.CapabilityQueue),
		newOperationUndo(options, daemon), newOperationMigrate(options, daemon), newOperationAbandon(options, daemon),
		newOperationResume(options, daemon), newOperationExport(daemon))
	return command
}

func newOperationFollow(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:         "follow <operation>",
		Aliases:     []string{"watch"},
		Short:       "Follow a running swd Operation until it settles",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{streamsAnnotation: "true"},
		Long: `Streams journal entries for an in-flight Operation until it settles, surfacing any approval asks
or interaction requests from the Operation or its descendants. Press Ctrl-C once to detach again, or twice within 2s to cancel.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := openOperationRecords(cmd, daemon)
			if err != nil {
				return err
			}
			ctx, id := cmd.Context(), args[0]
			op, err := access.client.operation(ctx, id)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if !terminal(op.State) {
				authority, authErr := access.client.authority(ctx)
				if authErr != nil {
					return printRefusal(cmd, options.format, refusedAt(authErr))
				}
				op, err = followWithTwoStageInterrupt(
					ctx,
					cmd,
					access.client,
					id,
					authority,
					streamEntries(cmd, options.format),
					func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
						if interaction == nil {
							return askInTerminal(cmd, access.client, waiting, attempt)
						}
						return answerInteractionInTerminal(cmd, access.client, waiting, attempt, interaction)
					},
				)
				if err != nil {
					return printRefusal(cmd, options.format, refusedAt(err))
				}
			}
			if options.format == output.JSONL {
				return nil
			}
			return renderOperation(cmd, options, op)
		},
	}
}

// newOperationResume prints the resume View of a composite Operation: what a fresh agent
// session reads instead of replaying the conversation.
func newOperationResume(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use: "resume <operation>", Short: "Print the resume View of a composite Operation, folded from its log", Args: cobra.ExactArgs(1),
		Long: `Reads GET /v1/views/resume?operation=<id> from swd: the objective from the root Intent, the completed
children with their result references, the active ones with their authorities and last cursors, the open
decisions and missing evidence, the evidence references, the pinned Generations, the capabilities agents
had loaded and the agents' notes, shown apart, within the 8 KiB agent budget. Recheck Decisions and mutable
Generations before acting on it: stored intent is not permission.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			var raw json.RawMessage
			if _, err := access.client.do(cmd.Context(), http.MethodGet, "/v1/views/resume?"+url.Values{"operation": {args[0]}}.Encode(), nil, &raw); err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			format := options.format
			if !structured(format) && format != output.JSONL {
				format = output.JSON
			}
			return encodeRaw(cmd.OutOrStdout(), format, raw)
		},
	}
}

// newOperationExport prints an Operation tree's journal as an agent trajectory or as
// OpenTelemetry spans.
func newOperationExport(daemon daemonPaths) *cobra.Command {
	var format string
	command := &cobra.Command{
		Use: "export <operation> --format atif|otlp-json", Short: "Export an Operation tree's journal as an ATIF trajectory or OTLP/JSON spans", Args: cobra.ExactArgs(1),
		Long: `Reads GET /v1/views/export?operation=<id>&format=<format> from swd and prints the document: an agent
trajectory in Harbor's ATIF shape (atif) or an OTLP/JSON ExportTraceServiceRequest (otlp-json), one span per
Operation and child with an event per journal entry. Both are folded from the journal alone, so the same tree
prints the same bytes every time; each adapter is pinned to the dated revision in the daemon View's protocol.
No credentials, codes or result bodies are exported.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			query := url.Values{"operation": {args[0]}, "format": {format}, "bytes": {"1048576"}}
			var view struct {
				Rows []struct {
					Document json.RawMessage `json:"document"`
				} `json:"rows"`
			}
			if _, err := access.client.do(cmd.Context(), http.MethodGet, "/v1/views/export?"+query.Encode(), nil, &view); err != nil {
				return refusedAt(err)
			}
			if len(view.Rows) != 1 {
				return clierror.New("SW_EXPORT_EMPTY", "swd returned no export of "+args[0])
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", view.Rows[0].Document)
			return err
		},
	}
	command.Flags().StringVar(&format, "format", kernel.FormatATIF, "atif or otlp-json")
	return command
}

// newOperationSteer is forge operation steer, or queue for kernel.operation.queue.v1: the
// argument members to replace in a running Operation, under a key derived from the
// Operation and the members, so the same command names the same Intent.
func newOperationSteer(options *globalOptions, daemon daemonPaths, capability string) *cobra.Command {
	verb, when := "steer", "at its next safe boundary, such as before its next stage"
	if capability == kernel.CapabilityQueue {
		verb, when = "queue", "once it is idle, between its stages"
	}
	return &cobra.Command{
		Use: verb + " <operation> <arguments-json>", Short: "Change a running Operation's steerable arguments " + when, Args: cobra.ExactArgs(2),
		Long: `Sends ` + capability + ` to a running Operation with the argument members to replace, as a JSON object such as
'{"offline": true}'; a null member removes one. The Operation's capability decides by its when_busy: steer takes a steer
and a queue, queue takes only a queue, and reject or none refuses both with when-busy-rejected. Only the members it
declares steerable may change. The journal records the ` + verb + ` when it is admitted and again when the worker applies
it, ` + when + `; no steer or queue enters a step already running. Prints the Operation.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			var members map[string]any
			if err := json.Unmarshal([]byte(args[1]), &members); err != nil || len(members) == 0 {
				return clierror.New("SW_INTENT_ARGUMENTS", "the arguments are a JSON object of the members to change, such as '{\"offline\": true}'")
			}
			arguments := map[string]any{"arguments": members}
			digest, err := kernel.DigestOf(arguments)
			if err != nil {
				return err
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			key := fmt.Sprintf("%s-%s-%s", verb, id, shortDigest(string(digest)))
			op, err := access.client.operationIntent(cmd.Context(), id, capability, key, arguments)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s of %s admitted as %s\n", capitalised(verb), id, key)
			return renderOperation(cmd, options, op)
		},
	}
}

// capitalised is word with its first letter in upper case.
func capitalised(word string) string { return strings.ToUpper(word[:1]) + word[1:] }

func newOperationMigrate(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var to string
	command := &cobra.Command{
		Use: "migrate <operation> --to <generation>", Annotations: map[string]string{streamsAnnotation: "true"}, Short: "Move an Operation in flight to the current Generation through its checked-in migration step", Args: cobra.ExactArgs(1),
		Long: `Sends kernel.operation.migrate.v1 to an Operation the generations View lists. --to names the registry Generation
it moves to, which must be the daemon's current one, or current. The capability's checked-in migration step from the
input schema the Operation pinned rewrites its arguments, the journal records the step and the new tuple, and the
Operation resumes on it. Without a step the migrate is refused; abandon the Operation instead.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			ctx, id := cmd.Context(), args[0]
			registry, err := access.client.targetRegistry(ctx, to)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			op, err := access.client.operationIntent(ctx, id, kernel.CapabilityMigrate, fmt.Sprintf("migrate-%s-%d", id, registry),
				map[string]any{"to": map[string]any{"registry": registry}})
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Migrated %s to registry Generation %d\n", id, registry)
			return renderOperation(cmd, options, op)
		},
	}
	command.Flags().StringVar(&to, "to", "", "The registry Generation to move to: the daemon's current one, or current (required)")
	_ = command.MarkFlagRequired("to")
	return command
}

// pendingFor is the decisions View's row for the Operation id, and false when it waits on
// no ask or interaction.
func (c daemonClient) pendingFor(ctx context.Context, id string) (decisionRow, bool, error) {
	read, err := c.view(ctx, "decisions")
	if err != nil {
		return decisionRow{}, false, err
	}
	for _, raw := range read.Rows {
		var row decisionRow
		if json.Unmarshal(raw, &row) == nil && row.Operation == id {
			return row, true, nil
		}
	}
	return decisionRow{}, false, nil
}

func newOperationAnswer(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var once, always, reject, wait bool
	var attempt string
	command := &cobra.Command{
		Use:         "answer <operation> --once|--always|--reject",
		Annotations: map[string]string{streamsAnnotation: "true"},
		Short:       "Answer the ask an Operation waits on in the decisions queue: allow it once, allow it always, or reject it",
		Args:        cobra.ExactArgs(1),
		Long: `Sends kernel.operation.answer.v1 to an Operation waiting on a Decision's ask, keyed by the attempt it answers,
which by default is the open attempt its row in the decisions View names. --once allows this Intent, --always allows it
and saves the approval the ask offers in the daemon's saved approvals, so the next identical Intent runs without asking,
also after a restart, and --reject fails it. Only the person the ask is addressed to may answer it. An answer to an
interaction's code request is not sent from here: the code would stay in the shell's history. --wait follows the
Operation (and any descendant asks) until it settles, and with -o jsonl prints its journal entries as they arrive.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			reply := ""
			for _, choice := range []struct {
				set  bool
				name string
			}{{once, "once"}, {always, "always"}, {reject, "reject"}} {
				if !choice.set {
					continue
				}
				if reply != "" {
					return clierror.New("SW_INTENT_ARGUMENTS", "give one of --once, --always and --reject")
				}
				reply = choice.name
			}
			if reply == "" {
				return clierror.New("SW_INTENT_ARGUMENTS", "give one of --once, --always and --reject")
			}
			access, err := openOperationRecords(cmd, daemon)
			if err != nil {
				return err
			}
			ctx, id := cmd.Context(), args[0]
			row, found, err := access.client.pendingFor(ctx, id)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if attempt == "" {
				if !found {
					return clierror.New("SW_DECISION_NONE", id+" waits on no ask in the decisions queue")
				}
				attempt = row.AnswerKey
			}
			op, err := access.client.operationIntent(ctx, id, kernel.CapabilityAnswer, attempt, map[string]any{"reply": reply})
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Answer %s to %s of %s admitted; it is %s\n", reply, attempt, id, op.State)
			if reply == "always" && found && row.SavePattern != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Saving the approval %s\n", *row.SavePattern)
			}
			if wait && !terminal(op.State) {
				authority, authErr := access.client.authority(ctx)
				if authErr != nil {
					return printRefusal(cmd, options.format, refusedAt(authErr))
				}
				op, err = followWithTwoStageInterrupt(
					ctx,
					cmd,
					access.client,
					id,
					authority,
					streamEntries(cmd, options.format),
					func(waiting contract.Operation, nextAttempt string, interaction *contract.Interaction) error {
						if interaction == nil {
							return askInTerminal(cmd, access.client, waiting, nextAttempt)
						}
						return answerInteractionInTerminal(cmd, access.client, waiting, nextAttempt, interaction)
					},
				)
				if err != nil {
					return printRefusal(cmd, options.format, refusedAt(err))
				}
				if options.format == output.JSONL {
					return nil
				}
			}
			if reply == "reject" {
				return renderOperationRecord(cmd, options, op)
			}
			return renderOperation(cmd, options, op)
		},
	}
	command.Flags().BoolVar(&once, "once", false, "Allow this Intent once")
	command.Flags().BoolVar(&always, "always", false, "Allow it and save the approval the ask offers")
	command.Flags().BoolVar(&reject, "reject", false, "Refuse it: the Operation fails")
	command.Flags().StringVar(&attempt, "attempt", "", "The attempt to answer, such as attempt-2; by default the open one the decisions View names")
	command.Flags().BoolVar(&wait, "wait", false, "Follow the Operation (and any descendant asks) until it settles")
	return command
}

func newOperationCancel(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var wait bool
	command := &cobra.Command{
		Use: "cancel <operation>", Annotations: map[string]string{streamsAnnotation: "true"}, Short: "Ask an Operation in flight to stop, such as one that waits on an ask or a time", Args: cobra.ExactArgs(1),
		Long: `Sends kernel.operation.cancel.v1 to an Operation in flight under the key cancel-<operation>, so running the command
again names the same Intent. Its principal, or the person its delegation acts for, may cancel it. A waiting Operation
stops at once; a running one stops at its next safe point, after any non-interruptible phase, and its owned children
are cancelled first. An Operation another daemon owns, such as a wake carried there, is cancelled through this daemon,
which relays the cancel to its authority. Prints the Operation; --wait follows it until it settles, and with -o jsonl
prints its journal entries as they arrive.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := openOperationRecords(cmd, daemon)
			if err != nil {
				return err
			}
			ctx, id := cmd.Context(), args[0]
			key := "cancel-" + id
			op, err := access.client.operationIntent(ctx, id, kernel.CapabilityCancel, key, map[string]any{})
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Cancel of %s admitted as %s; it is %s\n", id, key, op.State)
			if !wait || terminal(op.State) {
				return renderOperationRecord(cmd, options, op)
			}
			authority, err := access.client.authority(ctx)
			if err == nil {
				op, err = followWithApproval(ctx, cmd, access.client, id, authority, streamEntries(cmd, options.format))
			}
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if options.format == output.JSONL {
				return nil
			}
			return renderOperationRecord(cmd, options, op)
		},
	}
	command.Flags().BoolVar(&wait, "wait", false, "Follow the Operation until it settles")
	return command
}

func newOperationAbandon(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var consequence string
	command := &cobra.Command{
		Use: "abandon <operation> --consequence <text>", Short: "Fail an Operation in flight, recording what is left behind", Args: cobra.ExactArgs(1),
		Long: `Sends kernel.operation.abandon.v1 to an Operation in flight, such as one the generations View lists whose code is
gone. Its children are cancelled first, it ends failed with the consequence as its error, and its Leases are released.
The consequence says what remains for a person to deal with. Prints the Operation once it has settled, so its
state is the one the abandon left.`,
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := openOperationRecords(cmd, daemon)
			if err != nil {
				return err
			}
			ctx, id := cmd.Context(), args[0]
			op, err := access.client.operationIntent(ctx, id, kernel.CapabilityAbandon, "abandon-"+id, map[string]any{"consequence": consequence})
			if err == nil && !terminal(op.State) {
				var authority string
				if authority, err = access.client.authority(ctx); err == nil {
					op, err = followWithApproval(ctx, cmd, access.client, id, authority, nil)
				}
			}
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			return renderOperationRecord(cmd, options, op)
		},
	}
	command.Flags().StringVar(&consequence, "consequence", "", "What abandoning it leaves behind (required)")
	_ = command.MarkFlagRequired("consequence")
	return command
}

// generationsView is what the CLI reads of the generations View.
type generationsView struct {
	Current struct {
		Registry int64 `json:"registry"`
	} `json:"current"`
	Rows []struct {
		Capability string  `json:"capability"`
		SchemaIn   *string `json:"schema_in"`
		Pinned     struct {
			Registry *int64 `json:"registry"`
		} `json:"pinned"`
		Operations []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"operations"`
		Migration *struct {
			Step      string `json:"step"`
			Available bool   `json:"available"`
		} `json:"migration"`
		HandlerRetained bool `json:"handler_retained"`
	} `json:"rows"`
}

// generations reads the generations View as raw JSON and as the CLI reads it.
func (c daemonClient) generations(ctx context.Context) (json.RawMessage, generationsView, error) {
	var raw json.RawMessage
	var view generationsView
	if _, err := c.do(ctx, http.MethodGet, "/v1/views/generations", nil, &raw); err != nil {
		return nil, view, err
	}
	return raw, view, json.Unmarshal(raw, &view)
}

// targetRegistry is the registry Generation --to names: a number, or current, the
// daemon's current one from the generations View.
func (c daemonClient) targetRegistry(ctx context.Context, to string) (int64, error) {
	if to != "current" {
		n, err := strconv.ParseInt(to, 10, 64)
		if err != nil || n < 0 {
			return 0, clierror.New("SW_INTENT_ARGUMENTS", "--to takes a registry Generation number or current, not "+strconv.Quote(to))
		}
		return n, nil
	}
	_, view, err := c.generations(ctx)
	return view.Current.Registry, err
}

func newGenerationsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use: "generations", Short: "List the Operations in flight by the Generation tuple they pinned", Args: cobra.NoArgs,
		Annotations: map[string]string{streamsAnnotation: "true"},
		Long: `Reads swd's generations View: the Operations in flight you may act on (all of them for the daemon), grouped by
capability and pinned tuple, with the current tuple first. Each row says whether this build's handler reads the input
schema it pinned and whether a checked-in migration step reaches the current one. sw operation migrate and abandon act
on them; a build that lacks a handler or a step for a listed row is refused by sw daemon install.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			raw, view, err := access.client.generations(cmd.Context())
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if document := options.format; structured(document) || document == output.JSONL {
				return encodeRaw(cmd.OutOrStdout(), document, raw)
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "current registry Generation %d\n", view.Current.Registry)
			writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "CAPABILITY\tREGISTRY\tSCHEMA\tHANDLER\tMIGRATION\tOPERATIONS")
			for _, row := range view.Rows {
				registry, schema, migration := "-", "-", "current"
				if row.Pinned.Registry != nil {
					registry = strconv.FormatInt(*row.Pinned.Registry, 10)
				}
				if row.SchemaIn != nil {
					schema = shortDigest(*row.SchemaIn)
				}
				if row.Migration != nil {
					migration = "none: " + row.Migration.Step
					if row.Migration.Available {
						migration = row.Migration.Step
					}
				}
				handler := "retained"
				if !row.HandlerRetained {
					handler = "missing"
				}
				var ops []string
				for _, op := range row.Operations {
					ops = append(ops, op.ID+" "+op.State)
				}
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\n", row.Capability, registry, schema, handler, migration, strings.Join(ops, ", "))
			}
			return writer.Flush()
		},
	}
}

// shortDigest is a digest's first twelve hex characters, for a table.
func shortDigest(digest string) string {
	hex := strings.TrimPrefix(digest, "sha256:")
	return hex[:min(len(hex), 12)]
}

func newOperationUndo(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var wait bool
	command := &cobra.Command{
		Use: "undo <operation>", Short: "Reverse a settled Operation through the compensation its capability declares", Args: cobra.ExactArgs(1),
		Long: `Sends kernel.operation.undo.v1 to a settled Operation. A capability that declares compensates, such as
machine.create.v1 with machine.delete.v1, is reversed by a new Operation of that capability under the same parent,
with a Decision of its own: the delete's policy applies, so it may ask first. The original records it as its
compensation. An Operation whose capability declares nothing that reverses it is refused no-compensation, naming the
effect that remains. Prints the reverse Operation; --wait follows it until it settles, and with -o jsonl prints its
journal entries as they arrive. Under -o json, yaml or jsonl a refusal prints the contract's error document.`,
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := openOperationRecords(cmd, daemon)
			if err != nil {
				return err
			}
			ctx, id := cmd.Context(), args[0]
			op, err := access.client.operationIntent(ctx, id, kernel.CapabilityUndo, "undo-"+id, map[string]any{"operation": id})
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Undo of %s: %s %s is %s\n", id, op.Capability, op.ID, op.State)
			if !wait {
				return renderOperation(cmd, options, op)
			}
			authority, err := access.client.authority(ctx)
			if err == nil {
				op, err = followWithApproval(ctx, cmd, access.client, op.ID, authority, streamEntries(cmd, options.format))
			}
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if options.format == output.JSONL {
				return nil
			}
			return renderOperation(cmd, options, op)
		},
	}
	command.Flags().BoolVar(&wait, "wait", false, "Follow the reverse Operation until it settles")
	return command
}

// operationIntent posts an Operation Intent for capability to the Operation id under key,
// with arguments, and returns the Operation the daemon answers with.
func (c daemonClient) operationIntent(ctx context.Context, id, capability, key string, arguments map[string]any) (contract.Operation, error) {
	c = c.withWriteIntent()
	if !intentKeyPattern.MatchString(key) {
		return contract.Operation{}, clierror.New("SW_INTENT_KEY", fmt.Sprintf("%q makes no Intent key", key))
	}
	schema, err := c.schemaIn(ctx, capability)
	if err != nil {
		return contract.Operation{}, err
	}
	authority, err := c.authority(ctx)
	if err != nil {
		return contract.Operation{}, err
	}
	payload, err := kernel.DigestOf(arguments)
	if err != nil {
		return contract.Operation{}, err
	}
	body, err := json.Marshal(contract.Intent{
		ContractVersion: contract.ContractVersionV9, Key: key, Capability: capability, Authority: authority,
		Schema: schema, Arguments: arguments, PayloadDigest: string(payload),
	})
	if err != nil {
		return contract.Operation{}, err
	}
	var op contract.Operation
	_, err = c.do(ctx, http.MethodPost, "/v1/operations/"+url.PathEscape(id)+"/intents", body, &op)
	return op, withRefusalOperation(err, id)
}

// openOperationRecords opens the daemon for a command that renders an Operation's own
// record: its follows keep the settled Result as the journal holds it, so a spilled output
// stays the evidence pointer `sw operation show` prints rather than its whole document.
func openOperationRecords(cmd *cobra.Command, daemon daemonPaths) (daemonAccess, error) {
	access, err := daemon.open(cmd)
	if err != nil {
		return daemonAccess{}, err
	}
	access.client = access.client.withRawResults()
	return access, nil
}

// renderOperationRecord prints an Operation without translating a failed/cancelled state
// into a non-zero exit (used by cancel/abandon/reject where that state is the intended outcome).
func renderOperationRecord(cmd *cobra.Command, options *globalOptions, op contract.Operation) error {
	if options.format == output.Quiet {
		return nil
	}
	if encodedData(options.format) || options.format == output.JSONL {
		return encodeOutput(cmd.OutOrStdout(), jsonForStream(options.format), op)
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", op.ID, op.Capability, op.State)
	return err
}

// renderOperation prints an Operation and returns a non-zero error whenever the Operation
// settled in a failed, faulted, or outcome_unknown state so callers like `sw open --forward`
// or `sw machine forward` never exit 0 on a failed Operation.
func renderOperation(cmd *cobra.Command, options *globalOptions, op contract.Operation) error {
	if err := renderOperationRecord(cmd, options, op); err != nil {
		return err
	}
	switch op.State {
	case contract.OperationStateFailed, contract.OperationStateFaulted, contract.OperationStateOutcomeUnknown:
		return operationFailureError(op)
	case contract.OperationStateAccepted, contract.OperationStateRunning, contract.OperationStateWaiting,
		contract.OperationStateCompleting, contract.OperationStateSucceeded, contract.OperationStateCancelled:
	}
	return nil
}

// printRefusal prints err as the contract's error document on stdout when the output is
// JSON, YAML, or JSONL (never under -q / --output quiet), so a caller reading -o json
// gets JSON either way while quiet mode leaks 0 bytes to stdout. It returns err, so the
// exit status still says the command failed.
func printRefusal(cmd *cobra.Command, format output.Format, err error) error {
	if err != nil && (encodedData(format) || format == output.JSONL) {
		_ = encodeOutput(cmd.OutOrStdout(), jsonForStream(format), structuredErrorWithFallback(cmd, err))
	}
	return err
}

// encodeRaw prints a document the daemon returned in format: as JSON or YAML, or as one
// line for -o jsonl.
func encodeRaw(out io.Writer, format output.Format, raw json.RawMessage) error {
	var document any
	if err := json.Unmarshal(raw, &document); err != nil {
		return err
	}
	return encodeOutput(out, jsonForStream(format), document)
}

// streamEntries prints each journal entry as it arrives under -o jsonl, and nothing
// otherwise.
func streamEntries(cmd *cobra.Command, format output.Format) func(string, json.RawMessage) error {
	if format != output.JSONL {
		return nil
	}
	return func(_ string, data json.RawMessage) error {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\n", data)
		return err
	}
}
