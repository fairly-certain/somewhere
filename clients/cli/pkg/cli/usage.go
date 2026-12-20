package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
)

type trackingWriter struct {
	w       io.Writer
	written int
}

func (t *trackingWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	t.written += n
	return n, err
}

func parseRequestedOutputFormat(args []string) (output.Format, bool) {
	flags := pflag.NewFlagSet("error output", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.ParseErrorsAllowlist.UnknownFlags = true
	format := flags.StringP("output", "o", "", "")
	quiet := flags.BoolP("quiet", "q", false, "")
	if flags.Parse(args) != nil {
		return "", false
	}
	if *quiet && !flags.Changed("output") {
		return output.Quiet, true
	}
	if !flags.Changed("output") {
		return output.Table, false
	}
	parsed, err := output.Parse(*format)
	if err != nil {
		return "", false
	}
	return parsed, true
}

func requestedStructuredFormat(root *cobra.Command, args []string) (output.Format, bool) {
	if root != nil {
		pf := root.PersistentFlags()
		if pf.Changed("output") {
			if raw, err := pf.GetString("output"); err == nil {
				if parsed, parseErr := output.Parse(raw); parseErr == nil {
					return parsed, encodedData(parsed) || parsed == output.JSONL
				}
			}
			return "", false
		}
		if q, err := pf.GetBool("quiet"); err == nil && q {
			return output.Quiet, false
		}
	}
	parsed, ok := parseRequestedOutputFormat(args)
	if !ok {
		return "", false
	}
	return parsed, encodedData(parsed) || parsed == output.JSONL
}

// ExecuteContext runs a CLI invocation and guarantees a structured error envelope on
// stdout when JSON, YAML, or JSONL output was requested and the command failed without
// already writing structured output.
func ExecuteContext(ctx context.Context, root *cobra.Command, args []string) error {
	root.SetArgs(args)
	origOut := root.OutOrStdout()
	tracker := &trackingWriter{w: origOut}
	root.SetOut(tracker)
	defer root.SetOut(origOut)

	err := root.ExecuteContext(ctx)
	if err != nil && !clierror.IsQuiet(err) && tracker.written == 0 {
		if format, ok := requestedStructuredFormat(root, args); ok {
			_ = printRefusal(root, format, err)
		}
	}
	return err
}

// installUsageErrors turns cobra's bare usage failures into actionable errors.
//
// Without it a mistyped subcommand under a command group printed the group's
// help and exited 0, and wrong argument counts or unknown flags printed one
// line with no usage. Cobra's original wording is kept as the message: the
// fleet probe recognises an older remote Forge by "unknown command" and
// "unknown flag" in its stderr.
const helpGroupAnnotation = "forge.help_group"

func installUsageErrors(root *cobra.Command) {
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		if errors.Is(err, pflag.ErrHelp) {
			return err
		}
		return usageError(cmd, err)
	})
	walkCommands(root, func(cmd *cobra.Command) {
		if cmd.HasSubCommands() && (!cmd.Runnable() || cmd == root) {
			if cmd.Annotations == nil {
				cmd.Annotations = map[string]string{}
			}
			cmd.Annotations[helpGroupAnnotation] = "true"
			cmd.Args = cobra.ArbitraryArgs
			cmd.RunE = func(cmd *cobra.Command, args []string) error {
				if len(args) == 0 {
					if isQuietCmd(cmd) {
						return nil
					}
					return cmd.Help()
				}
				if args[0] == "help" {
					// forge qa help [command] reads like forge help qa [command].
					target := cmd
					if len(args) > 1 {
						if found, _, err := cmd.Find(args[1:]); err == nil && found != cmd {
							target = found
						}
					}
					return target.Help()
				}
				return unknownCommandError(cmd, args[0])
			}
			return
		}
		if validate := cmd.Args; validate != nil {
			cmd.Args = func(cmd *cobra.Command, args []string) error {
				if err := validate(cmd, args); err != nil {
					return usageError(cmd, err)
				}
				return nil
			}
		}
	})
}

func walkCommands(cmd *cobra.Command, visit func(*cobra.Command)) {
	visit(cmd)
	for _, child := range cmd.Commands() {
		walkCommands(child, visit)
	}
}

func usageError(cmd *cobra.Command, err error) error {
	var existing *clierror.Error
	if errors.As(err, &existing) {
		return err
	}
	hint := "expected " + cmd.UseLine()
	if next := nextForFlag(cmd, err.Error()); next != "" {
		hint += ". " + next
	}
	return clierror.New("SW_USAGE", err.Error()).
		WithHint(hint).
		WithSuggestions(cmd.CommandPath() + " --help")
}

// delegatedReads are the sw mcp reads that answer what a command answers, for an agent
// run that can reach swd only through sw mcp: the 2026-11-08 baselines sent
// --delegation to these commands, which take none (notes/2026-11-08-next-action-audit.md).
var delegatedReads = map[string]string{
	"fleet":            "sw mcp read machines",
	"machine list":     "sw mcp read machines",
	"generations":      "sw mcp read generations",
	"daemon status":    "sw mcp read daemon",
	"doctor":           "sw mcp read readiness",
	"readiness":        "sw mcp read readiness --arg subject=<vpn|daemon|aws|machine:<provider>/<name>>",
	"operation resume": "sw mcp read resume --arg operation=<op_ID>",
	"operation export": "sw mcp read export --arg operation=<op_ID> --arg format=atif",
	"pipelines":        "sw mcp read pipelines",
	"aws session":      "sw mcp read aws",
	"accounts":         "sw mcp read accounts",
	"vpn status":       "sw mcp read vpn",
	"logs":             `sw mcp call facts.observe.v1 '{"machine":"<provider>/<name>"}'`,
}

// relativeCommandPath strips the root binary name (sw, somewhere) and optional
// "admin" plumbing prefix so flag hints match across every entrypoint.
func relativeCommandPath(cmd *cobra.Command) string {
	path := cmd.CommandPath()
	if _, rest, ok := strings.Cut(path, " "); ok {
		path = rest
	} else {
		return ""
	}
	return strings.TrimPrefix(path, "admin ")
}

// nextForFlag is what to run instead when a flag a command does not take is one an agent
// meant for another: --delegation outside sw mcp, an Operation named as a flag to
// sw mcp call, or a continuation named as a flag to a read.
func nextForFlag(cmd *cobra.Command, message string) string {
	rel := relativeCommandPath(cmd)
	switch {
	case strings.Contains(message, "unknown flag: --delegation"):
		read := delegatedReads[rel]
		for prefix := rel; read == "" && strings.Contains(prefix, " "); {
			prefix = prefix[:strings.LastIndex(prefix, " ")]
			read = delegatedReads[prefix]
		}
		if read == "" {
			read = "sw mcp read registry, which lists the capabilities, and sw mcp call <capability>"
		}
		return "Only sw mcp serve, call, read and evidence act for an agent run: run " + read + " with the same --delegation"
	case rel == "mcp call" && strings.Contains(message, "unknown flag: --operation"):
		return `The Operation is an argument: sw mcp call kernel.operation.note.v1 '{"operation":"op_…","revision":0,"text":"…"}'`
	case strings.HasPrefix(rel, "mcp") && (strings.Contains(message, "unknown flag: --continuation") || strings.Contains(message, "unknown flag: --offset")):
		if rel == "mcp evidence" {
			return "Read on with --cursor <continuation>, the omissions' continuation of the page before"
		}
		return "Read on with --arg cursor=<continuation>, the omissions' continuation of the page before"
	}
	return ""
}

func unknownCommandError(cmd *cobra.Command, name string) error {
	// Cobra applies its distance default only on its own error path. Scaling it to
	// the typed length keeps a two-letter typo from suggesting every short command;
	// prefix matches are suggested regardless.
	cmd.SuggestionsMinimumDistance = min(2, len(name)/2)
	var suggestions []string
	for _, suggestion := range cmd.SuggestionsFor(name) {
		suggestions = append(suggestions, cmd.CommandPath()+" "+suggestion)
	}
	// A command one level up the tree, as forge machine exec for forge exec.
	if root := cmd.Root(); root != cmd {
		if found, _, err := root.Find([]string{name}); err == nil && found != root && found.Name() == name {
			suggestions = append(suggestions, found.CommandPath())
		}
	}
	return clierror.New("SW_UNKNOWN_COMMAND", fmt.Sprintf("unknown command %q for %q", name, cmd.CommandPath())).
		WithSuggestions(append(suggestions, cmd.CommandPath()+" --help")...)
}

func isQuietCmd(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	if q, err := cmd.Flags().GetBool("quiet"); err == nil && q {
		return true
	}
	if outFlag, err := cmd.Flags().GetString("output"); err == nil {
		if parsed, parseErr := output.Parse(outFlag); parseErr == nil && parsed == output.Quiet {
			return true
		}
	}
	return false
}
