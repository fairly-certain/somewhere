package cli

import (
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// parseStartupDiscoveryFlags mirrors Cobra's ExecuteC() -> root.Find(args) +
// target.ParseFlags(flagsAndArgs) without mutating root.
//
// It applies RewriteShorthand, resolves the target command with stripFlags and
// argsMinusFirstX (keeping prefix flags intact so e.g. `--context alpha --dir
// --context=beta up` parses `--dir` with `up`'s own LocalFlags), honours
// DisableFlagParsing and annotationNonInterspersed (e.g. `dev exec` positional
// tails), and delegates unmounted dynamic extension commands during pre-mount
// to the constant-propagation abstract domain in context_dynamic_nfa.go.
func parseStartupDiscoveryFlags(root *cobra.Command, rawArgs []string, preMount bool) (contextVal, configVal, dirVal string) {
	if root == nil || len(rawArgs) == 0 {
		return "", "", ""
	}
	rewritten := RewriteShorthand(rawArgs)
	target, flagsAndArgs, ancestors := cobraFindTarget(root, rewritten)
	if target.DisableFlagParsing {
		return "", "", ""
	}

	isCandidateDynamic := preMount &&
		(target == root || !target.Runnable()) &&
		hasUnmatchedSubcommandToken(flagsAndArgs, ancestors, target)
	if isCandidateDynamic {
		return parseCandidateDynamicFlags(flagsAndArgs, ancestors, target)
	}

	fs := pflag.NewFlagSet("startup-discovery", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.SetInterspersed(target.Annotations[annotationNonInterspersed] != "true")
	fs.ParseErrorsAllowlist.UnknownFlags = true
	cloneCommandFlags(fs, ancestors, target)
	_ = fs.Parse(flagsAndArgs)
	return changedFlagString(fs, "context"), changedFlagString(fs, "config"), changedFlagString(fs, "dir")
}

// cobraFindTarget mirrors Cobra's Command.Find (`command.go:674-779`) purely on
// scratch FlagSet clones without mutating root or any child command.
func cobraFindTarget(root *cobra.Command, args []string) (*cobra.Command, []string, []*cobra.Command) {
	ancestors := []*cobra.Command{root}
	c := root
	innerArgs := args
	for {
		if c.DisableFlagParsing {
			return c, innerArgs, ancestors
		}
		flags := pflag.NewFlagSet("cobra-find", pflag.ContinueOnError)
		flags.SetOutput(io.Discard)
		cloneCommandFlags(flags, ancestors, c)

		commands := stripDiscoveryFlags(innerArgs, flags)
		if len(commands) == 0 {
			return c, innerArgs, ancestors
		}
		child := findChildCommand(c, commands[0])
		if child == nil {
			return c, innerArgs, ancestors
		}
		innerArgs = argsMinusFirstX(innerArgs, commands[0], flags)
		c = child
		ancestors = append(ancestors, child)
	}
}

// stripDiscoveryFlags mirrors Cobra's stripFlags (`command.go:684-707`):
// unknown flags without `=` consume the following token because NoOptDefVal is empty.
func stripDiscoveryFlags(args []string, flags *pflag.FlagSet) []string {
	if len(args) == 0 {
		return args
	}
	var commands []string
	for len(args) > 0 {
		s := args[0]
		args = args[1:]
		switch {
		case s == "--":
			return commands
		case strings.HasPrefix(s, "--") && !strings.Contains(s, "=") && !flagHasNoOptDefVal(s[2:], flags):
			if len(args) == 0 {
				return commands
			}
			args = args[1:]
		case strings.HasPrefix(s, "-") && !strings.Contains(s, "=") && len(s) == 2 && !shortFlagHasNoOptDefVal(s[1:], flags):
			if len(args) == 0 {
				return commands
			}
			args = args[1:]
		case s != "" && !strings.HasPrefix(s, "-"):
			commands = append(commands, s)
		}
	}
	return commands
}

// argsMinusFirstX mirrors Cobra's argsMinusFirstX (`command.go:715-755`) without
// mutating the input slice's backing array.
func argsMinusFirstX(args []string, x string, flags *pflag.FlagSet) []string {
	for i := 0; i < len(args); i++ {
		s := args[i]
		switch {
		case s == "--":
			return args
		case strings.HasPrefix(s, "--") && !strings.Contains(s, "=") && !flagHasNoOptDefVal(s[2:], flags):
			i++
			continue
		case strings.HasPrefix(s, "-") && !strings.Contains(s, "=") && len(s) == 2 && !shortFlagHasNoOptDefVal(s[1:], flags):
			i++
			continue
		case s == x:
			out := make([]string, 0, len(args)-1)
			out = append(out, args[:i]...)
			out = append(out, args[i+1:]...)
			return out
		}
	}
	return args
}

func flagHasNoOptDefVal(name string, flags *pflag.FlagSet) bool {
	f := flags.Lookup(name)
	return f != nil && f.NoOptDefVal != ""
}

func shortFlagHasNoOptDefVal(name string, flags *pflag.FlagSet) bool {
	f := flags.ShorthandLookup(name)
	return f != nil && f.NoOptDefVal != ""
}

func hasUnmatchedSubcommandToken(args []string, ancestors []*cobra.Command, target *cobra.Command) bool {
	flags := pflag.NewFlagSet("subcommand-check", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cloneCommandFlags(flags, ancestors, target)
	return len(stripDiscoveryFlags(args, flags)) > 0
}

func cloneDynamicUniversalFlags(dst *pflag.FlagSet) {
	for _, name := range []string{"key", "input", "blueprint"} {
		if dst.Lookup(name) == nil {
			dst.String(name, "", "")
		}
	}
	if dst.Lookup("no-wait") == nil {
		dst.Bool("no-wait", false, "")
	}
}

func findChildCommand(parent *cobra.Command, name string) *cobra.Command {
	for _, child := range parent.Commands() {
		if child.Name() == name || slices.Contains(child.Aliases, name) {
			return child
		}
	}
	return nil
}

func cloneCommandFlags(dst *pflag.FlagSet, ancestors []*cobra.Command, leaf *cobra.Command) {
	for _, cmd := range ancestors {
		cmd.PersistentFlags().VisitAll(func(f *pflag.Flag) {
			cloneFlagInto(dst, f)
		})
	}
	if leaf != nil {
		leaf.LocalFlags().VisitAll(func(f *pflag.Flag) {
			cloneFlagInto(dst, f)
		})
	}
}

func cloneFlagInto(dst *pflag.FlagSet, f *pflag.Flag) {
	if dst.Lookup(f.Name) != nil {
		return
	}
	sh := f.Shorthand
	if sh != "" && dst.ShorthandLookup(sh) != nil {
		sh = ""
	}
	switch f.Value.Type() {
	case "bool":
		dst.BoolP(f.Name, sh, false, "")
	case "count":
		dst.CountP(f.Name, sh, "")
	case "stringSlice":
		dst.StringSliceP(f.Name, sh, nil, "")
	case "stringArray":
		dst.StringArrayP(f.Name, sh, nil, "")
	default:
		dst.StringP(f.Name, sh, "", "")
	}
	if added := dst.Lookup(f.Name); added != nil {
		added.NoOptDefVal = f.NoOptDefVal
	}
}

func changedFlagString(fs *pflag.FlagSet, name string) string {
	f := fs.Lookup(name)
	if f == nil || !f.Changed {
		return ""
	}
	return strings.TrimSpace(f.Value.String())
}
