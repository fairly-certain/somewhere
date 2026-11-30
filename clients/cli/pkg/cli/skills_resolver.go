package cli

import (
	"fmt"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// LintSkills validates the skills and resolves every `forge ...` command they
// mention against this binary's host command tree. Tests and `forge skills lint`
// share it.
func LintSkills(set []skills.Skill) []skills.Problem {
	return append(skills.Validate(set), LintCommands(set)...)
}

// LintCommands resolves every `forge ...` command the skills' bodies mention against the
// host command tree and any extra command trees supplied by callers (such as tests that
// also check guest or host-runtime docs), without validating frontmatter.
func LintCommands(set []skills.Skill, extra ...skills.CommandResolver) []skills.Problem {
	host := CobraResolver(NewRootCommand(Dependencies{Role: role.Host}))
	return skills.LintCommands(set, func(args []string) error {
		err := host(args)
		if err != nil {
			for _, resolve := range extra {
				if resolve(args) == nil {
					return nil
				}
			}
		}
		return err
	})
}

// CobraResolver walks the command tree token by token, after the same ticket
// shorthand rewrite main applies (forge 8920 frontend dev): sub-command names
// and aliases descend, `--flag` tokens must exist on the reached command or be
// inherited (--help everywhere), and anything else is positional. Placeholders
// such as <name> or $SOMEWHERE_MACHINE are accepted wherever they appear. A summary
// token such as up|down|status under a command group must name only real
// sub-commands; on a leaf command (stack logs mis|fe) it is positional. A literal word
// that is not a sub-command of a command that has sub-commands is an error.
// A shell comment ends the command.
func CobraResolver(root *cobra.Command) skills.CommandResolver {
	return func(raw []string) error {
		args := RewriteShorthand(raw)
		current := root
		for index := 0; index < len(args); index++ {
			token := args[index]
			if token == "--" || strings.HasPrefix(token, "#") {
				return nil // a guest command or a shell comment follows
			}
			if token == "--help" || token == "-h" {
				continue
			}
			if token == "help" && current.HasSubCommands() {
				return nil // forge <group> help [command]
			}
			if strings.Contains(token, "|") && !strings.HasPrefix(token, "-") && current.HasSubCommands() {
				for _, alternative := range strings.Split(token, "|") {
					if findSubcommand(current, alternative) == nil {
						return fmt.Errorf("%q is not a sub-command of %q", alternative, current.CommandPath())
					}
				}
				return nil
			}
			if strings.HasPrefix(token, "-") && len(token) > 1 {
				name, _, hasValue := strings.Cut(strings.TrimLeft(token, "-"), "=")
				flag := lookupFlag(current, name, strings.HasPrefix(token, "--"))
				if flag == nil {
					return fmt.Errorf("unknown flag %s for %q", token, current.CommandPath())
				}
				if !hasValue && flag.Value.Type() != "bool" && index+1 < len(args) {
					index++ // consume the value
				}
				continue
			}
			if skills.IsPlaceholder(token) {
				continue
			}
			if next := findSubcommand(current, token); next != nil {
				current = next
				continue
			}
			if current.HasSubCommands() {
				if current.Annotations[helpGroupAnnotation] != "true" && (current.RunE != nil || current.Run != nil) && current.Args != nil {
					if current.Args(current, remainingPositionals(args[index:])) == nil {
						return nil
					}
				}
				return fmt.Errorf("%q is not a sub-command of %q", token, current.CommandPath())
			}
		}
		return nil
	}
}

func remainingPositionals(tokens []string) []string {
	var pos []string
	for _, token := range tokens {
		if token == "--" || strings.HasPrefix(token, "#") {
			break
		}
		if strings.HasPrefix(token, "-") && len(token) > 1 {
			continue
		}
		pos = append(pos, token)
	}
	return pos
}

func lookupFlag(command *cobra.Command, name string, long bool) *pflag.Flag {
	// Persistent flags join Flags() only when cobra parses, so a global flag
	// given before the sub-command (forge --backend apple machine ...) is found here.
	for _, set := range []*pflag.FlagSet{command.Flags(), command.PersistentFlags(), command.InheritedFlags()} {
		if long {
			if flag := set.Lookup(name); flag != nil {
				return flag
			}
		} else if flag := set.ShorthandLookup(name); flag != nil {
			return flag
		}
	}
	return nil
}

func findSubcommand(command *cobra.Command, name string) *cobra.Command {
	for _, child := range command.Commands() {
		if child.Name() == name || child.HasAlias(name) {
			return child
		}
	}
	return nil
}
