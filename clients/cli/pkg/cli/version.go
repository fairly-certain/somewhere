package cli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/spf13/cobra"
)

func newVersionCommand(options *globalOptions, info version.Info) *cobra.Command {
	return &cobra.Command{
		Use:         "version",
		Short:       "Show Somewhere build and runtime identity",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			switch options.format {
			case output.JSON, output.YAML:
				return output.Encode(cmd.OutOrStdout(), options.format, info)
			case output.Quiet:
				_, err := fmt.Fprintln(cmd.OutOrStdout(), info.Version)
				return err
			default:
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "sw %s (commit: %s, built: %s, %s/%s, %s)\n",
					info.Version, info.Commit, info.BuildDate, info.OS, info.Arch, info.GoVersion)
				return err
			}
		},
	}
}

func newCompletionCommand(root *cobra.Command) *cobra.Command {
	command := &cobra.Command{
		Use:         "completion <bash|zsh|fish>",
		Short:       "Generate shell completion",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			switch args[0] {
			case "bash":
				return root.GenBashCompletion(cmd.OutOrStdout())
			case "zsh":
				return root.GenZshCompletion(cmd.OutOrStdout())
			case "fish":
				return root.GenFishCompletion(cmd.OutOrStdout(), true)
			default:
				return clierror.New("SW_COMPLETION_SHELL_INVALID", fmt.Sprintf("unsupported shell %q; expected bash, zsh, or fish", args[0])).
					WithSuggestions("sw completion zsh")
			}
		},
	}
	return command
}
