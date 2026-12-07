package cli

import (
	"os"
	"sort"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

func newHostCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "host", Short: "Host setup, agent tools, resources and desktop integration", Args: cobra.NoArgs}
	command.AddCommand(newHostSetup(options, daemon), newDesktopCommand())
	command.AddCommand(newHostSyncAgentTools(options, runner.ExecRunner{}))
	command.AddCommand(newHostMirror(options, daemon))
	command.AddCommand(newHostArtifacts(options, daemon))
	command.AddCommand(newHostResources(options, daemon))
	command.AddCommand(newHostTailscaleReauth(options, daemon))
	return command
}

func newHostResources(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "resources",
		Short: "Read host memory pressure and provider resources from swd's hosts View",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			hostsRead, err := access.hostsView(cmd.Context())
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			report := capacity.Report{}
			if hostsRead != nil {
				bySource := map[string]dashboard.FleetHost{}
				if err := readHosts(*hostsRead, bySource); err != nil {
					return err
				}
				sources := make([]string, 0, len(bySource))
				for source := range bySource {
					if !replicated(source) {
						sources = append(sources, source)
					}
				}
				sort.Strings(sources)
				for _, source := range sources {
					if h := bySource[source]; h.Resources != nil {
						report = *h.Resources
						break
					}
				}
			}
			format := options.format
			if !structured(format) {
				format = output.JSON
			}
			return encodeOutput(cmd.OutOrStdout(), format, report)
		},
	}
}

func hostHome() (string, error) { return os.UserHomeDir() }
