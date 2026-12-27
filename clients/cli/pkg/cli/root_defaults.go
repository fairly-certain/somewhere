package cli

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/spf13/cobra"
)

// localHostName is the label for this host: fleet.local_name, else the short hostname.
func localHostName(cfg config.Config) string {
	if name := strings.TrimSpace(cfg.Fleet.LocalName); name != "" {
		return name
	}
	name, err := os.Hostname()
	if err != nil || name == "" {
		return "local"
	}
	if index := strings.IndexByte(name, '.'); index > 0 {
		name = name[:index]
	}
	return name
}

// persistentPreRunWithMode parses the global output flag, then loads configuration unless
// the command opts out of configuration. It reuses the startup-resolved config when
// customLoadConfig is false and the explicit config path matches.
func persistentPreRunWithMode(options *globalOptions, deps Dependencies, customLoadConfig bool) func(*cobra.Command, []string) error {
	load := func(opts config.Options) (config.Config, error) {
		if !customLoadConfig && options != nil {
			options.contextMu.Lock()
			cached := options.startupResolvedSet && strings.TrimSpace(opts.ExplicitPath) == options.startupResolvedKey
			resolved := options.startupResolved
			resolvedErr := options.startupResolvedErr
			options.contextMu.Unlock()
			if cached {
				for _, skipped := range resolved.Unknown {
					_, _ = fmt.Fprintf(deps.ErrOut, "sw: %v\n", skipped.Err())
				}
				return resolved.Config, resolvedErr
			}
		}
		return deps.LoadConfig(opts)
	}
	return func(cmd *cobra.Command, _ []string) error {
		if options.quiet && !cmd.Flags().Changed("output") {
			options.output = string(output.Quiet)
		}
		format, err := output.Parse(options.output)
		if err != nil {
			return err
		}
		options.format = format
		options.commandPath = cmd.CommandPath()
		if err := requireStreaming(cmd, format); err != nil {
			return err
		}
		if options.verbose {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: command=%s output=%s\n", cmd.CommandPath(), format)
		}
		if cmd.Annotations[skipConfigAnnotation] == "true" {
			if cmd.Annotations[optionalConfigAnnotation] == "true" {
				if loaded, loadErr := load(config.Options{ExplicitPath: options.configPath, Guest: role.Current() == role.Guest}); loadErr == nil {
					options.config = loaded
					applyConfigToUpdater(deps.Updater, loaded)
					return nil
				}
			}
			return nil
		}
		loaded, err := load(config.Options{ExplicitPath: options.configPath, Guest: role.Current() == role.Guest})
		if err != nil {
			return err
		}
		options.config = loaded
		applyConfigToUpdater(deps.Updater, loaded)
		return nil
	}
}

func applyConfigToUpdater(service UpdateService, cfg config.Config) {
	mgr, ok := service.(*updater.Manager)
	if !ok || mgr == nil {
		return
	}
	if len(mgr.AllowDevSigners) == 0 && len(cfg.Updates.AllowDevSigners) > 0 {
		mgr.AllowDevSigners = slices.Clone(cfg.Updates.AllowDevSigners)
	}
}

// dashboardIntegrations fills the dashboard's network, browser and tailnet
// hooks with the real implementations where deps leaves them unset.
func dashboardIntegrations(deps Dependencies) dashboardDeps {
	integrations := dashboardDeps{listen: deps.DashboardListen, open: deps.DashboardOpen, tailnet: deps.TailnetListen}
	if integrations.listen == nil {
		integrations.listen = net.Listen
	}
	if integrations.open == nil {
		integrations.open = hostBrowserOpener(exec.LookPath)
	}
	return integrations
}
