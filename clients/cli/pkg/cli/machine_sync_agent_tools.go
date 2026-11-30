package cli

import (
	"context"
	"errors"
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

func newMachineSyncAgentTools(options *globalOptions, daemon daemonPaths) *cobra.Command {
	all := false
	dryRun := false
	command := &cobra.Command{
		Use: "sync-agent-tools [name]", Short: "Install the pinned DevTools MCP and register all guest agent clients through swd", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			version := options.config.Guest().Environment()["SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION"]
			localHost := localHostName(options.config)
			return syncOneOrAll(all, args,
				func(name string) (cliAgentToolsSyncResult, error) {
					return daemonSyncAgentToolsOne(cmd.Context(), access, localHost, name, version, dryRun)
				},
				func() ([]cliAgentToolsSyncResult, error) {
					return daemonSyncAgentToolsAll(cmd.Context(), access, localHost, version, dryRun)
				},
				func(results []cliAgentToolsSyncResult) error {
					if structured(options.format) {
						return output.Encode(cmd.OutOrStdout(), options.format, results)
					}
					writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
					_, _ = fmt.Fprintln(writer, "MACHINE\tOUTCOME\tVERSION\tDETAIL")
					for _, result := range results {
						detail := "restart agent sessions to load tools"
						if result.DryRun {
							detail = "dry-run: no changes"
						}
						_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", result.Machine, result.Outcome, orDash(result.Version), skippedOr(result.Skipped, failedOr(result.Error, detail)))
					}
					return writer.Flush()
				})
		},
	}
	command.Flags().BoolVar(&all, "all", false, "Synchronize running machines on the selected provider; skip stopped machines and seed snapshots")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Validate the target and report the requested version without changing the guest")
	return command
}

func daemonSyncAgentToolsOne(ctx context.Context, access daemonAccess, localHost, target, mcpVersion string, dryRun bool) (cliAgentToolsSyncResult, error) {
	view, err := access.machines(ctx)
	if err != nil {
		return cliAgentToolsSyncResult{Machine: target, Version: mcpVersion, DryRun: dryRun, Outcome: syncOutcomeFailed, Error: err.Error()}, err
	}
	row, err := view.resolve(target, "", localHost)
	if err != nil {
		return cliAgentToolsSyncResult{Machine: target, Version: mcpVersion, DryRun: dryRun, Outcome: syncOutcomeFailed, Error: err.Error()}, err
	}
	return daemonSyncAgentToolsRow(ctx, access, localHost, row, mcpVersion, dryRun)
}

func daemonSyncAgentToolsAll(ctx context.Context, access daemonAccess, localHost, mcpVersion string, dryRun bool) ([]cliAgentToolsSyncResult, error) {
	view, err := access.machines(ctx)
	if err != nil {
		return nil, err
	}
	var results []cliAgentToolsSyncResult
	var failures []error
	for _, row := range view.rows {
		if replicated(row.Source) {
			continue
		}
		if row.Observed != "running" {
			results = append(results, cliAgentToolsSyncResult{
				Machine: row.Fleet.Name, DryRun: dryRun,
				Outcome: syncOutcomeSkipped, Skipped: row.Observed + "; sync after waking or rebuilding the seed",
			})
			continue
		}
		res, syncErr := daemonSyncAgentToolsRow(ctx, access, localHost, row, mcpVersion, dryRun)
		results = append(results, res)
		if syncErr != nil {
			failures = append(failures, fmt.Errorf("%s: %w", row.Fleet.Name, syncErr))
		}
	}
	if len(failures) > 0 {
		return results, clierror.New("SW_AGENT_TOOLS_SYNC_PARTIAL", "agent tools synchronization failed").WithCause(errors.Join(failures...))
	}
	return results, nil
}

func daemonSyncAgentToolsRow(ctx context.Context, access daemonAccess, localHost string, row viewMachine, mcpVersion string, dryRun bool) (cliAgentToolsSyncResult, error) {
	result := cliAgentToolsSyncResult{Machine: row.Fleet.Name, Version: mcpVersion, DryRun: dryRun}
	if mcpVersion == "" {
		err := clierror.New("SW_AGENT_TOOLS_VERSION_MISSING", "host configuration has no Chrome DevTools MCP pin")
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	if row.Observed != "running" {
		err := clierror.New("SW_MACHINE_NOT_RUNNING", fmt.Sprintf("machine %q must be running to synchronize agent tools", row.Fleet.Name))
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	if dryRun {
		result.Outcome = syncOutcomeSucceeded
		return result, nil
	}
	pyScript, err := assets.ProvisionBundle.ReadFile("provision/guest/sync-agent-tools.py")
	if err != nil {
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	wrapper := `set -euo pipefail; export PATH="$HOME/.local/share/mise/shims:$HOME/.local/bin:$PATH"; command -v mise >/dev/null || { echo 'Provision mise before syncing agent tools.' >&2; exit 1; }; exec mise -C "$HOME" exec -- python3 - "$1"`
	res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   row.Machine,
		Argv:      []string{"bash", "-lc", wrapper, "forge-sync-agent-tools", mcpVersion},
		Stdin:     string(pyScript),
		LocalHost: localHost,
	})
	if execErr != nil || res.Status != 0 {
		err := clierror.New("SW_AGENT_TOOLS_SYNC_FAILED", "agent tools synchronization failed in "+row.Fleet.Name).WithCause(execErr)
		result.Outcome, result.Error = syncOutcomeFailed, err.Error()
		return result, err
	}
	result.Outcome = syncOutcomeSucceeded
	return result, nil
}
