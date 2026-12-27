package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/internal/reference"
	"github.com/fairly-certain/somewhere/clients/cli/internal/tui/repositorypicker"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// MachineService supplies local SSH client configuration for tests; all live machine
// operations go through forged.
type MachineService interface {
	SSHConfig(bool) (cliSSHConfigResult, error)
}

type RepositoryPicker func(context.Context, repositorypicker.RunOptions) (repositorypicker.Result, error)

func newMachineCommand(options *globalOptions, service MachineService, picker RepositoryPicker, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "machine", Short: "Manage isolated development machines", Args: cobra.NoArgs}
	command.AddCommand(newMachineList(options, daemon), newMachineShow(options, daemon), newMachineInspect(options, daemon), newMachineCreate(options, daemon),
		newMachineProvision(options, daemon), newMachineRefresh(options, daemon), newMachineDestroy(options, daemon))
	command.AddCommand(newMachineRevert(options, daemon), newMachineFork(options, daemon), newMachineCheckpoint(options, daemon))
	command.AddCommand(newMachineDetail(options, daemon), newMachineComponent(options, daemon), newMachineWorkspace(options, daemon))
	command.AddCommand(newMachineFacts(options, daemon), newMachineDiagnose(options, daemon))
	command.AddCommand(newMachineTitle(options, daemon))
	command.AddCommand(newMachineSyncCLI(options, daemon))
	command.AddCommand(newMachineSyncDocs(options, daemon))
	command.AddCommand(newMachineSyncAgentTools(options, daemon))
	command.AddCommand(newMachineSyncRepo(options, daemon))
	command.AddCommand(newMachineVerifyIsolation(options, daemon))
	command.AddCommand(newMachineOpen(options, daemon, picker))
	command.AddCommand(newMachineURL(options, daemon), newMachineWait(options, daemon), newMachineCP(options, daemon))
	command.AddCommand(newMachineSSHConfig(options, service))
	command.AddCommand(newMachineWake(options, daemon), newMachineStop(options, daemon), newMachineForward(options, daemon), newMachineResize(options, daemon))
	command.AddCommand(newMachineEnroll(options, daemon), newMachineDetach(options, daemon))
	command.AddCommand(newMachineTop(options, daemon), newMachineKill(options, daemon))
	command.AddCommand(newMachineServiceControl(options, daemon))
	command.AddCommand(newAppleProxyCommand(options, daemon), newAppleSSHProxyCommand(daemon))
	command.AddCommand(newMachineBase(options, daemon))
	return command
}

func newMachineSSHConfig(options *globalOptions, service MachineService) *cobra.Command {
	write := false
	command := &cobra.Command{
		Use: "ssh-config", Short: "Print (or install) the SSH client configuration that reaches machines by name", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var (
				result cliSSHConfigResult
				err    error
			)
			if service != nil {
				result, err = service.SSHConfig(write)
			} else {
				result, err = localSSHConfig(options, write)
			}
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			if !result.Needed {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "no SSH configuration is needed for the %s backend\n", result.Backend)
				return err
			}
			if result.Written {
				action := "appended to"
				if result.Replaced {
					action = "replaced the Somewhere block in"
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s %s:\n%s", action, result.Path, result.Block)
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), result.Block)
			return err
		},
	}
	command.Flags().BoolVar(&write, "write", false, "Install the block in ~/.ssh/config, replacing the one Somewhere wrote before")
	return command
}

const (
	isolationPreflightScript = `set -eu; root="$HOME/projects"; marker="$root/services/api/.isolation-test"; if [ -e "$marker" ]; then exit 42; fi; primary=$(git -C "$root/services/api" rev-parse --abbrev-ref HEAD); web=$(git -C "$root/frontends/frontend" rev-parse --abbrev-ref HEAD); printf '%s\n%s\n' "$primary" "$web"`
	isolationWriteGuest      = `set -C; umask 077; cat > "$HOME/projects/services/api/.isolation-test"`
	isolationReadGuest       = `cat -- "$HOME/projects/services/api/.isolation-test"`
	isolationCleanupGuest    = `rm -f -- "$HOME/projects/services/api/.isolation-test"`
)

func newMachineVerifyIsolation(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use: "verify-isolation <name> <name> [...]", Short: "Write scoped markers to verify filesystem isolation through swd", Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			results, err := verifyDaemonIsolation(cmd.Context(), access, localHostName(options.config), args)
			if len(results) == 0 && err != nil {
				return err
			}
			if structured(options.format) {
				if renderErr := encodeOutput(cmd.OutOrStdout(), options.format, results); renderErr != nil {
					return renderErr
				}
				return err
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "MACHINE\tPRIMARY BRANCH\tFRONTEND BRANCH\tMACHINE MARKER\tMAC MARKER\tISOLATED")
			for _, result := range results {
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%t\n", result.Machine, result.PrimaryBranch, result.FrontendBranch,
					result.MachineObserved, result.MacObserved, result.Isolated)
			}
			if flushErr := writer.Flush(); flushErr != nil {
				return flushErr
			}
			return err
		},
	}
}

func verifyDaemonIsolation(ctx context.Context, access daemonAccess, localHost string, names []string) (results []cliIsolationResult, returnErr error) {
	if len(names) < 2 {
		return nil, clierror.New("SW_MACHINE_ISOLATION_TARGETS_REQUIRED", "isolation verification requires at least two machines")
	}
	view, err := access.machines(ctx)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(names))
	selected := make([]viewMachine, 0, len(names))
	for _, raw := range names {
		bare := raw
		if _, after, ok := strings.Cut(raw, "/"); ok {
			bare = after
		}
		bare = reference.Machine(bare)
		if err := validateMachineName(bare); err != nil {
			return nil, err
		}
		row, err := view.resolve(raw, "", localHost)
		if err != nil {
			var typed *clierror.Error
			if errors.As(err, &typed) && typed.Code == "SW_RESOURCE_UNKNOWN" {
				return nil, clierror.New("SW_MACHINE_NOT_FOUND", fmt.Sprintf("machine %q does not exist", bare))
			}
			return nil, err
		}
		if seen[row.Machine] {
			return nil, clierror.New("SW_MACHINE_ISOLATION_DUPLICATE", fmt.Sprintf("machine %q was provided more than once", row.Fleet.Name))
		}
		seen[row.Machine] = true
		if row.Observed != "running" {
			return nil, clierror.New("SW_MACHINE_NOT_RUNNING", fmt.Sprintf("machine %q must be running for isolation verification", row.Fleet.Name))
		}
		selected = append(selected, row)
	}
	for _, row := range selected {
		res, err := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:   row.Machine,
			Argv:      []string{"sh", "-c", isolationPreflightScript},
			LocalHost: localHost,
		})
		if err != nil {
			return nil, clierror.New("SW_MACHINE_ISOLATION_PREFLIGHT_FAILED", "cannot inspect marker in "+row.Fleet.Name).WithCause(err)
		}
		if res.Status == 42 {
			return nil, clierror.New("SW_MACHINE_ISOLATION_MARKER_EXISTS", "refusing to overwrite existing marker in "+row.Fleet.Name)
		}
		if res.Status != 0 {
			return nil, clierror.New("SW_MACHINE_ISOLATION_PREFLIGHT_FAILED", "cannot inspect branches in "+row.Fleet.Name)
		}
		lines := strings.Split(strings.TrimRight(res.Stdout, "\r\n"), "\n")
		primary, web := "", ""
		if len(lines) > 0 {
			primary = strings.TrimSpace(lines[0])
		}
		if len(lines) > 1 {
			web = strings.TrimSpace(lines[1])
		}
		results = append(results, cliIsolationResult{
			Machine:        row.Fleet.Name,
			PrimaryBranch:  primary,
			FrontendBranch: web,
			ExpectedMarker: "written-by-" + row.Fleet.Name,
			MacObserved:    "not-mounted",
		})
	}
	written := make([]viewMachine, 0, len(selected))
	defer func() {
		cleanupCtx := context.WithoutCancel(ctx)
		for _, row := range written {
			res, err := runDaemonExec(cleanupCtx, access, daemonExecRequest{
				Machine:   row.Machine,
				Argv:      []string{"sh", "-c", isolationCleanupGuest},
				LocalHost: localHost,
			})
			if err != nil || res.Status != 0 {
				returnErr = errors.Join(returnErr, clierror.New("SW_MACHINE_ISOLATION_CLEANUP_FAILED", "cannot remove isolation marker in "+row.Fleet.Name).WithCause(err))
			}
		}
	}()
	for index, row := range selected {
		res, err := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:   row.Machine,
			Argv:      []string{"sh", "-c", isolationWriteGuest},
			Stdin:     results[index].ExpectedMarker + "\n",
			LocalHost: localHost,
		})
		if err != nil || res.Status != 0 {
			return results, clierror.New("SW_MACHINE_ISOLATION_WRITE_FAILED", "cannot write marker in "+row.Fleet.Name).WithCause(err)
		}
		written = append(written, row)
	}
	for index, row := range selected {
		res, err := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:   row.Machine,
			Argv:      []string{"sh", "-c", isolationReadGuest},
			LocalHost: localHost,
		})
		if err != nil || res.Status != 0 {
			return results, clierror.New("SW_MACHINE_ISOLATION_READ_FAILED", "cannot read marker in "+row.Fleet.Name).WithCause(err)
		}
		results[index].MachineObserved = strings.TrimSpace(res.Stdout)
		results[index].Isolated = results[index].MachineObserved == results[index].ExpectedMarker
		if !results[index].Isolated {
			return results, clierror.New("SW_MACHINE_ISOLATION_FAILED", "marker mismatch for "+row.Fleet.Name)
		}
	}
	return results, nil
}

// newMachineList lists machines from the daemon's machines View. By default it shows this
// host's managed development machines; --all also includes enrolled peer hosts and
// unmanaged local Firecracker runtime VMs (base builders, verification clones, canaries).
func newMachineList(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		showAll bool
		fresh   bool
	)
	cmd := &cobra.Command{
		Use: "list", Short: "List development machines and cached ticket titles", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			var readOpts fleetReadOptions
			if fresh {
				zero := 0
				readOpts.MaxAge = &zero
			}
			view, err := access.machinesWithOptions(cmd.Context(), readOpts)
			if err != nil {
				return err
			}
			var (
				machines []dashboard.MachineRecord
				rows     []viewMachine
				coverage *contract.CoverageEntry
			)
			if showAll {
				machines, coverage = view.all()
				rows, _ = view.allRows()
			} else {
				machines, coverage = view.local()
				rows, _ = view.localRows()
			}
			var runtimeExtras []runtimeMachineEntry
			if showAll {
				seenIDs := make(map[string]bool, len(machines))
				for _, m := range machines {
					if m.ID != "" {
						seenIDs[m.ID] = true
					}
				}
				for _, entry := range observeRuntimeMachines(cmd.Context(), options) {
					if seenIDs[entry.Record.ID] {
						continue
					}
					seenIDs[entry.Record.ID] = true
					runtimeExtras = append(runtimeExtras, entry)
					machines = append(machines, entry.Record)
				}
			}
			var unread error
			switch {
			case coverage == nil:
				unread = clierror.New("SW_MACHINE_INVENTORY_PENDING", "swd has not finished its first read of this host").
					WithHint("Run the command again in a few seconds.")
			case coverage.Status != contract.CoverageEntryStatusChecked:
				detail := ""
				if coverage.Detail != nil {
					detail = ": " + *coverage.Detail
				}
				unread = clierror.New("SW_MACHINE_INVENTORY_UNAVAILABLE", "swd's read of this host is "+string(coverage.Status)+detail+"; these are the last-known machines")
			case coverage.Freshness != contract.CoverageEntryFreshnessCurrent:
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: swd's newest read of this host is late; these machines are as of %s\n", observedAt(*coverage))
			}
			if options.format == output.Quiet {
				return unread
			}
			if structured(options.format) {
				if err := encodeOutput(cmd.OutOrStdout(), options.format, machines); err != nil {
					return err
				}
				return unread
			}
			now := time.Now()
			var writer *output.HumanTable
			if showAll {
				writer = output.NewHumanTable(cmd.OutOrStdout(), options.noColor, "MACHINE", "STATE", "PURPOSE", "HOST", "TICKETS", "BRANCHES", "TITLE", "AGE")
			} else {
				writer = output.NewHumanTable(cmd.OutOrStdout(), options.noColor, "MACHINE", "STATE", "TICKETS", "BRANCHES", "TITLE", "AGE")
			}
			localHost := localHostName(options.config)
			for index, item := range machines {
				displayName := item.Name
				tickets, branches, age := "-", "-", "-"
				purpose, host := orDash(item.Purpose), orDash(item.Host)
				if index < len(rows) {
					row := rows[index]
					if row.ProviderInstance != "" && row.ProviderInstance != "local" && !strings.Contains(displayName, "/") {
						displayName = row.ProviderInstance + "/" + displayName
					}
					if host == "-" {
						host = view.hostOf(row.Source, localHost)
					}
					age = formatMachineAge(row, now)
					if sum, ok := view.summaryFor(row); ok {
						cols := extractSummaryColumns(sum.Root)
						if len(cols.Tickets) > 0 {
							tickets = dimIfStale(strings.Join(cols.Tickets, ", "), options.noColor)
						}
						if len(cols.Branches) > 0 {
							branches = dimIfStale(strings.Join(cols.Branches, ", "), options.noColor)
						}
					}
					if tickets == "-" && row.Fleet.Ticket != "" {
						tickets = row.Fleet.Ticket
					}
				} else if extraIdx := index - len(rows); extraIdx >= 0 && extraIdx < len(runtimeExtras) {
					if extra := runtimeExtras[extraIdx]; extra.Since != nil && !extra.Since.IsZero() {
						age = formatDurationAge(now.Sub(*extra.Since))
					}
				}
				state := item.State
				if index < len(rows) && rows[index].Fleet.Unaccounted {
					state += " (unaccounted)"
				}
				if showAll {
					writer.AddRow(displayName, state, purpose, host, tickets, branches, item.Title, age)
				} else {
					writer.AddRow(displayName, state, tickets, branches, item.Title, age)
				}
			}
			if err := writer.Render(); err != nil {
				return err
			}
			return unread
		},
	}
	cmd.Flags().BoolVarP(&showAll, "all", "a", false, "Include machines on enrolled peer hosts and unmanaged local runtime VMs (base builders, verification clones, canaries)")
	cmd.Flags().BoolVar(&fresh, "fresh", false, "Force an immediate live inventory refresh before listing")
	return cmd
}

func newMachineInspect(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var host string
	command := &cobra.Command{
		Use: "inspect <name>", Short: "Inspect one exact development machine through swd", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			view, err := access.machines(cmd.Context())
			if err != nil {
				return err
			}
			row, err := view.resolve(args[0], host, localHostName(options.config))
			if err != nil {
				return err
			}
			system, arch, _ := strings.Cut(row.Platform, "-")
			username := defaultMachineUsername(row.Fleet.Provider)
			item := dashboard.MachineRecord{
				ID:          row.ExternalID,
				Name:        row.Fleet.Name,
				Provider:    row.Fleet.Provider,
				State:       row.Observed,
				Distro:      system,
				Arch:        arch,
				Username:    username,
				Address:     cmpOr(row.Address, row.Fleet.Address),
				Title:       row.Fleet.Title,
				SwVersion:   row.Fleet.SwVersion,
				Stuck:       row.Fleet.Stuck,
				Resources:   row.Fleet.Resources,
				CloneSource: row.Fleet.CloneSource,
				BaseSummary: row.Fleet.BaseSummary,
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, item)
			}
			location := "mount: " + item.Mount
			if item.Mount == "" {
				location = "address: " + orDash(item.Address)
			}
			instanceLine := ""
			if row.ProviderInstance != "" && row.ProviderInstance != "local" {
				instanceLine = fmt.Sprintf("instance: %s\n", row.ProviderInstance)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "name: %s\nprovider: %s\n%sstate: %s\nimage: %s %s (%s)\nuser: %s\n%s\ntitle: %s\n",
				item.Name, orDash(item.Provider), instanceLine, item.State, item.Distro, item.Version, item.Arch, item.Username, location, item.Title)
			return err
		},
	}
	command.Flags().StringVar(&host, "host", "", "Host the machine is on, as sw fleet names it, when its name is on more than one")
	return command
}

// unknownMachineUsername is the username shown for a kind that defaultMachineUsername does not
// know, such as a third party's installed bundle: no guess, so no SSH target is built on one.
const unknownMachineUsername = "-"

// defaultMachineUsername is the guest user of each in-tree provider kind's machines. Every
// providers/compute/<kind> must have a case (tools/internal/checktier/wiring_test.go); any
// other kind answers unknownMachineUsername.
func defaultMachineUsername(provider string) string {
	switch provider {
	case "", "firecracker", "apple", "exe", "gcp":
		return "dev"
	case "lima", "hostdir":
		// Lima VMs and hostdir enrolled folders use the host user rather than "dev".
		return unknownMachineUsername
	case "boat", "e2b", "instabox":
		return "user"
	case "daytona":
		return "daytona"
	case "fly-sprites":
		return "sprite"
	case "vercel":
		return "vercel-sandbox"
	case "modal", "docker", "boxlite", "podman", "fly-machines", "browser-unkernel", "freestyle", "blaxel", "unikraft-cloud":
		return "root"
	default:
		return unknownMachineUsername
	}
}

func isLocalComputeProvider(provider string) bool {
	switch provider {
	case "", "firecracker", "apple", "docker", "boxlite", "podman", "lima":
		return true
	default:
		return false
	}
}

func orDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}
