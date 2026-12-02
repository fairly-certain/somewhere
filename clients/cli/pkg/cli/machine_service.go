package cli

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/reference"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

var safeOptionalServiceUnit = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,126}\.service$`)

func resolveServiceUnit(component string) (string, bool) {
	switch component {
	case "api":
		return "app-api.service", true
	case "web":
		return "app-web.service", true
	case "db":
		return "postgresql.service", true
	case "cache":
		return "memcached.service", true
	default:
		if strings.HasPrefix(component, "unit:") {
			unit := strings.TrimPrefix(component, "unit:")
			if safeOptionalServiceUnit.MatchString(unit) {
				return unit, true
			}
		}
		return "", false
	}
}

func runDaemonServiceControl(ctx context.Context, access daemonAccess, localHost, target, action, component string, lines int) ([]cliServiceControlResult, error) {
	switch action {
	case "status", "logs", "start", "stop", "restart":
	default:
		return nil, clierror.New("SW_SERVICE_ACTION_INVALID", "action must be status, logs, start, stop or restart")
	}
	if lines < 1 || lines > 500 {
		return nil, clierror.New("SW_SERVICE_LINES_INVALID", "log line count must be between 1 and 500")
	}
	components := []string{component}
	if component == "" || component == "all" {
		if action == "logs" {
			return nil, clierror.New("SW_SERVICE_COMPONENT_REQUIRED", "choose api, web, db, cache or unit:<name>.service for logs")
		}
		components = []string{"db", "cache", "api", "web"}
		if action == "stop" {
			components = []string{"web", "api", "cache", "db"}
		}
	}
	for _, item := range components {
		if _, ok := resolveServiceUnit(item); !ok {
			return nil, clierror.New("SW_SERVICE_COMPONENT_INVALID", "component must be api, web, db, cache, all or unit:<name>.service where supported")
		}
	}

	view, err := access.machines(ctx)
	if err != nil {
		return nil, err
	}
	row, err := view.resolve(target, "", localHost)
	if err != nil {
		return nil, err
	}
	display := cmpOr(row.Fleet.Name, reference.Machine(target))
	if row.Observed != "running" {
		if action != "start" && action != "restart" {
			return nil, clierror.New("SW_MACHINE_NOT_RUNNING", "machine "+display+" must be running for service "+action)
		}
		key, keyErr := newIntentKey()
		if keyErr != nil {
			return nil, keyErr
		}
		op, _, authority, startErr := access.submitRoot(ctx, capability.MachineStartV1, key, false, map[string]any{"machine": row.Machine})
		if startErr != nil {
			return nil, refusedAt(startErr)
		}
		if !terminal(op.State) {
			op, startErr = followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
			if startErr != nil {
				return nil, refusedAt(startErr)
			}
		}
		if op.State != contract.OperationStateSucceeded {
			return nil, operationFailureError(op)
		}
	}

	results := make([]cliServiceControlResult, 0, len(components))
	for _, item := range components {
		unit, _ := resolveServiceUnit(item)
		one := cliServiceControlResult{Machine: display, Provider: row.Fleet.Provider, Component: item, Action: action}
		if action == "logs" {
			res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
				Machine:   row.Machine,
				Argv:      []string{"sudo", "journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager"},
				LocalHost: localHost,
			})
			if execErr != nil || res.Status != 0 {
				return results, clierror.New("SW_SERVICE_LOGS_FAILED", "cannot read "+item+" logs in "+display).WithCause(execErr)
			}
			one.Output = res.Stdout
			results = append(results, one)
			continue
		}
		if action != "status" {
			res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
				Machine:   row.Machine,
				Argv:      []string{"sudo", "systemctl", action, unit},
				LocalHost: localHost,
			})
			if execErr != nil || res.Status != 0 {
				return results, clierror.New("SW_SERVICE_ACTION_FAILED", "cannot "+action+" "+item+" in "+display).WithCause(execErr)
			}
		}
		res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:   row.Machine,
			Argv:      []string{"systemctl", "show", "--property=ActiveState", "--value", unit},
			LocalHost: localHost,
		})
		if execErr != nil || res.Status != 0 {
			return results, clierror.New("SW_SERVICE_STATUS_FAILED", "cannot inspect "+item+" in "+display).WithCause(execErr)
		}
		one.State = strings.TrimSpace(res.Stdout)
		if one.State == "" {
			return results, clierror.New("SW_SERVICE_STATUS_FAILED", "guest returned no state for "+item+" in "+display)
		}
		results = append(results, one)
	}
	return results, nil
}

func newMachineServiceControl(options *globalOptions, daemon daemonPaths) *cobra.Command {
	lines := 80
	command := &cobra.Command{
		Use:   "service <machine> <status|logs|start|stop|restart> [api|web|db|cache|all|unit:<name>.service]",
		Short: "Inspect or control machine-local development services through swd",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			component := ""
			if len(args) == 3 {
				component = args[2]
			}
			results, err := runDaemonServiceControl(cmd.Context(), access, localHostName(options.config), args[0], args[1], component, lines)
			if structured(options.format) {
				if encodeErr := output.Encode(cmd.OutOrStdout(), options.format, results); encodeErr != nil {
					return encodeErr
				}
				return err
			}
			if args[1] == "logs" {
				for _, item := range results {
					if _, writeErr := fmt.Fprint(cmd.OutOrStdout(), item.Output); writeErr != nil {
						return writeErr
					}
				}
				return err
			}
			writer := output.NewHumanTable(cmd.OutOrStdout(), options.noColor, "MACHINE", "COMPONENT", "STATE")
			for _, item := range results {
				writer.AddRow(item.Machine, item.Component, item.State)
			}
			if flushErr := writer.Render(); flushErr != nil {
				return flushErr
			}
			return err
		},
	}
	command.Flags().IntVar(&lines, "lines", 80, "Recent journal lines for logs (1-500)")
	return command
}
