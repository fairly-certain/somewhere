package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

func daemonMachineComponent(ctx context.Context, access daemonAccess, localHost, target, action, component string) error {
	if action != "start" && action != "stop" && action != "restart" {
		return clierror.New("SW_SERVICE_ACTION_INVALID", "invalid service action: must be start, stop, or restart")
	}
	unit, ok := resolveServiceUnit(component)
	if !ok {
		return clierror.New("SW_SERVICE_COMPONENT_INVALID", "invalid service component: must be api, web, db, cache, or unit:<name>.service")
	}
	qualified, provider, err := resolveDaemonMachine(ctx, access, localHost, target)
	if err != nil {
		return err
	}
	if provider == backendApple {
		_, err = runDaemonServiceControl(ctx, access, localHost, target, action, component, 50)
		return err
	}

	argv := []string{"sudo", "systemctl", action, unit}
	res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   qualified,
		Argv:      argv,
		LocalHost: localHost,
	})
	if execErr != nil {
		return execErr
	}
	if res.Status != 0 {
		detail := strings.TrimSpace(res.Stderr)
		if detail == "" {
			detail = fmt.Sprintf("%s exited with status %d", argv[0], res.Status)
		}
		return clierror.New("SW_SERVICE_ACTION_FAILED", detail).WithExitCode(res.Status)
	}
	return nil
}

func newMachineComponent(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "component <machine> <start|stop|restart> <api|web|db|cache|unit:<name>.service>",
		Short: "Control development components inside a running machine through swd",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, action, component := args[0], args[1], args[2]
			if action != "start" && action != "stop" && action != "restart" {
				return clierror.New("SW_SERVICE_ACTION_INVALID", "invalid service action: must be start, stop, or restart")
			}
			if _, ok := resolveServiceUnit(component); !ok {
				return clierror.New("SW_SERVICE_COMPONENT_INVALID", "invalid service component: must be api, web, db, cache, or unit:<name>.service")
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			return daemonMachineComponent(cmd.Context(), access, localHostName(options.config), target, action, component)
		},
	}
}
