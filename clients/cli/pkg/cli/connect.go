package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/forward"
	"github.com/fairly-certain/somewhere/clients/cli/internal/reference"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

func workbenchTarget(value string) string {
	provider, raw, qualified := strings.Cut(value, "/")
	if !qualified {
		return reference.Machine(value)
	}
	return provider + "/" + reference.Machine(raw)
}

func newConnectCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var host, action string
	var raw []string
	var wake bool
	cmd := &cobra.Command{Use: "connect <machine>", Short: "Manage loopback SSH forwards to a remote guest using swd's fleet View", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		name := workbenchTarget(args[0])
		if host == "" {
			return clierror.New("SW_CONNECT_HOST_REQUIRED", "sw connect needs the SSH destination of the host that runs "+name).
				WithHint("sw fleet names the host each machine is on; pass it as --host, as ~/.ssh/config names it. For a local guest, use sw machine forward.")
		}
		ports := forward.Defaults()
		if len(raw) > 0 {
			ports = nil
			for _, spec := range raw {
				left, right, ok := strings.Cut(spec, ":")
				local, localErr := strconv.Atoi(left)
				guest, guestErr := strconv.Atoi(right)
				if !ok || localErr != nil || guestErr != nil {
					return clierror.New("SW_CONNECT_PORT_INVALID", fmt.Sprintf("--port %q is not local:guest", spec)).
						WithHint("give both port numbers, for example --port 35005:5005")
				}
				ports = append(ports, forward.Port{Local: local, Guest: guest, Label: "custom"})
			}
		}
		if wake && action != "start" {
			return clierror.New("SW_CONNECT_WAKE_INVALID", "--wake is only valid with --action start")
		}
		localHost := localHostName(options.config)
		if host == localHost {
			return clierror.New("SW_CONNECT_LOCAL_HOST", "local guests are directly reachable; use sw machine forward for local loopback port forwards")
		}
		home, _ := os.UserHomeDir()
		forwards := forward.Manager{
			Runner: runner.ExecRunner{},
			Dir:    filepath.Join(home, ".local", "state", "somewhere", "forwards"),
		}
		qualified := name
		if !strings.Contains(qualified, "/") {
			qualified = "firecracker/" + qualified
		}
		var session forward.Session
		var err error
		switch action {
		case "status":
			session, err = forwards.Status(cmd.Context(), host, qualified)
		case "stop":
			session, err = forwards.Stop(cmd.Context(), host, qualified)
		case "start":
			access, openErr := daemon.open(cmd)
			if openErr != nil {
				return openErr
			}
			row, rowErr := ensureDaemonMachine(cmd.Context(), access, localHost, host, name, wake)
			if rowErr != nil {
				return rowErr
			}
			if row.Observed != "running" {
				return clierror.New("SW_MACHINE_NOT_RUNNING", "wake the machine explicitly before connecting (pass --wake or run sw fleet wake)")
			}
			if row.Fleet.Provider != "firecracker" {
				return clierror.New("SW_CONNECT_PROVIDER_UNSUPPORTED", "managed forwarding currently requires a Firecracker guest")
			}
			address := cmpOr(row.Address, row.Fleet.Address)
			session, err = forwards.Start(cmd.Context(), forward.Session{Host: host, Machine: row.Machine, Address: address, Ports: ports})
		default:
			return clierror.New("SW_CONNECT_ACTION_INVALID", "connection action must be start, stop or status")
		}
		if err != nil {
			return err
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, session)
	}}
	cmd.Flags().StringVar(&host, "host", "", "SSH destination of the host that runs the machine (required)")
	cmd.Flags().StringVar(&action, "action", "start", "start, status or stop")
	cmd.Flags().StringArrayVar(&raw, "port", nil, "Override forwards with local:guest; repeat for debugger or service ports")
	cmd.Flags().BoolVar(&wake, "wake", false, "Explicitly wake the remote machine through swd before connecting")
	return cmd
}
