package cli

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// lookupEndpointsServicePort resolves a declared guest route service name (such as storybook
// or mailpit) from swd's abstract endpoints View when not listed in local somewhere.toml.
func lookupEndpointsServicePort(cmd *cobra.Command, daemon daemonPaths, machine, service string) (int, bool) {
	view, err := observe(cmd, daemon, viewEndpoints, false)
	if err != nil {
		return 0, false
	}
	rows, err := values[ingressServiceEndpoint](view)
	if err != nil {
		return 0, false
	}
	ep, err := selectIngressEndpoint(rows, machine, service, 0)
	if err != nil || ep.Port < 1 || ep.Port > 65535 {
		return 0, false
	}
	return ep.Port, true
}

func newOpenCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		port        int
		machineFlag string
		openBrowser bool
		forwardPort bool
		includeTok  bool
		listenHost  string
		listenPort  int
		host        string
		key         string
		noWait      bool
	)
	cmd := &cobra.Command{
		Use:     "open [service|port]",
		Aliases: []string{"url"},
		Short:   "Print or open a workspace preview URL or bind a loopback port forward",
		Long: "Resolves published *.sw.localhost or cloud preview URLs via swd (machine.url.v1), " +
			"or binds a local loopback port forward via machine.forward.v1 when --forward is set. " +
			"Aliases: url (no link alias; claims live under `admin claim`).",
		Args: cobra.MaximumNArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			targetMachine := strings.TrimSpace(machineFlag)
			resolvedPort := port
			namedService := ""
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				arg := strings.TrimSpace(args[0])
				if n, err := strconv.Atoi(arg); err == nil && n >= 1 && n <= 65535 {
					resolvedPort = n
				} else if svcPort, ok := lookupProjectServicePort(arg); ok {
					resolvedPort = svcPort
				} else if targetMachine != "" {
					namedService = arg
				} else {
					targetMachine = arg
				}
			}
			if resolvedPort == 0 && namedService != "" {
				if epPort, ok := lookupEndpointsServicePort(cmd, daemon, targetMachine, namedService); ok {
					resolvedPort = epPort
				} else {
					return printRefusal(cmd, options.format, clierror.New(
						"SW_OPEN_SERVICE_UNKNOWN",
						fmt.Sprintf("no service named %q is declared for %s", namedService, targetMachine),
					).WithHint("Pass a TCP port number (e.g. `sw open 30000 --machine ...`) or a declared service name."))
				}
			}
			if resolvedPort == 0 {
				if p, ok := lookupDefaultProjectPort(); ok {
					resolvedPort = p
				} else {
					resolvedPort = 30000
				}
			}
			if resolvedPort < 1 || resolvedPort > 65535 {
				return printRefusal(cmd, options.format, clierror.New("SW_OPEN_PORT_INVALID", fmt.Sprintf("port %d must be between 1 and 65535", resolvedPort)))
			}

			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			var row viewMachine
			if host != "" && targetMachine != "" {
				view, vErr := access.machines(cmd.Context())
				if vErr != nil {
					return printRefusal(cmd, options.format, vErr)
				}
				row, err = view.resolve(targetMachine, host, localHostName(options.config))
			} else {
				row, err = resolveWorkspaceMachineRow(cmd.Context(), access, options, targetMachine, "")
			}
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}

			if forwardPort {
				return executeOpenForward(cmd, options, access, row, resolvedPort, listenHost, listenPort, cmd.Flags().Changed("listen-port"), key, noWait)
			}

			result, launchURL, usedServer, err := resolveServerPreviewURL(cmd.Context(), access.client, row, resolvedPort, includeTok)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if !usedServer {
				result, launchURL, err = resolveMachineURL(cmd.Context(), row, resolvedPort, openBrowser, includeTok)
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
			}
			if openBrowser && launchURL != "" {
				opened, openErr := machineBrowserOpener()(cmd.Context(), launchURL)
				if openErr != nil {
					return printRefusal(cmd, options.format, clierror.New("SW_OPEN_BROWSER_FAILED", "cannot open URL in browser").WithCause(openErr))
				}
				result.Opened = opened
			}
			if options.format == output.Quiet {
				return nil
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.URL)
			return err
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "Guest TCP port to open or forward")
	cmd.Flags().StringVar(&machineFlag, "machine", "", "Target workspace/machine name")
	cmd.Flags().BoolVar(&openBrowser, "open", false, "Open the resolved URL in the default browser")
	cmd.Flags().BoolVar(&forwardPort, "forward", false, "Bind a loopback port forward via machine.forward.v1")
	cmd.Flags().BoolVar(&includeTok, "token", false, "Include short-lived preview token in stdout")
	cmd.Flags().StringVar(&listenHost, "listen-host", "127.0.0.1", "Loopback host for --forward")
	cmd.Flags().IntVar(&listenPort, "listen-port", 0, "Local loopback port for --forward")
	cmd.Flags().StringVar(&host, "host", "", "Host owning the workspace when ambiguous")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key for --forward")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return immediately once --forward is accepted")
	return cmd
}

func executeOpenForward(
	cmd *cobra.Command,
	options *globalOptions,
	access daemonAccess,
	row viewMachine,
	guestPort int,
	listenHost string,
	listenPort int,
	hasListenPort bool,
	key string,
	noWait bool,
) error {
	if !isLocalMachineRow(row) {
		return printRefusal(cmd, options.format, clierror.New("SW_FORWARD_REMOTE_PEER",
			fmt.Sprintf("Cannot forward %s from another computer.", row.Machine)).
			WithHint("Run sw open without --forward for a private preview, or start the forward on the computer running this workspace."))
	}
	payload := map[string]any{
		"machine":    row.Machine,
		"guest_port": guestPort,
	}
	if listenHost != "" {
		payload["listen_host"] = listenHost
	}
	if hasListenPort {
		payload["listen_port"] = listenPort
	}
	explicit := key != ""
	if !explicit {
		var err error
		if key, err = newIntentKey(); err != nil {
			return err
		}
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capability.MachineForwardV1, key, explicit, payload)
	if err != nil {
		return printRefusal(cmd, options.format, refusedAt(err))
	}
	if noWait || terminal(op.State) {
		return renderOperation(cmd, options, op)
	}
	bindPort := guestPort
	if hasListenPort {
		bindPort = listenPort
	}
	if options.format == output.Table {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Forwarding %s:%d -> %s:%d (%s); press Ctrl-C to stop\n", cmpOr(listenHost, "127.0.0.1"), bindPort, row.Machine, guestPort, op.ID)
	}
	sigCtx, stopSig := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	settled, err := followWithApproval(sigCtx, cmd, access.client, op.ID, authority, streamEntries(cmd, options.format))
	if err != nil {
		if sigCtx.Err() != nil {
			cancelBestEffort(access, op.ID)
			return nil
		}
		return printRefusal(cmd, options.format, refusedAt(err))
	}
	if options.format == output.JSONL {
		return nil
	}
	return renderOperation(cmd, options, settled)
}

func lookupProjectServicePort(serviceName string) (int, bool) {
	cwd, err := os.Getwd()
	if err != nil {
		return 0, false
	}
	discovered, err := config.DiscoverProjectManifest(cwd)
	if err != nil || discovered == nil || discovered.Kind != config.ProjectSourceTOML {
		return 0, false
	}
	manifest, err := config.LoadProjectManifest(discovered.Path)
	if err != nil {
		return 0, false
	}
	svc, ok := manifest.Services[serviceName]
	if !ok || len(svc.Ports) == 0 {
		return 0, false
	}
	return int(svc.Ports[0]), true
}

func lookupDefaultProjectPort() (int, bool) {
	cwd, err := os.Getwd()
	if err != nil {
		return 0, false
	}
	discovered, err := config.DiscoverProjectManifest(cwd)
	if err != nil || discovered == nil || discovered.Kind != config.ProjectSourceTOML {
		return 0, false
	}
	manifest, err := config.LoadProjectManifest(discovered.Path)
	if err != nil {
		return 0, false
	}
	if order, err := config.TopologicalServiceOrder(manifest.Services); err == nil {
		for _, name := range order {
			if svc := manifest.Services[name]; len(svc.Ports) > 0 {
				return int(svc.Ports[0]), true
			}
		}
	}
	return 0, false
}
