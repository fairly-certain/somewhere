package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

var serviceLabelPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

func validateServiceLabel(name string) error {
	if !serviceLabelPattern.MatchString(name) || strings.Contains(name, "--") {
		return clierror.New("SW_INGRESS_SERVICE_INVALID", fmt.Sprintf("service name %q must match [a-z][a-z0-9-]{0,30} and must not contain \"--\"", name))
	}
	return nil
}

type cliEnrollResult struct {
	Machine    string `json:"machine" yaml:"machine"`
	Root       string `json:"root" yaml:"root"`
	Generation uint64 `json:"generation" yaml:"generation"`
	Isolation  string `json:"isolation" yaml:"isolation"`
	Mode       string `json:"mode" yaml:"mode"`
	Realm      string `json:"realm,omitempty" yaml:"realm,omitempty"`
	RoutesFile string `json:"routes_file,omitempty" yaml:"routes_file,omitempty"`
}

type cliDetachResult struct {
	Machine        string `json:"machine" yaml:"machine"`
	Root           string `json:"root" yaml:"root"`
	Generation     uint64 `json:"generation" yaml:"generation"`
	Detached       bool   `json:"detached" yaml:"detached"`
	FilesPreserved bool   `json:"files_preserved" yaml:"files_preserved"`
}

// normalizeEnrollRoute validates and normalizes a --route value into a line accepted by
// daemon/swd/src/web_proxy/routes.rs: "<service> <port> [host=localhost|host=preserve]".
// Accepts either "<service>=<port>" or "<service> <port> [host=localhost|host=preserve]".
func normalizeEnrollRoute(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", clierror.New("SW_MACHINE_ROUTE_INVALID", "route must not be empty")
	}
	fields := strings.Fields(trimmed)
	var service, portRaw, hostOpt string
	switch len(fields) {
	case 1:
		name, port, ok := strings.Cut(fields[0], "=")
		if !ok {
			return "", clierror.New("SW_MACHINE_ROUTE_INVALID", fmt.Sprintf("invalid route %q: want <service>=<port> or \"<service> <port> [host=localhost]\"", raw))
		}
		service, portRaw = name, port
	case 2:
		service, portRaw = fields[0], fields[1]
	case 3:
		service, portRaw, hostOpt = fields[0], fields[1], fields[2]
		if hostOpt != "host=localhost" && hostOpt != "host=preserve" {
			return "", clierror.New("SW_MACHINE_ROUTE_INVALID", fmt.Sprintf("invalid route option %q in %q: want host=localhost or host=preserve", hostOpt, raw))
		}
	default:
		return "", clierror.New("SW_MACHINE_ROUTE_INVALID", fmt.Sprintf("invalid route %q: want <service>=<port> or \"<service> <port> [host=localhost]\"", raw))
	}
	if err := validateServiceLabel(service); err != nil {
		return "", clierror.New("SW_MACHINE_ROUTE_INVALID", fmt.Sprintf("invalid route service %q: must match [a-z][a-z0-9-]{0,30}", service))
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil || port < 1024 || port > 65535 {
		return "", clierror.New("SW_MACHINE_ROUTE_INVALID", fmt.Sprintf("invalid route port %q: must be between 1024 and 65535", portRaw))
	}
	if hostOpt != "" {
		return fmt.Sprintf("%s %d %s", service, port, hostOpt), nil
	}
	return fmt.Sprintf("%s %d", service, port), nil
}

func newMachineEnroll(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		name   string
		realm  string
		routes []string
	)
	command := &cobra.Command{
		Use:   "enroll <dir> --name <id>",
		Short: "Enroll an existing local host directory as a hostdir machine",
		Long: `Registers an existing local directory with swd as a hostdir machine without copying
or isolating its files. Relative paths are resolved to an absolute path before sending to swd.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			trimmedName := strings.TrimSpace(name)
			if err := validateMachineName(trimmedName); err != nil {
				return err
			}
			rawDir := strings.TrimSpace(args[0])
			if rawDir == "" {
				return clierror.New("SW_MACHINE_PATH_INVALID", "directory path must not be empty")
			}
			absDir, err := filepath.Abs(rawDir)
			if err != nil {
				return clierror.New("SW_MACHINE_PATH_INVALID", "cannot resolve directory path").WithCause(err)
			}
			trimmedRealm := strings.TrimSpace(realm)
			if trimmedRealm != "" {
				if err := validateMachineName(trimmedRealm); err != nil {
					return clierror.New("SW_MACHINE_REALM_INVALID", fmt.Sprintf("realm %q must match [a-z0-9][a-z0-9-]{0,62}", trimmedRealm))
				}
			}
			parsedRoutes := make([]string, 0, len(routes))
			for _, raw := range routes {
				normalized, err := normalizeEnrollRoute(raw)
				if err != nil {
					return err
				}
				parsedRoutes = append(parsedRoutes, normalized)
			}
			arguments := map[string]any{
				"name": trimmedName,
				"path": absDir,
			}
			if trimmedRealm != "" {
				arguments["realm"] = trimmedRealm
			}
			if len(parsedRoutes) > 0 {
				arguments["routes"] = parsedRoutes
			}

			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			access = access.withWriteIntent()
			key, err := newIntentKey()
			if err != nil {
				return err
			}
			op, _, authority, err := access.submitRoot(cmd.Context(), capability.MachineEnrollV1, key, false, arguments)
			if err != nil {
				return refusedAt(err)
			}
			if !terminal(op.State) {
				op, err = followWithApproval(cmd.Context(), cmd, access.client, op.ID, authority, nil)
				if err != nil {
					return refusedAt(err)
				}
			}
			if op.State != contract.OperationStateSucceeded {
				return operationFailureError(op)
			}
			op, _, err = access.client.hydrateOutputPointer(cmd.Context(), op)
			if err != nil {
				return err
			}
			if op.Result == nil {
				return clierror.New("SW_MACHINE_ENROLL_FAILED", fmt.Sprintf("operation %s settled without a result payload", op.ID)).WithOperation(op.ID)
			}
			raw, err := json.Marshal(*op.Result)
			if err != nil {
				return clierror.New("SW_MACHINE_ENROLL_FAILED", "cannot encode enroll result").WithCause(err).WithOperation(op.ID)
			}
			var result cliEnrollResult
			if err := json.Unmarshal(raw, &result); err != nil {
				return clierror.New("SW_MACHINE_ENROLL_FAILED", "cannot decode enroll result").WithCause(err).WithOperation(op.ID)
			}
			if strings.TrimSpace(result.Machine) == "" || strings.TrimSpace(result.Root) == "" || result.Generation == 0 {
				return clierror.New("SW_MACHINE_ENROLL_FAILED", fmt.Sprintf("operation %s returned incomplete enroll result (missing machine, root, or generation)", op.ID)).WithOperation(op.ID)
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			line := fmt.Sprintf("enrolled %s at %s", result.Machine, result.Root)
			if result.Generation > 0 {
				line += fmt.Sprintf(" (generation %d)", result.Generation)
			}
			if result.Realm != "" {
				line += fmt.Sprintf(" [realm %s]", result.Realm)
			}
			if result.RoutesFile != "" {
				line += fmt.Sprintf(" (routes: %s)", result.RoutesFile)
			}
			if _, err = fmt.Fprintln(cmd.OutOrStdout(), line); err != nil {
				return err
			}
			if len(parsedRoutes) > 0 {
				localTailnetLabel := localTailscalePeerLabel(cmd.Context(), access.client)
				for _, route := range parsedRoutes {
					fields := strings.Fields(route)
					if len(fields) < 2 {
						continue
					}
					port, _ := strconv.Atoi(fields[1])
					ep := ingressServiceEndpoint{
						Machine: result.Machine,
						Realm:   result.Realm,
						Service: fields[0],
						Port:    port,
					}
					if muxURL := projectMuxEndpointURL(ep, defaultIngressMuxPort, true); muxURL != "" {
						if _, err = fmt.Fprintf(cmd.OutOrStdout(), "URL:       %s\n", muxURL); err != nil {
							return err
						}
					}
					if localTailnetLabel != "" {
						if tsURL := projectPeerMuxEndpointURL(ep, localTailnetLabel, defaultIngressMuxPort); tsURL != "" {
							if _, err = fmt.Fprintf(cmd.OutOrStdout(), "Tailscale: %s\n", tsURL); err != nil {
								return err
							}
						}
					}
				}
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Detach:    sw machine detach %s (preserves files on disk)\n", result.Machine)
			return err
		},
	}
	command.Flags().StringVar(&name, "name", "", "Enrolled machine name ([a-z0-9][a-z0-9-]{0,62})")
	_ = command.MarkFlagRequired("name")
	command.Flags().StringVar(&realm, "realm", "", "Optional realm label for the enrolled folder")
	command.Flags().StringArrayVar(&routes, "route", nil, "Route declaration as <service>=<port> or \"<service> <port> [host=localhost]\" (repeatable)")
	return command
}

func enrichMachineDetachError(ctx context.Context, client daemonClient, name string, err error) error {
	var ce *clierror.Error
	if !errors.As(err, &ce) {
		return err
	}
	if ce.Code != "SW_MACHINE_NOT_FOUND" && ce.Code != "SW_PROVIDER_TARGET_ABSENT" {
		return err
	}
	if services := observedServicesForMachine(ctx, client, name); len(services) > 0 {
		cmds := make([]string, len(services))
		for i, svc := range services {
			cmds[i] = fmt.Sprintf("sw ingress detach %s %s", name, svc)
		}
		return ce.WithHint(fmt.Sprintf("%s is an observed ingress port attachment, not an enrolled hostdir folder. Remove it with: %s", name, strings.Join(cmds, ", ")))
	}
	return ce.WithHint("Run 'sw machine list' to see enrolled hostdir folders, or 'sw ingress list' to see attached host ports (removed with 'sw ingress detach <name> <service>').")
}

func newMachineDetach(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{
		Use:   "detach <name>",
		Short: "Detach an enrolled hostdir folder without deleting any files",
		Long: `Removes an enrolled hostdir folder record and stops tracked processes while preserving
all files inside the directory. This does not remove an 'sw ingress attach' port
attachment; use 'sw ingress detach <machine> <service>' for attached host ports.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			trimmedName := strings.TrimSpace(args[0])
			if err := validateMachineName(trimmedName); err != nil {
				return err
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			access = access.withWriteIntent()
			key, err := newIntentKey()
			if err != nil {
				return err
			}
			op, _, authority, err := access.submitRoot(cmd.Context(), capability.MachineDetachV1, key, false, map[string]any{
				"name": trimmedName,
			})
			if err != nil {
				return enrichMachineDetachError(cmd.Context(), access.client, trimmedName, refusedAt(err))
			}
			if !terminal(op.State) {
				op, err = followWithApproval(cmd.Context(), cmd, access.client, op.ID, authority, nil)
				if err != nil {
					return enrichMachineDetachError(cmd.Context(), access.client, trimmedName, refusedAt(err))
				}
			}
			if op.State != contract.OperationStateSucceeded {
				return enrichMachineDetachError(cmd.Context(), access.client, trimmedName, operationFailureError(op))
			}
			op, _, err = access.client.hydrateOutputPointer(cmd.Context(), op)
			if err != nil {
				return err
			}
			if op.Result == nil {
				return clierror.New("SW_MACHINE_DETACH_FAILED", fmt.Sprintf("operation %s settled without a result payload", op.ID)).WithOperation(op.ID)
			}
			raw, err := json.Marshal(*op.Result)
			if err != nil {
				return clierror.New("SW_MACHINE_DETACH_FAILED", "cannot encode detach result").WithCause(err).WithOperation(op.ID)
			}
			var result cliDetachResult
			if err := json.Unmarshal(raw, &result); err != nil {
				return clierror.New("SW_MACHINE_DETACH_FAILED", "cannot decode detach result").WithCause(err).WithOperation(op.ID)
			}
			if strings.TrimSpace(result.Machine) == "" || strings.TrimSpace(result.Root) == "" || result.Generation == 0 {
				return clierror.New("SW_MACHINE_DETACH_FAILED", fmt.Sprintf("operation %s returned incomplete detach result (missing machine, root, or generation)", op.ID)).WithOperation(op.ID)
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			if result.FilesPreserved && result.Root != "" {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "detached %s (files preserved at %s)\n", result.Machine, result.Root)
				return err
			}
			if result.Root != "" {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "detached %s (%s)\n", result.Machine, result.Root)
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "detached %s\n", result.Machine)
			return err
		},
	}
	return command
}
