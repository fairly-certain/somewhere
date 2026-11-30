package runtimecli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

// Runtime gateways use the retained Forge bridge and a separate SSH master.
// Existing listeners from other providers are never selected here.
func runtimeGateway(ctx context.Context, client *machined.Client, cfg config.Config) (gateway.Service, error) {
	network, err := client.NetworkInventory(ctx)
	if err != nil {
		return gateway.Service{}, err
	}
	if network.Topology == nil || network.Topology.Stage != "topology-ready" {
		return gateway.Service{}, errors.New("runtime gateway requires the retained ready Forge topology")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return gateway.Service{}, err
	}
	selected := gatewayConfig(cfg, home)
	selected.BridgeAddress = network.Topology.Gateway
	selected.StateDir = filepath.Join(home, ".local", "state", "somewhere", "runtime-gateway")
	return gateway.New(runner.ExecRunner{}, selected), nil
}

func newRuntimeGateway(options *globalOptions, socket *string) *cobra.Command {
	command := &cobra.Command{Use: "gateway", Short: "Manage the private-network route on the Forge bridge"}
	for _, operation := range []string{"status", "start", "stop"} {
		child := &cobra.Command{Use: operation, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(*socket)
			defer client.Close()
			service, err := runtimeGateway(cmd.Context(), client, options.config)
			if err != nil {
				return err
			}
			var status gateway.Status
			switch operation {
			case "start":
				status, err = service.EnsureFor(cmd.Context(), gateway.Requirements{Registry: true})
			case "stop":
				status, err = service.Stop(cmd.Context())
			default:
				status = service.StatusFor(cmd.Context(), gateway.Requirements{Registry: true})
			}
			if structured(options.format) {
				if encodeErr := output.Encode(cmd.OutOrStdout(), options.format, status); encodeErr != nil {
					return encodeErr
				}
			} else if _, writeErr := fmt.Fprintf(cmd.OutOrStdout(), "Forge gateway: %s, SOCKS %s, target %s\n", status.Mode, status.SocksAddress, status.Target); writeErr != nil {
				return writeErr
			}
			if err == nil && status.Mode == gateway.ModeDown && operation != "stop" {
				return errors.New("runtime gateway cannot reach private packages; check the configured Mac VPN and start the runtime network gateway")
			}
			return err
		}}
		command.AddCommand(child)
	}
	return command
}

func runtimeBuildNetwork(ctx context.Context, client *machined.Client, cfg config.Config, target baseinputs.BuildTarget) (*baseinputs.BuildNetwork, error) {
	service, err := runtimeGateway(ctx, client, cfg)
	if err != nil {
		return nil, err
	}
	if service.Config.BridgeAddress != target.HostAlias {
		return nil, errors.New("runtime gateway changed while preparing the build")
	}
	status := service.StatusFor(ctx, gateway.Requirements{Registry: true})
	if status.Mode == gateway.ModeDirect {
		return &baseinputs.BuildNetwork{Mode: gateway.ModeDirect}, nil
	}
	if status.Mode != gateway.ModeForward || cfg.Gateway.SocksPort < 1 || cfg.Gateway.SocksPort > 65535 {
		return nil, errors.New("base build cannot reach private packages; run forge host runtime network gateway start")
	}
	return &baseinputs.BuildNetwork{Mode: gateway.ModeForward, SocksPort: uint16(cfg.Gateway.SocksPort), RegistryAddress: status.RegistryAddress}, nil
}

func checkRuntimeBuildNetwork(ctx context.Context, plan baseinputs.BuildPlan) error {
	if plan.Spec.Network == nil {
		return nil
	}
	proxy := ""
	if plan.Spec.Network.Mode == gateway.ModeForward {
		proxy = "socks5://" + net.JoinHostPort(plan.Spec.Target.HostAlias, strconv.Itoa(int(plan.Spec.Network.SocksPort)))
	}
	service := gateway.New(runner.ExecRunner{}, gateway.Config{})
	if err := service.HTTPProbe(ctx, plan.Spec.GuestSettings["network.proget_probe_url"], proxy); err != nil {
		return errors.New("approved base build route cannot reach private packages; restore the Forge gateway before retrying") //nolint:gocritic // debt(cause): drops the private package route probe error
	}
	return nil
}

func checkGuestBuildNetwork(ctx context.Context, client *machined.Client, plan baseinputs.BuildPlan) error {
	if plan.Spec.Network == nil {
		return nil
	}
	args := []string{"/usr/bin/curl", "--fail", "--silent", "--show-error", "--max-time", "15", "--output", "/dev/null"}
	if route := plan.Spec.Network; route.Mode == gateway.ModeForward {
		args = append(args, "--socks5-hostname", net.JoinHostPort(plan.Spec.Target.HostAlias, strconv.Itoa(int(route.SocksPort))))
	}
	args = append(args, plan.Spec.GuestSettings["network.proget_probe_url"])
	connection, err := client.OpenGuestControl(ctx, plan.Spec.Target.MachineID)
	if err != nil {
		return err
	}
	var diagnostics bytes.Buffer
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: plan.Spec.Target.GuestUser, Argv: args}, guestcontrol.Streams{Error: &diagnostics})
	if err != nil || result.ExitCode != 0 {
		return errors.New("selected guest cannot reach private packages through the approved route; check the Forge gateway and guest DNS before preparing a build")
	}
	return nil
}
