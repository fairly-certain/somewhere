package cli

import (
	"fmt"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const (
	gatewayModeDirect  = "direct"
	gatewayModeForward = "forward"
	gatewayModeDown    = "down"
)

type gatewayProbes struct {
	Database bool `json:"database" yaml:"database"`
	Registry bool `json:"registry" yaml:"registry"`
	Git      bool `json:"git" yaml:"git"`
}

type gatewayStatus struct {
	Mode            string        `json:"mode" yaml:"mode"`
	Direct          gatewayProbes `json:"direct" yaml:"direct"`
	Forward         gatewayProbes `json:"forward" yaml:"forward"`
	Running         bool          `json:"running" yaml:"running"`
	SocksAddress    string        `json:"socks_address,omitempty" yaml:"socks_address,omitempty"`
	SocksExternal   bool          `json:"socks_external,omitempty" yaml:"socks_external,omitempty"`
	DatabaseAddress string        `json:"database_address,omitempty" yaml:"database_address,omitempty"`
}

func gatewayArgs(cfg config.Config) map[string]any {
	return map[string]any{
		"mac_ssh_target":     cfg.Gateway.MacSSHTarget,
		"bridge_address":     cfg.Firecracker.HostAddress,
		"socks_port":         cfg.Gateway.SocksPort,
		"database_host":      cfg.Database.Host,
		"database_port":      cfg.Database.Port,
		"registry_probe_url": cfg.Network.ProGetProbeURL,
		"git_ssh_host":       cfg.Network.GitLabSSHHost,
		"git_ssh_port":       cfg.Network.GitLabSSHPort,
		"backend":            cfg.Backend,
	}
}

func gatewayStateDir(home, provider string) string {
	directory := filepath.Join(home, ".local", "state", "somewhere")
	if gatewayApplies(provider) {
		return filepath.Join(directory, provider)
	}
	return directory
}

func gatewayApplies(kind string) bool {
	return kind == backendFirecracker
}

func newGatewayCommand(options *globalOptions, daemon daemonPaths, backendName func() string) *cobra.Command {
	command := &cobra.Command{Use: "gateway", Short: "Manage the route from a Linux host and its machines to the private network", Args: cobra.NoArgs}
	run := func(use, short, capName string, checkDown bool) *cobra.Command {
		return &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			if !gatewayApplies(backendName()) {
				return clierror.New("SW_GATEWAY_NOT_APPLICABLE", fmt.Sprintf("the %s backend shares the host network; no gateway is needed", backendName()))
			}
			selected := options.config
			selected.Backend = backendName()
			status, operationErr := submitSimpleOperation[gatewayStatus](cmd, daemon, capName, gatewayArgs(selected))
			if operationErr == nil && checkDown && status.Mode == gatewayModeDown {
				operationErr = clierror.New("SW_GATEWAY_DOWN", "neither the direct route nor the gateway reaches the private network").
					WithHint("Run sw gateway start (requires ssh " + options.config.Gateway.MacSSHTarget + " and the VPN)")
			}
			if status.Mode == "" && operationErr != nil {
				status.Mode = gatewayModeDown
			}
			if structured(options.format) {
				if err := output.Encode(cmd.OutOrStdout(), options.format, status); err != nil {
					return err
				}
				return operationErr
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "mode: %s\n", status.Mode)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "direct:  database=%t registry=%t git=%t\n", status.Direct.Database, status.Direct.Registry, status.Direct.Git)
			if status.Mode != gatewayModeDirect {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "forward: database=%t registry=%t git=%t (running=%t socks=%s external=%t database=%s)\n",
					status.Forward.Database, status.Forward.Registry, status.Forward.Git, status.Running, status.SocksAddress, status.SocksExternal, status.DatabaseAddress)
			}
			return operationErr
		}}
	}
	command.AddCommand(
		run("status", "Probe the direct route and, if needed, the gateway", capability.GatewayStatusV1, true),
		run("start", "Use the direct route when available, otherwise open the SSH gateway", capability.GatewayStartV1, false),
		run("stop", "Close Somewhere's SSH gateway", capability.GatewayStopV1, false),
	)
	return command
}
