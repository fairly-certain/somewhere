// Package runtimecli implements the standalone Linux host runtime CLI and
// service binary (`sw-machined`), separated from the thin host UI CLI
// (`cli/cmd/forge`) in Phase P5 of clients/cli/README.md.
package runtimecli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/spf13/cobra"
)

const (
	skipConfigAnnotation     = "forge.skip-config"
	optionalConfigAnnotation = "forge.optional-config"
)

type Dependencies struct {
	In            io.Reader
	Out           io.Writer
	ErrOut        io.Writer
	LoadConfig    func(config.Options) (config.Config, error)
	ResolveConfig func(config.Options) (config.Resolved, error)
}

type globalOptions struct {
	configPath string
	backend    string
	output     string
	format     output.Format
	config     config.Config
	verbose    bool
	noColor    bool
}

func structured(format output.Format) bool {
	return format == output.JSON || format == output.YAML
}

func hostHome() (string, error) { return os.UserHomeDir() }

func gatewayConfig(cfg config.Config, home string) gateway.Config {
	stateDir := filepath.Join(home, ".local", "state", "somewhere")
	if cfg.Backend == "firecracker" {
		stateDir = filepath.Join(stateDir, cfg.Backend)
	}
	return gateway.Config{
		MacSSHTarget:     cfg.Gateway.MacSSHTarget,
		BridgeAddress:    cfg.Firecracker.HostAddress,
		SocksPort:        cfg.Gateway.SocksPort,
		DatabaseHost:     cfg.Database.Host,
		DatabasePort:     cfg.Database.Port,
		RegistryProbeURL: cfg.Network.ProGetProbeURL,
		GitSSHHost:       cfg.Network.GitLabSSHHost,
		GitSSHPort:       cfg.Network.GitLabSSHPort,
		StateDir:         stateDir,
	}
}

func NewRootCommand(deps Dependencies) *cobra.Command {
	if deps.In == nil {
		deps.In = os.Stdin
	}
	if deps.Out == nil {
		deps.Out = os.Stdout
	}
	if deps.ErrOut == nil {
		deps.ErrOut = os.Stderr
	}
	resolveConfig := deps.ResolveConfig
	if resolveConfig == nil {
		resolveConfig = config.Resolve
	}
	options := &globalOptions{output: string(output.Table), format: output.Table}

	root := &cobra.Command{
		Use:           "sw-machined",
		Short:         "Forge Linux host runtime service and administration CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			format, err := output.Parse(options.output)
			if err != nil {
				return err
			}
			options.format = format
			if cmd.Annotations[skipConfigAnnotation] == "true" {
				if cmd.Annotations[optionalConfigAnnotation] == "true" {
					if deps.LoadConfig != nil {
						if cfg, loadErr := deps.LoadConfig(config.Options{ExplicitPath: options.configPath}); loadErr == nil {
							options.config = cfg
						}
					} else if resolved, loadErr := resolveConfig(config.Options{ExplicitPath: options.configPath}); loadErr == nil {
						options.config = resolved.Config
					}
				}
				return nil
			}
			if deps.LoadConfig != nil {
				cfg, loadErr := deps.LoadConfig(config.Options{ExplicitPath: options.configPath})
				if loadErr != nil {
					return loadErr
				}
				options.config = cfg
				return nil
			}
			resolved, err := resolveConfig(config.Options{ExplicitPath: options.configPath})
			if err != nil {
				return err
			}
			options.config = resolved.Config
			return nil
		},
	}
	root.SetIn(deps.In)
	root.SetOut(deps.Out)
	root.SetErr(deps.ErrOut)
	root.PersistentFlags().StringVar(&options.configPath, "config", "", "Explicit Forge configuration file")
	root.PersistentFlags().StringVar(&options.backend, "backend", "", "Machine provider: apple or firecracker")
	root.PersistentFlags().StringVarP(&options.output, "output", "o", string(output.Table), "Output format: table|json|yaml|quiet")
	root.PersistentFlags().BoolVarP(&options.verbose, "verbose", "v", false, "Show detailed progress and diagnostics")
	root.PersistentFlags().BoolVar(&options.noColor, "no-color", false, "Disable terminal colour")

	hostCmd := &cobra.Command{Use: "host", Short: "Linux host runtime commands", Args: cobra.NoArgs}
	hostCmd.AddCommand(newHostRuntime(options), newHostSetup(options))

	machineCmd := &cobra.Command{Use: "machine", Short: "Runtime machine conversion and base inspection", Args: cobra.NoArgs}
	machineCmd.AddCommand(newMachineConversion(options), newMachineBase(options))

	root.AddCommand(hostCmd, machineCmd, newVPNCommand(options), newInternalCommand(), newVersionCommand(options))
	installUsageErrors(root)
	return root
}

func newVersionCommand(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:         "version",
		Short:       "Show sw-machined build and runtime identity",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			info := version.Current()
			switch options.format {
			case output.JSON, output.YAML:
				return output.Encode(cmd.OutOrStdout(), options.format, info)
			case output.Quiet:
				_, err := fmt.Fprintln(cmd.OutOrStdout(), info.Version)
				return err
			default:
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "sw-machined %s (commit: %s, built: %s, %s/%s, %s)\n",
					info.Version, info.Commit, info.BuildDate, info.OS, info.Arch, info.GoVersion)
				return err
			}
		},
	}
}

func installUsageErrors(command *cobra.Command) {
	command.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return clierror.New("SW_USAGE", err.Error()).WithExitCode(2).WithHint("Run '" + cmd.CommandPath() + " --help' for usage")
	})
	for _, child := range command.Commands() {
		installUsageErrors(child)
	}
}
