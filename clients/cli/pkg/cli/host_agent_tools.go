package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

type hostAgentToolsResult struct {
	Version     string `json:"version" yaml:"version"`
	Launcher    string `json:"launcher" yaml:"launcher"`
	ForgeBinary string `json:"forge_binary" yaml:"forge_binary"`
	MCPProfile  string `json:"mcp_profile,omitempty" yaml:"mcp_profile,omitempty"`
	OffloadHook string `json:"offload_hook,omitempty" yaml:"offload_hook,omitempty"`
	DryRun      bool   `json:"dry_run" yaml:"dry_run"`
}

func resolveHostForgeBinary(home string) (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", clierror.New("SW_HOST_AGENT_TOOLS_BINARY_FAILED", "cannot resolve sw binary path").WithCause(err)
	}
	return resolveHostForgeBinaryPath(home, executable)
}

func resolveHostForgeBinaryPath(home, executable string) (string, error) {
	execAbs, err := filepath.Abs(executable)
	if err != nil {
		return "", clierror.New("SW_HOST_AGENT_TOOLS_BINARY_FAILED", "cannot resolve sw binary path").WithCause(err)
	}
	if home != "" {
		for _, name := range []string{"somewhere", "sw", "forge"} {
			managed := filepath.Join(home, ".local", "bin", name)
			if managedAbs, absErr := filepath.Abs(managed); absErr == nil {
				managedInfo, managedErr := os.Stat(managedAbs)
				execInfo, execErr := os.Stat(execAbs)
				if managedErr == nil && execErr == nil && managedInfo.Mode().IsRegular() && managedInfo.Mode()&0o111 != 0 && os.SameFile(managedInfo, execInfo) {
					return managedAbs, nil
				}
			}
		}
	}
	return execAbs, nil
}

func newHostSyncAgentTools(options *globalOptions, run runner.Runner) *cobra.Command {
	dryRun := false
	withOffloadHook := false
	mcpProfile := "coding"
	command := &cobra.Command{
		Use: "sync-agent-tools", Short: "Install the pinned DevTools MCP and register Somewhere and DevTools MCPs for this host's agent clients", Args: cobra.NoArgs,
		Long: "Uses the same toolchain.chrome_devtools_mcp pin and installer as machine provisioning. " +
			"Registers chrome-devtools and somewhere (`somewhere mcp serve --profile coding` by default; override with --mcp-profile) " +
			"for Claude Code, Codex, OpenCode, pi and oh-my-pi in the current user's configuration. " +
			"For lightweight skills-first setup without Node.js or Chrome DevTools MCP, use `sw agent setup`. " +
			"Pass --with-offload-hook to also install the opt-in advisory pre-command hook (~/.local/bin/sw-offload-hook). " +
			"Requires Node.js, npm and Python 3.11 or newer; it does not install the clients or browser. " +
			"Restart agent sessions after syncing. Supports Linux and macOS hosts.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateAgentMCPProfile(mcpProfile); err != nil {
				return err
			}
			home, err := hostHome()
			if err != nil {
				return err
			}
			forgeBinary, err := resolveHostForgeBinary(home)
			if err != nil {
				return err
			}
			result := hostAgentToolsResult{
				Version:     options.config.Toolchain.ChromeDevToolsMCP,
				Launcher:    filepath.Join(home, ".local", "bin", "forge-chrome-devtools-mcp"),
				ForgeBinary: forgeBinary,
				MCPProfile:  mcpProfile,
				DryRun:      dryRun,
			}
			if withOffloadHook {
				result.OffloadHook = filepath.Join(home, ".local", "bin", "sw-offload-hook")
			}
			if !dryRun {
				directory, err := stageHostAgentTools()
				if err != nil {
					return err
				}
				defer func() { _ = os.RemoveAll(directory) }()
				env := map[string]string{
					"SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION": result.Version,
					"SOMEWHERE_MCP_BINARY":                  result.ForgeBinary,
					"SOMEWHERE_MCP_PROFILE":                 result.MCPProfile,
				}
				if withOffloadHook {
					env["SOMEWHERE_WITH_OFFLOAD_HOOK"] = "1"
				}
				// Installer progress belongs on stderr so structured stdout remains one document.
				_, err = run.Run(cmd.Context(), runner.Command{
					Name:   "bash",
					Args:   []string{filepath.Join(directory, "sync-agent-tools.sh")},
					Env:    env,
					Stdout: cmd.ErrOrStderr(), Stderr: cmd.ErrOrStderr(),
				})
				if err != nil {
					return clierror.New("SW_HOST_AGENT_TOOLS_SYNC_FAILED", "host agent tools synchronization failed").WithCause(err)
				}
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			if options.format == output.Quiet {
				return nil
			}
			hookNote := ""
			if withOffloadHook {
				hookNote = fmt.Sprintf(" and offload hook (%s)", result.OffloadHook)
			}
			mcpCmd := strings.Join(append([]string{result.ForgeBinary}, mcpServerArgs(result.MCPProfile)...), " ")
			if dryRun {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Would sync Chrome DevTools MCP %s (%s), Somewhere MCP (%s)%s on this host; no changes made.\n", result.Version, result.Launcher, mcpCmd, hookNote)
			} else {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Synced Chrome DevTools MCP %s, Somewhere MCP (%s)%s on this host. Restart agent sessions to load tools.\n", result.Version, mcpCmd, hookNote)
			}
			return err
		},
	}
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Report the requested version, launcher path and sw binary without staging, installing or editing configuration")
	command.Flags().BoolVar(&withOffloadHook, "with-offload-hook", false, "Install the opt-in <20ms advisory offload hook (~/.local/bin/sw-offload-hook) and register it for Claude Code")
	command.Flags().StringVar(&mcpProfile, "mcp-profile", "coding", "Somewhere MCP profile to register: coding (10 tools, recommended), ops, or all")
	return command
}

func stageHostAgentTools() (string, error) {
	directory, err := os.MkdirTemp("", "forge-host-agent-tools-")
	if err != nil {
		return "", err
	}
	for _, name := range []string{"sync-agent-tools.sh", "sync-agent-tools.py", "chrome-devtools-mcp.sh", "toolchain.sh", "sw-offload-hook.sh"} {
		data, readErr := assets.ProvisionBundle.ReadFile("provision/guest/" + name)
		if readErr == nil {
			readErr = os.WriteFile(filepath.Join(directory, name), data, 0o600) //nolint:forbidigo // ok(files): stages a host agent tool in a fresh temporary directory
		}
		if readErr != nil {
			_ = os.RemoveAll(directory)
			return "", clierror.New("SW_HOST_AGENT_TOOLS_ASSETS_FAILED", "cannot stage embedded agent tools").WithCause(readErr)
		}
	}
	return directory, nil
}
