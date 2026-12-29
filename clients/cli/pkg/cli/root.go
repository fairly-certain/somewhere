// Package cli adapts Forge domain services to Cobra commands.
package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere/clients/cli/internal/reference"
	"github.com/fairly-certain/somewhere/clients/cli/internal/tui/repositorypicker"
	"github.com/fairly-certain/somewhere/clients/cli/internal/tui/scriptpicker"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// loadReporting is config.Load that says on errOut each key another build wrote and this
// one skipped (S10): the command runs with the rest of the configuration.
func loadReporting(errOut io.Writer) func(config.Options) (config.Config, error) {
	return func(options config.Options) (config.Config, error) {
		resolved, err := config.Resolve(options)
		for _, skipped := range resolved.Unknown {
			_, _ = fmt.Fprintf(errOut, "sw: %v\n", skipped.Err())
		}
		return resolved.Config, err
	}
}

const skipConfigAnnotation = "forge.skip-config"
const optionalConfigAnnotation = "forge.optional-config"

// Dependencies contains process streams and replaceable application services.
type Dependencies struct {
	In         io.Reader
	Out        io.Writer
	ErrOut     io.Writer
	LoadConfig func(config.Options) (config.Config, error)
	// ResolveConfig serves forge config; nil selects config.Resolve.
	ResolveConfig ConfigResolver
	Updater       UpdateService
	Machine       MachineService
	Fleet         FleetFactory
	// DaemonSocket is forged's socket, contract.DefaultSocket when empty; DaemonStore and
	// StateDir mirror swd's --store / state directory; IntentDir is where root Intents are
	// persisted before they are sent, intents/ in the state directory when empty.
	DaemonSocket string
	DaemonStore  string
	StateDir     string
	IntentDir    string
	// MountRegistry attaches dynamic Cobra commands derived from forged's registry View
	// and CliHint metadata (cli.md, phase G1). RegistryCachePath overrides the default
	// digest-keyed cache file under the state directory.
	MountRegistry     bool
	RegistryCachePath string
	// ContextName overrides startup Context resolution for registry mounting and daemon headers.
	ContextName string
	// StartupArgs overrides os.Args[1:] during startup flag discovery (tests set this instead of mutating os.Args).
	StartupArgs []string
	// DashboardListen replaces net.Listen for forge dashboard; tests bind ephemeral ports with it.
	DashboardListen DashboardListener
	// DashboardOpen replaces the browser launcher; nil selects the platform launcher.
	DashboardOpen BrowserOpener
	// TailnetListen replaces joining the tailnet with tsnet; nil selects tailnet.Listen.
	TailnetListen    TailnetListener
	RepositoryPicker func(context.Context, repositorypicker.RunOptions) (repositorypicker.Result, error)
	ScriptPicker     func(context.Context, scriptpicker.RunOptions) (scriptpicker.Result, error)
	// DevRunner executes helper scripts for forge dev; nil selects runner.ExecRunner{}.
	DevRunner runner.Runner
	// Role builds the command tree of that role instead of the one this process detects,
	// as forge skills lint does to check commands a skill names for the other role.
	Role role.Role
	// BinaryName sets the root command's displayed name ("somewhere" or "sw") when invoked
	// from cmd/somewhere or cmd/sw. Empty preserves the default.
	BinaryName string
	// hostDiagCollect overrides local host diagnostic probing (Tailscale, NTP clock, sleep policy)
	// in tests so fake-daemon suites stay hermetic and race-free; nil runs live host probes.
	hostDiagCollect func(context.Context) hostDiagFacts
}

// ResolveBinaryName returns "sw" or "somewhere" when args[0] invokes one of those names,
// falling back to fallback otherwise.
func ResolveBinaryName(args []string, fallback string) string {
	if len(args) > 0 {
		switch filepath.Base(args[0]) {
		case "sw", "somewhere":
			return filepath.Base(args[0])
		}
	}
	return fallback
}

// UpdateService is the CLI boundary for release installation and activation.
type UpdateService interface {
	Check(context.Context, string) (updater.Status, error)
	Install(context.Context, string) (updater.Result, error)
	InstallLocal(context.Context, string) (updater.Result, error)
	Rollback() (updater.Result, error)
}

// UpdateWithOptionsService is optionally implemented by UpdateService implementations
// that accept Stage 0 install options (--apply-daemon, --signers).
type UpdateWithOptionsService interface {
	InstallWithOptions(context.Context, updater.InstallOptions) (updater.Result, error)
}

// UpdateCheckWithOptionsService is optionally implemented by UpdateService implementations
// that check a channel or mirror other than their default (forge update --check --channel).
type UpdateCheckWithOptionsService interface {
	CheckWithOptions(context.Context, updater.InstallOptions) (updater.Status, error)
}

// UpdateFinalizeService is optionally implemented by UpdateService implementations that
// install a changed root-owned helper (forge update finalize-privileged).
type UpdateFinalizeService interface {
	FinalizePrivileged(context.Context) (updater.Result, error)
}

// UpdateRollbackWithOptionsService is optionally implemented by UpdateService implementations
// that accept rollback options such as --allow-downgrade.
type UpdateRollbackWithOptionsService interface {
	RollbackWithOptions(updater.RollbackOptions) (updater.Result, error)
}

type globalOptions struct {
	configPath     string
	contextName    string
	backend        string
	output         string
	verbose        bool
	quiet          bool
	nonInteractive bool
	noColor        bool
	format         output.Format
	config         config.Config
	// commandPath is the running command, for errors that suggest rerunning it elsewhere.
	commandPath string

	contextMu           sync.Mutex
	contextCache        map[contextCacheKey]string
	startupCwd          string
	startupConfigPath   string
	startupCtx          string
	startupActiveFile   string
	startupFrozenCfgDir string
	startupActiveRead   bool
	startupParsed       discoveryTuple
	startupParsedSet    bool
	startupResolved     config.Resolved
	startupResolvedErr  error
	startupResolvedSet  bool
	startupResolvedKey  string
}

// NewRootCommand constructs a fresh command tree.
func NewRootCommand(deps Dependencies) *cobra.Command {
	if deps.In == nil {
		deps.In = nilReader{}
	}
	if deps.Out == nil {
		deps.Out = io.Discard
	}
	if deps.ErrOut == nil {
		deps.ErrOut = io.Discard
	}
	customLoadConfig := deps.LoadConfig != nil
	if deps.LoadConfig == nil {
		deps.LoadConfig = loadReporting(deps.ErrOut)
	}
	if deps.RepositoryPicker == nil {
		deps.RepositoryPicker = repositorypicker.Run
	}
	if deps.ScriptPicker == nil {
		deps.ScriptPicker = scriptpicker.Run
	}

	info := version.Current()
	currentRole := deps.Role
	if currentRole == "" {
		currentRole = role.Current()
	}
	if deps.Updater == nil {
		home := updateHomeDir()
		mgr := updater.NewDefault(runner.ExecRunner{}, home, info.Version)
		mgr.ErrOut = deps.ErrOut
		if deps.DaemonSocket != "" {
			mgr.DaemonSocket = deps.DaemonSocket
		}
		mgr.ReconcileSupervisor = reconcileDaemonSupervisor(home, mgr.DaemonSocket)
		deps.Updater = mgr
	}
	options := &globalOptions{}
	daemon := daemonPaths{
		socket:          deps.DaemonSocket,
		store:           firstNonEmpty(deps.DaemonStore, os.Getenv("SW_STORE")),
		stateDir:        firstNonEmpty(deps.StateDir, os.Getenv("SW_STATE_DIR")),
		intents:         deps.IntentDir,
		explicitContext: strings.TrimSpace(deps.ContextName),
		options:         options,
		hostDiagCollect: deps.hostDiagCollect,
	}
	if daemon.socket == "" {
		daemon.socket = contract.DefaultSocket()
	}
	if daemon.intents == "" {
		daemon.intents = defaultIntentDir()
	}
	rootUse := "sw"
	if deps.BinaryName != "" {
		rootUse = deps.BinaryName
	}
	root := &cobra.Command{
		Use:           rootUse,
		Short:         "Manage isolated development workspaces and remote compute",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       info.Version,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if options.format == output.Quiet {
				return nil
			}
			return cmd.Help()
		},
		PersistentPreRunE: persistentPreRunWithMode(options, deps, customLoadConfig),
	}
	root.SetIn(deps.In)
	root.SetOut(deps.Out)
	root.SetErr(deps.ErrOut)
	root.PersistentFlags().StringVar(&options.configPath, "config", "", "Explicit Somewhere configuration file")
	root.PersistentFlags().StringVar(&options.contextName, "context", "", "Workspace context name (overrides SOMEWHERE_CONTEXT and directory detection)")
	root.PersistentFlags().StringVar(&options.backend, "backend", "", "Machine provider: apple or firecracker (default: host detection)")
	root.PersistentFlags().StringVarP(&options.output, "output", "o", string(output.Table), "Output format: table|json|yaml|quiet")
	root.PersistentFlags().BoolVarP(&options.quiet, "quiet", "q", false, "Suppress non-essential diagnostic banners and output")
	root.PersistentFlags().BoolVar(&options.nonInteractive, "non-interactive", false, "Never prompt on a terminal; fail fast with a structured approval or interaction error")
	root.PersistentFlags().BoolVarP(&options.verbose, "verbose", "v", false, "Show detailed progress and diagnostics")
	root.PersistentFlags().BoolVar(&options.noColor, "no-color", false, "Disable terminal colour")

	root.AddGroup(
		&cobra.Group{ID: groupCore, Title: "Core Commands:"},
		&cobra.Group{ID: groupAdmin, Title: "Administration:"},
		&cobra.Group{ID: groupExtensions, Title: "Extensions:"},
	)

	// 12 core verbs visible in top-level --help.
	providerCmd := newProviderCommand(options, daemon)
	providerCmd.AddCommand(newProviderAllowanceCommand(options, daemon))
	coreCommands := []*cobra.Command{
		newInitCommand(options, daemon),
		newUpCommand(options, daemon, deps.DevRunner),
		newDownCommand(options, daemon),
		newStatusCommand(options, daemon),
		newShCommand(options, daemon),
		newRunCommand(options, daemon, deps.ScriptPicker, deps.DevRunner),
		newLogsCommand(options, daemon),
		newOpenCommand(options, daemon),
		newFSCommand(options, daemon),
		newContextCommand(options, daemon),
		providerCmd,
		newMachineDoctor(options, daemon, info.Version, currentRole),
	}
	for _, c := range coreCommands {
		c.GroupID = groupCore
		root.AddCommand(c)
	}

	// Single visible plumbing group.
	root.AddCommand(newAdminCommand(options, deps, daemon, info))
	root.AddCommand(newNetworkCommand(options, daemon))
	root.AddCommand(newMobileCommand(options, daemon, deps.DevRunner))
	root.AddCommand(newFanoutCommand(options, daemon, deps.DevRunner))
	root.AddCommand(newAttachCommand(options, daemon))

	// Standard CLI utilities.
	root.AddCommand(newVersionCommand(options, info))
	root.AddCommand(newInternalCommand())
	root.AddCommand(newCompletionCommand(root))
	// Legacy top-level plumbing commands remain mounted with Hidden: true for compatibility
	// until Wave 4's sw rename so existing scripts, Makefile targets, and skills resolve cleanly.
	legacyCommands := []*cobra.Command{
		newUpdateCommand(options, deps.Updater),
		newConfigCommand(options, deps.ResolveConfig),
		newRollbackCommand(options, deps.Updater),
		newMachineCommand(options, deps.Machine, deps.RepositoryPicker, daemon),
		newAWSCommand(options, daemon),
		newAccountsCommand(options, daemon),
		newPipelinesCommand(options, daemon),
		newAccessCommand(options, daemon),
		newIngressCommand(options, daemon),
		newPoolCommand(options, daemon),
		newComputeCommand(options, daemon),
		newAuthCommand(options, daemon),
		newConnectCommand(options, daemon),
		newHostCommand(options, daemon),
		newDaemonCommand(options, daemon),
		newDevicesCommand(options, daemon),
		newOperationCommand(options, daemon),
		newGenerationsCommand(options, daemon),
		newOwnershipCommand(options, daemon),
		newReadinessCommand(options, daemon),
		newAgentCommand(options, daemon),
		newMCPCommand(daemon),
		newViewCommand(options, daemon),
		newExecCommand(options, daemon),
		newEnvCommand(options, daemon),
		newDevCommand(options, daemon, deps.DevRunner, deps.Updater),
		newOffloadCommand(options, daemon, deps.DevRunner),
		newSkillsCommand(options, daemon),
		newSecretsCommand(options, daemon),
		newVPNCommand(options, daemon),
		newGatewayCommand(options, daemon, func() string {
			return resolveBackendName(options.backend, options.config.Backend, os.LookupEnv)
		}),
		newFleetCommand(options, deps.Fleet, daemon),
		newDashboardCommand(options, deps.Fleet, daemon, info, dashboardIntegrations(deps)),
		newTransferCommand(options, daemon),
		newArtifactsCommand(options, daemon),
	}
	for _, c := range legacyCommands {
		c.Hidden = true
		root.AddCommand(c)
	}
	// Resolve and freeze startup Context AFTER all built-in + legacy commands and flags
	// are mounted on root so pflag discovery accurately distinguishes flag values (e.g.
	// `--dir --context=beta`) from top-level flags before registry mounting runs.
	daemon.contextName = options.initStartupContext(root, deps)
	if deps.MountRegistry && !shouldSkipRegistryMount(root, deps) {
		mountRegistryCommands(context.Background(), root, options, daemon, deps.RegistryCachePath)
		if finalCtx := options.recheckPostMountContext(root, deps); finalCtx != daemon.contextName {
			unmountDynamicCommands(root)
			daemon.contextName = finalCtx
			mountRegistryCommands(context.Background(), root, options, daemon, deps.RegistryCachePath)
		}
	}
	installUsageErrors(root)
	return root
}

// shouldSkipRegistryMount reports whether startup can skip mountRegistryCommands's
// synchronous swd dial because the invocation targets a built-in static command or
// static root utility (--version, --help, help <static-cmd>, completion).
func shouldSkipRegistryMount(root *cobra.Command, deps Dependencies) bool {
	if root == nil {
		return false
	}
	rawArgs := deps.StartupArgs
	if rawArgs == nil {
		if len(os.Args) <= 1 {
			return false
		}
		rawArgs = RewriteShorthand(os.Args[1:])
	} else {
		rawArgs = RewriteShorthand(rawArgs)
	}
	if len(rawArgs) == 0 {
		return false
	}
	flags := pflag.NewFlagSet("registry-skip", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cloneCommandFlags(flags, []*cobra.Command{root}, root)

	// Check for static root flags (--help / -h / --version) before the first positional argument.
	var positionals []string
	for i := 0; i < len(rawArgs); i++ {
		s := rawArgs[i]
		switch {
		case s == "--":
			i = len(rawArgs)
		case (s == "-h" || s == "--help" || s == "--version") && len(positionals) == 0:
			return true
		case strings.HasPrefix(s, "--") && !strings.Contains(s, "=") && !flagHasNoOptDefVal(s[2:], flags):
			i++
		case strings.HasPrefix(s, "-") && !strings.Contains(s, "=") && len(s) == 2 && !shortFlagHasNoOptDefVal(s[1:], flags):
			i++
		case s != "" && !strings.HasPrefix(s, "-"):
			positionals = append(positionals, s)
		}
	}
	if len(positionals) == 0 {
		return false
	}
	first := positionals[0]
	// Network setup is built in, but verify and other network commands come from the registry.
	if first == "network" {
		return len(positionals) > 1 && positionals[1] == "setup"
	}
	if first == "help" && len(positionals) > 1 && positionals[1] == "network" {
		return len(positionals) > 2 && positionals[2] == "setup"
	}
	if strings.HasPrefix(first, "__complete") {
		return false
	}
	if first == "completion" {
		return true
	}
	if first == "help" {
		return len(positionals) == 1 || findDirectChild(root, positionals[1]) != nil
	}
	if findDirectChild(root, first) == nil {
		return false
	}
	target, remaining, ancestors := cobraFindTarget(root, rawArgs)
	if target == root {
		return false
	}
	if target.Runnable() {
		return true
	}
	return !hasUnmatchedSubcommandToken(remaining, ancestors, target)
}

// RewriteShorthand expands `forge 8920 frontend dev` into the canonical run command.
// The machine must be the first argument so global flags remain unambiguous.
func RewriteShorthand(args []string) []string {
	result := append([]string(nil), args...)
	if len(result) > 0 && reference.IsMachineShorthand(result[0]) {
		result = append([]string{"run"}, result...)
	}
	return result
}

type nilReader struct{}

func (nilReader) Read([]byte) (int, error) { return 0, io.EOF }

const (
	backendApple       = "apple"
	backendFirecracker = "firecracker"
)

// resolveBackendName picks the display backend name from CLI flag, environment,
// config, or host OS without importing any runtime provider package.
func resolveBackendName(flagVal, cfgVal string, lookupEnv func(string) (string, bool)) string {
	for _, raw := range []string{flagVal, func() string { v, _ := lookupEnv("SOMEWHERE_BACKEND"); return v }(), cfgVal} {
		if name := strings.ToLower(strings.TrimSpace(raw)); name != "" && name != "auto" {
			return name
		}
	}
	if runtime.GOOS == "darwin" {
		return backendApple
	}
	return backendFirecracker
}

// encodedData reports a JSON or YAML document format; quiet is structured but
// prints bare values rather than a document.
func encodedData(format output.Format) bool {
	return format == output.JSON || format == output.YAML
}

func structured(format output.Format) bool {
	return format == output.JSON || format == output.YAML || format == output.Quiet
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
