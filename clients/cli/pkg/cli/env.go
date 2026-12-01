package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type blueprintRunOptions struct {
	Blueprint string
	Action    string
	Provider  string
	Machine   string
	StateDir  string
}

func newEnvCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "env",
		Short: "Reconcile declarative TypeScript environment blueprints (somewhere.env.ts) through swd",
		Long: "Run declarative @somewhere/alchemy blueprints (somewhere.env.ts, blueprints/starter.env.ts, " +
			"blueprints/starter-vite.env.ts) against the local swd daemon socket.",
		Args: cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
	}
	cmd.AddCommand(
		newEnvActionCommand("diff", "Preview planned resource changes for a blueprint", options, daemon),
		newEnvActionCommand("up", "Create or update resources declared by a blueprint", options, daemon),
		newEnvActionCommand("down", "Tear down resources tracked by a blueprint in reverse order", options, daemon),
	)
	return cmd
}

func newEnvActionCommand(action, short string, options *globalOptions, daemon daemonPaths) *cobra.Command {
	var provider, machineName, stateDir string
	cmd := &cobra.Command{
		Use:   action + " [blueprint]",
		Short: short,
		Args:  cobra.MaximumNArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			bp := ""
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				bp = args[0]
			}
			selectedProvider := strings.TrimSpace(provider)
			if selectedProvider == "" {
				selectedProvider = strings.TrimSpace(options.backend)
			}
			return runBlueprint(cmd, options, daemon, blueprintRunOptions{
				Blueprint: bp,
				Action:    action,
				Provider:  selectedProvider,
				Machine:   strings.TrimSpace(machineName),
				StateDir:  strings.TrimSpace(stateDir),
			})
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "Target compute provider (firecracker, apple, docker, boxlite, podman, boat, exe, daytona, e2b, instabox, vercel, modal, gcp, fly-machines, auto)")
	cmd.Flags().StringVar(&machineName, "machine", "", "Target machine or ticket name (sets SOMEWHERE_MACHINE)")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "Override @somewhere/alchemy state store directory")
	return cmd
}

// resolveBlueprintPath resolves an explicit path, a repo-local blueprints/<name>.env.ts
// shorthand (e.g. "starter" or "somewhere-dev"), or ./somewhere.env.ts.
func resolveBlueprintPath(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		cleaned = "somewhere.env.ts"
	}
	candidates := []string{cleaned}
	if !strings.HasSuffix(cleaned, ".ts") && !strings.ContainsRune(cleaned, filepath.Separator) {
		candidates = append(candidates, filepath.Join("blueprints", cleaned+".env.ts"))
		if root, err := sdkCheckout(""); err == nil {
			candidates = append(candidates, filepath.Join(root, "blueprints", cleaned+".env.ts"))
		}
	}
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() {
			abs, absErr := filepath.Abs(candidate)
			if absErr == nil {
				return abs, nil
			}
			return candidate, nil
		}
	}
	return "", clierror.New("SW_BLUEPRINT_NOT_FOUND", fmt.Sprintf("blueprint %q was not found", raw)).
		WithHint("Pass a path to a .env.ts file, or a built-in name such as `starter` or `somewhere-dev`.")
}

func runBlueprint(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, req blueprintRunOptions) error {
	resolvedCtx, configDir, err := resolveBlueprintContext(options)
	if err != nil {
		return err
	}
	effectiveProvider := strings.TrimSpace(req.Provider)
	if effectiveProvider == "" {
		effectiveProvider = strings.TrimSpace(os.Getenv("SOMEWHERE_PROVIDER"))
	}
	if resolvedCtx.Config != nil && effectiveProvider != "" && effectiveProvider != "auto" {
		boundary := config.NewContextBoundary(resolvedCtx.Name, *resolvedCtx.Config)
		if err := boundary.CheckProvider(effectiveProvider); err != nil {
			return err
		}
	}

	requestedBP := strings.TrimSpace(req.Blueprint)
	if requestedBP == "" {
		if resolvedCtx.BlueprintPath != "" {
			requestedBP = resolvedCtx.BlueprintPath
		} else {
			requestedBP = "somewhere.env.ts"
		}
	}
	bpPath, err := resolveBlueprintPath(requestedBP)
	if err != nil {
		return err
	}
	bunPath, err := findBunBinary()
	if err != nil {
		return clierror.New("SW_BUN_MISSING", err.Error()).
			WithHint("Install Bun (https://bun.sh) to execute TypeScript environment blueprints.")
	}

	argv := []string{"run", bpPath, "--action", req.Action}
	if options.format == output.JSON {
		argv = append(argv, "--json")
	}
	if req.StateDir != "" {
		argv = append(argv, "--state-dir", req.StateDir)
	}
	if daemon.socket != "" {
		argv = append(argv, "--socket", daemon.socket)
	}

	//nolint:forbidigo // debt(process): invokes Bun to run the user-selected forge.env.ts blueprint against forged.
	proc := exec.CommandContext(cmd.Context(), bunPath, argv...) // #nosec G204 -- bunPath is resolved from PATH/$HOME/.bun/bin and bpPath is stat-verified.
	proc.Stdout = cmd.OutOrStdout()
	proc.Stderr = cmd.ErrOrStderr()
	proc.Stdin = cmd.InOrStdin()
	env := os.Environ()
	env = setEnvVar(env, "SOMEWHERE_ENV_ACTION", req.Action)
	env = setEnvVar(env, "SOMEWHERE_CONTEXT", resolvedCtx.Name)
	if resolvedCtx.Config != nil {
		env = setEnvVar(env, "SOMEWHERE_ACCOUNTS_NAMESPACE", resolvedCtx.Config.EffectiveAccountsNamespace(resolvedCtx.Name))
		env = setEnvVar(env, "SOMEWHERE_BUNDLES_LOCK", resolvedCtx.Config.EffectiveBundlesLock(resolvedCtx.Name, configDir))
		if resolvedCtx.Config.VPN.EffectiveMode() != config.ContextVPNModeNone && strings.TrimSpace(resolvedCtx.Config.VPN.Profile) != "" {
			env = setEnvVar(env, "SOMEWHERE_VPN_PROFILE", strings.TrimSpace(resolvedCtx.Config.VPN.Profile))
		} else {
			env = unsetEnvVar(env, "SOMEWHERE_VPN_PROFILE")
		}
	} else {
		env = setEnvVar(env, "SOMEWHERE_ACCOUNTS_NAMESPACE", resolvedCtx.Name)
		env = setEnvVar(env, "SOMEWHERE_BUNDLES_LOCK", filepath.Join(configDir, "contexts", resolvedCtx.Name, "bundles.lock"))
	}
	if daemon.socket != "" {
		env = setEnvVar(env, "SOMEWHERE_SOCKET", daemon.socket)
	}
	if req.Provider != "" {
		env = setEnvVar(env, "SOMEWHERE_PROVIDER", req.Provider)
	}
	if req.Machine != "" {
		env = setEnvVar(env, "SOMEWHERE_MACHINE", req.Machine)
	}
	if req.StateDir != "" {
		env = setEnvVar(env, "SOMEWHERE_ALCHEMY_STATE_DIR", req.StateDir)
	}
	if options.format == output.JSON {
		env = setEnvVar(env, "SOMEWHERE_ENV_FORMAT", "json")
	}
	proc.Env = env

	if err := proc.Run(); err != nil {
		return clierror.New("SW_BLUEPRINT_FAILED", fmt.Sprintf("blueprint %s (%s) failed: %v", filepath.Base(bpPath), req.Action, err)).WithCause(err)
	}
	return nil
}

func resolveBlueprintContext(options *globalOptions) (config.ResolvedContext, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	configDir := config.ConfigDir(home)
	if strings.TrimSpace(options.configPath) != "" {
		configDir = filepath.Dir(options.configPath)
	}
	cfg := options.config
	if strings.TrimSpace(options.configPath) != "" {
		loaded, loadErr := loadContextConfig(options)
		if loadErr != nil {
			return config.ResolvedContext{}, "", loadErr
		}
		cfg = loaded
	}
	cwd, _ := os.Getwd()
	resolved, err := config.ResolveContext(options.contextName, os.Getenv("SOMEWHERE_CONTEXT"), cwd, configDir, cfg)
	if err != nil {
		return config.ResolvedContext{}, "", err
	}
	return resolved, configDir, nil
}

func setEnvVar(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return append(out, prefix+value)
}

func unsetEnvVar(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return out
}

// findBunBinary locates `bun` on PATH or under $HOME/.bun/bin/bun.
func findBunBinary() (string, error) {
	if p, err := exec.LookPath("bun"); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidate := filepath.Join(home, ".bun", "bin", "bun")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("bun is not installed on PATH or in ~/.bun/bin/bun")
}

// blueprintHookForDynamicStart executes a blueprint when `forge work start --blueprint <path>` is passed.
func blueprintHookForDynamicStart(ctx context.Context, cmd *cobra.Command, options *globalOptions, daemon daemonPaths, blueprint string, arguments map[string]any) error {
	_ = ctx
	machineName, _ := arguments["machine"].(string)
	if machineName == "" {
		machineName, _ = arguments["ticket"].(string)
	}
	return runBlueprint(cmd, options, daemon, blueprintRunOptions{
		Blueprint: blueprint,
		Action:    "up",
		Provider:  strings.TrimSpace(options.backend),
		Machine:   strings.TrimSpace(machineName),
	})
}
