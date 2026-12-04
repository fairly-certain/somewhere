package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/spf13/cobra"
)

type contextListRow struct {
	Name              string   `json:"name" yaml:"name"`
	Active            bool     `json:"active" yaml:"active"`
	Default           bool     `json:"default" yaml:"default"`
	Blueprint         string   `json:"blueprint,omitempty" yaml:"blueprint,omitempty"`
	Directory         string   `json:"directory,omitempty" yaml:"directory,omitempty"`
	VPNMode           string   `json:"vpn_mode" yaml:"vpn_mode"`
	VPNProfile        string   `json:"vpn_profile,omitempty" yaml:"vpn_profile,omitempty"`
	Providers         []string `json:"providers,omitempty" yaml:"providers,omitempty"`
	AccountsNamespace string   `json:"accounts_namespace" yaml:"accounts_namespace"`
	Destinations      []string `json:"destinations,omitempty" yaml:"destinations,omitempty"`
	BundlesLock       string   `json:"bundles_lock" yaml:"bundles_lock"`
}

type contextStatusReport struct {
	Name              string               `json:"name" yaml:"name"`
	Source            config.ContextSource `json:"source" yaml:"source"`
	BlueprintPath     string               `json:"blueprint_path,omitempty" yaml:"blueprint_path,omitempty"`
	Directory         string               `json:"directory,omitempty" yaml:"directory,omitempty"`
	VPNMode           string               `json:"vpn_mode" yaml:"vpn_mode"`
	VPNProfile        string               `json:"vpn_profile,omitempty" yaml:"vpn_profile,omitempty"`
	Providers         []string             `json:"providers,omitempty" yaml:"providers,omitempty"`
	AccountsNamespace string               `json:"accounts_namespace" yaml:"accounts_namespace"`
	Destinations      []string             `json:"destinations,omitempty" yaml:"destinations,omitempty"`
	BundlesLock       string               `json:"bundles_lock" yaml:"bundles_lock"`
	WorkspaceDir      string               `json:"workspace_dir,omitempty" yaml:"workspace_dir,omitempty"`
}

func resolveCLIContextPaths(options *globalOptions) (configPath, configDir, cwd string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", "", clierror.New("SW_HOME_UNAVAILABLE", "cannot determine user home").WithCause(err)
	}
	configPath = strings.TrimSpace(options.configPath)
	if configPath == "" {
		configPath = config.GlobalPath(home)
		configDir = config.ConfigDir(home)
	} else {
		configDir = filepath.Dir(configPath)
	}
	cwd, _ = os.Getwd()
	return configPath, configDir, cwd, nil
}

func loadContextConfig(options *globalOptions) (config.Config, error) {
	opts := config.Options{Guest: role.Current() == role.Guest}
	if strings.TrimSpace(options.configPath) != "" {
		opts.ExplicitPath = options.configPath
		opts.GlobalPath = os.DevNull
	}
	return config.Load(opts)
}

// activeContextNote resolves the active context name for cwd without mutating
// any configuration or state, and reports whether a non-default context is
// active in a directory with no project manifest (somewhere.toml or
// somewhere.env.ts).
func activeContextNote(cwd string) (ctxName string, unboundNonDefault bool) {
	return activeContextNoteFor(nil, daemonPaths{}, cwd)
}

func activeContextNoteFor(cmd *cobra.Command, daemon daemonPaths, cwd string) (ctxName string, unboundNonDefault bool) {
	workDir := strings.TrimSpace(cwd)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	ctxName = strings.TrimSpace(daemon.resolveContextAtDir(cmd, workDir))
	if ctxName == "" {
		ctxName = "default"
	}
	if ctxName == "default" {
		return ctxName, false
	}
	discovered, err := config.DiscoverProjectManifest(workDir)
	if err == nil && discovered != nil {
		return ctxName, false
	}
	return ctxName, true
}

func newContextCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "context",
		Short:       "List, switch, create, and inspect Somewhere workspace contexts",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
	}
	cmd.AddCommand(
		newContextListCommand(options),
		newContextUseCommand(options, daemon),
		newContextCreateCommand(options, daemon),
		newContextStatusCommand(options),
	)
	return cmd
}

// refreshDaemonContextsBestEffort asks a running swd to re-observe config.toml via
// host.contexts.observe.v1 so its live AllowedContexts allow-list immediately includes
// newly created or activated contexts without restarting swd. Silently skips when swd
// is offline so offline context management still succeeds.
func refreshDaemonContextsBestEffort(ctx context.Context, daemon daemonPaths) {
	socket := daemon.socket
	if socket == "" {
		socket = contract.DefaultSocket()
	}
	if _, err := os.Stat(socket); err != nil {
		return
	}
	intents := daemon.intents
	if intents == "" {
		intents = defaultIntentDir()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	refreshCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	access := newDaemonAccess(socket, intents, io.Discard)
	access.client.retry = 0
	key, err := newIntentKey()
	if err != nil {
		return
	}
	op, _, authority, err := access.submitRoot(refreshCtx, capability.HostContextsObserveV1, key, false, map[string]any{})
	if err != nil || terminal(op.State) {
		return
	}
	_, _ = followWithApproval(refreshCtx, nil, access.client, op.ID, authority, nil)
}

func newContextListCommand(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:         "list",
		Aliases:     []string{"ls"},
		Short:       "List configured workspace contexts and highlight the active one",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, configDir, cwd, err := resolveCLIContextPaths(options)
			if err != nil {
				return err
			}
			cfg, err := loadContextConfig(options)
			if err != nil {
				return err
			}
			resolved, err := config.ResolveContext(options.contextName, os.Getenv("SOMEWHERE_CONTEXT"), cwd, configDir, cfg)
			if err != nil {
				return err
			}
			names := make([]string, 0, len(cfg.Contexts))
			for name := range cfg.Contexts {
				names = append(names, name)
			}
			sort.Strings(names)
			rows := make([]contextListRow, 0, len(names))
			for _, name := range names {
				ctx := cfg.Contexts[name]
				rows = append(rows, contextListRow{
					Name:              name,
					Active:            name == resolved.Name,
					Default:           name == cfg.DefaultContext,
					Blueprint:         ctx.Blueprint,
					Directory:         ctx.Directory,
					VPNMode:           ctx.VPN.EffectiveMode(),
					VPNProfile:        ctx.VPN.Profile,
					Providers:         ctx.Providers,
					AccountsNamespace: ctx.EffectiveAccountsNamespace(name),
					Destinations:      ctx.Destinations,
					BundlesLock:       ctx.EffectiveBundlesLock(name, configDir),
				})
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, rows)
			}
			out := cmd.OutOrStdout()
			if len(rows) == 0 {
				_, _ = fmt.Fprintf(out, "No contexts defined in ~/.config/somewhere/config.toml (active: %s via %s)\n", resolved.Name, resolved.Source)
				return nil
			}
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "ACTIVE\tNAME\tVPN\tNAMESPACE\tPROVIDERS\tBLUEPRINT")
			for _, row := range rows {
				marker := ""
				if row.Active {
					marker = "*"
				}
				vpn := row.VPNMode
				if row.VPNProfile != "" {
					vpn += ":" + row.VPNProfile
				}
				providers := "any"
				if len(row.Providers) > 0 {
					providers = strings.Join(row.Providers, ",")
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", marker, row.Name, vpn, row.AccountsNamespace, providers, row.Blueprint)
			}
			return w.Flush()
		},
	}
}

func newContextUseCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:         "use <name>",
		Short:       "Persist the active workspace context in <config_dir>/active-context",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if !config.ValidContextName(name) {
				return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("invalid context name %q (must match ^[a-z][a-z0-9-]{0,62}$)", name))
			}
			_, configDir, _, err := resolveCLIContextPaths(options)
			if err != nil {
				return err
			}
			cfg, err := loadContextConfig(options)
			if err != nil {
				return err
			}
			if len(cfg.Contexts) > 0 {
				if _, ok := cfg.Contexts[name]; !ok {
					return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("context %q is not defined in config.toml", name))
				}
			}
			writtenPath, err := config.WriteActiveContext(configDir, name)
			if err != nil {
				return err
			}
			refreshDaemonContextsBestEffort(cmd.Context(), daemon)
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, map[string]string{
					"context": name,
					"path":    writtenPath,
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Active context set to %s (%s)\n", name, writtenPath)
			return err
		},
	}
}

func newContextCreateCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		blueprint         string
		directory         string
		vpnMode           string
		vpnProfile        string
		providers         []string
		destinations      []string
		accountsNamespace string
		bundlesLock       string
		workspaceDir      string
		setDefault        bool
	)
	cmd := &cobra.Command{
		Use:         "create <name>",
		Short:       "Add a new workspace context to config.toml while preserving comments",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			configPath, _, _, err := resolveCLIContextPaths(options)
			if err != nil {
				return err
			}
			ctxCfg := config.ContextConfig{
				Blueprint:         strings.TrimSpace(blueprint),
				Directory:         strings.TrimSpace(directory),
				VPN:               config.ContextVpnConfig{Mode: strings.TrimSpace(vpnMode), Profile: strings.TrimSpace(vpnProfile)},
				Providers:         providers,
				BundlesLock:       strings.TrimSpace(bundlesLock),
				AccountsNamespace: strings.TrimSpace(accountsNamespace),
				Destinations:      destinations,
				WorkspaceDir:      strings.TrimSpace(workspaceDir),
			}
			if err := config.CreateContext(configPath, name, ctxCfg, setDefault); err != nil {
				return err
			}
			refreshDaemonContextsBestEffort(cmd.Context(), daemon)
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, map[string]any{
					"name":        name,
					"config_path": configPath,
					"default":     setDefault,
					"context":     ctxCfg,
				})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Created context %s in %s\n", name, configPath)
			return err
		},
	}
	cmd.Flags().StringVar(&blueprint, "blueprint", "", "Path to the context's somewhere.env.ts blueprint")
	cmd.Flags().StringVar(&directory, "directory", "", "Project directory bound to this context")
	cmd.Flags().StringVar(&vpnMode, "vpn-mode", "", "VPN mode: none, external, or managed")
	cmd.Flags().StringVar(&vpnProfile, "vpn-profile", "", "VPN profile name when vpn-mode is external or managed")
	cmd.Flags().StringSliceVar(&providers, "provider", nil, "Allowed provider instance ID (repeatable)")
	cmd.Flags().StringSliceVar(&destinations, "destination", nil, "Allowed Track D2 destination name (repeatable)")
	cmd.Flags().StringVar(&accountsNamespace, "accounts-namespace", "", "Accounts/secrets namespace (defaults to context name)")
	cmd.Flags().StringVar(&bundlesLock, "bundles-lock", "", "Path to this context's bundles.lock")
	cmd.Flags().StringVar(&workspaceDir, "workspace-dir", "", "Workspace directory override for this context")
	cmd.Flags().BoolVar(&setDefault, "default", false, "Set default_context to this context")
	return cmd
}

func newContextStatusCommand(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:         "status",
		Short:       "Show the resolved active context, source layer, and effective boundaries",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, configDir, cwd, err := resolveCLIContextPaths(options)
			if err != nil {
				return err
			}
			cfg, err := loadContextConfig(options)
			if err != nil {
				return err
			}
			resolved, err := config.ResolveContext(options.contextName, os.Getenv("SOMEWHERE_CONTEXT"), cwd, configDir, cfg)
			if err != nil {
				return err
			}
			report := contextStatusReport{
				Name:              resolved.Name,
				Source:            resolved.Source,
				BlueprintPath:     resolved.BlueprintPath,
				VPNMode:           config.ContextVPNModeNone,
				AccountsNamespace: resolved.Name,
				BundlesLock:       filepath.Join(configDir, "contexts", resolved.Name, "bundles.lock"),
			}
			if resolved.Config != nil {
				report.Directory = resolved.Config.Directory
				report.VPNMode = resolved.Config.VPN.EffectiveMode()
				report.VPNProfile = resolved.Config.VPN.Profile
				report.Providers = resolved.Config.Providers
				report.AccountsNamespace = resolved.Config.EffectiveAccountsNamespace(resolved.Name)
				report.Destinations = resolved.Config.Destinations
				report.BundlesLock = resolved.Config.EffectiveBundlesLock(resolved.Name, configDir)
				report.WorkspaceDir = resolved.Config.WorkspaceDir
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, report)
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintf(w, "context:\t%s\n", report.Name)
			_, _ = fmt.Fprintf(w, "source:\t%s\n", report.Source)
			_, _ = fmt.Fprintf(w, "accounts_namespace:\t%s\n", report.AccountsNamespace)
			_, _ = fmt.Fprintf(w, "bundles_lock:\t%s\n", report.BundlesLock)
			_, _ = fmt.Fprintf(w, "vpn_mode:\t%s\n", report.VPNMode)
			if report.VPNProfile != "" {
				_, _ = fmt.Fprintf(w, "vpn_profile:\t%s\n", report.VPNProfile)
			}
			if report.BlueprintPath != "" {
				_, _ = fmt.Fprintf(w, "blueprint:\t%s\n", report.BlueprintPath)
			}
			if report.Directory != "" {
				_, _ = fmt.Fprintf(w, "directory:\t%s\n", report.Directory)
			}
			if len(report.Providers) > 0 {
				_, _ = fmt.Fprintf(w, "providers:\t%s\n", strings.Join(report.Providers, ", "))
			}
			if len(report.Destinations) > 0 {
				_, _ = fmt.Fprintf(w, "destinations:\t%s\n", strings.Join(report.Destinations, ", "))
			}
			return w.Flush()
		},
	}
}
