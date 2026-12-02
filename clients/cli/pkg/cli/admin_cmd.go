package cli

import (
	"encoding/json"
	"io"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/spf13/cobra"
)

func newAdminCommand(options *globalOptions, deps Dependencies, daemon daemonPaths, info version.Info) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "admin",
		GroupID: groupAdmin,
		Short:   "Host, daemon, bundle, fleet, MCP, skills, claim, and plumbing administration",
		Long: "Grouped administrative and plumbing commands kept off the 12-verb day-to-day CLI surface: " +
			"daemon, bundle, host, fleet, mcp, skills, claim, update, rollback, config, operation, view, " +
			"dashboard, access, accounts, ingress, pool, vpn, and gateway.",
		Args: cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
	}

	cmd.AddCommand(
		newDaemonCommand(options, daemon),
		newAdminBundleCommand(options, daemon),
		newHostCommand(options, daemon),
		newFleetCommand(options, deps.Fleet, daemon),
		newMCPCommand(daemon),
		newSkillsCommand(options, daemon),
		newAdminClaimCommand(options, daemon),
		newUpdateCommand(options, deps.Updater),
		newRollbackCommand(options, deps.Updater),
		newConfigCommand(options, deps.ResolveConfig),
		newOperationCommand(options, daemon),
		newViewCommand(options, daemon),
		newDashboardCommand(options, deps.Fleet, daemon, info, dashboardIntegrations(deps)),
		newAccessCommand(options, daemon),
		newAccountsCommand(options, daemon),
		newIngressCommand(options, daemon),
		newPoolCommand(options, daemon),
		newVPNCommand(options, daemon),
		newGatewayCommand(options, daemon, func() string {
			return resolveBackendName(options.backend, options.config.Backend, os.LookupEnv)
		}),
	)
	return cmd
}

func newAdminBundleCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bundle",
		Short: "Search, install, sign, lock, update, and roll back capability and provider bundles",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
	}
	var instance string
	var untrusted bool
	installCmd := &cobra.Command{
		Use:   "install [directory]",
		Short: "Install a bundle beside ~/.config/somewhere/config.toml",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			if untrusted {
				return providerInstallUntrusted(cmd.Context(), cmd.OutOrStdout(), options, dir)
			}
			return providerInstall(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), options, dir, instance)
		},
	}
	installCmd.Flags().StringVar(&instance, "instance", "", "Instance ID to register in ~/.config/somewhere/config.toml")
	installCmd.Flags().BoolVar(&untrusted, "untrusted", false, "Install a prebuilt signed third-party bundle with trust untrusted")

	cmd.AddCommand(
		installCmd,
		newProviderSearchCommand(options),
		newProviderOutdatedCommand(options),
		newProviderUpdateCommand(options, daemon),
		newProviderRollbackCommand(options, daemon),
		newProviderLockCommand(options),
		newProviderSignCommand(),
		newProviderSignerCommand(options),
	)
	return cmd
}

func newAdminClaimCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "claim",
		Short: "Assert, retract, and list principal claims in swd's claims View",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
	}
	cmd.AddCommand(
		newAdminClaimAssertCommand(options, daemon),
		newAdminClaimRetractCommand(options, daemon),
		newAdminClaimListCommand(options, daemon),
	)
	return cmd
}

func newAdminClaimAssertCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		objectJSON string
		valueStr   string
		note       string
		key        string
		noWait     bool
	)
	cmd := &cobra.Command{
		Use:   "assert <subject> <type> [value]",
		Short: "Assert a principal claim via claims.assert.v1",
		Args:  cobra.RangeArgs(2, 3),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			var obj map[string]any
			if strings.TrimSpace(objectJSON) != "" {
				if err := json.Unmarshal([]byte(objectJSON), &obj); err != nil {
					return printRefusal(cmd, options.format, clierror.New("SW_CLAIM_OBJECT_INVALID", "--object must be a JSON object").WithCause(err))
				}
			} else {
				val := valueStr
				if val == "" && len(args) == 3 {
					val = args[2]
				}
				if strings.TrimSpace(val) == "" {
					return printRefusal(cmd, options.format, clierror.New("SW_CLAIM_VALUE_REQUIRED", "pass a claim value argument, --value, or --object JSON"))
				}
				obj = map[string]any{"kind": "value", "value": val}
			}
			payload := map[string]any{
				"subject": args[0],
				"type":    args[1],
				"object":  obj,
			}
			if strings.TrimSpace(note) != "" {
				payload["note"] = strings.TrimSpace(note)
			}
			return runDynamicCapability(cmd, options, daemon, capability.ClaimsAssertV1, key, noWait, nil, payload)
		},
	}
	cmd.Flags().StringVar(&objectJSON, "object", "", "Explicit tagged ClaimObject JSON")
	cmd.Flags().StringVar(&valueStr, "value", "", "Shorthand string value for a value ClaimObject")
	cmd.Flags().StringVar(&note, "note", "", "Optional short note attached to the claim")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newAdminClaimRetractCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		objectJSON string
		valueStr   string
		key        string
		noWait     bool
	)
	cmd := &cobra.Command{
		Use:   "retract <subject> <type> [value]",
		Short: "Retract your own principal claim via claims.retract.v1",
		Args:  cobra.RangeArgs(2, 3),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			payload := map[string]any{
				"subject": args[0],
				"type":    args[1],
			}
			if strings.TrimSpace(objectJSON) != "" {
				var obj map[string]any
				if err := json.Unmarshal([]byte(objectJSON), &obj); err != nil {
					return printRefusal(cmd, options.format, clierror.New("SW_CLAIM_OBJECT_INVALID", "--object must be a JSON object").WithCause(err))
				}
				payload["object"] = obj
			} else {
				val := valueStr
				if val == "" && len(args) == 3 {
					val = args[2]
				}
				if strings.TrimSpace(val) != "" {
					payload["object"] = map[string]any{"kind": "value", "value": val}
				}
			}
			return runDynamicCapability(cmd, options, daemon, capability.ClaimsRetractV1, key, noWait, nil, payload)
		},
	}
	cmd.Flags().StringVar(&objectJSON, "object", "", "Explicit tagged ClaimObject JSON")
	cmd.Flags().StringVar(&valueStr, "value", "", "Shorthand string value for a value ClaimObject")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newAdminClaimListCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List claims from swd's claims View",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, daemon, viewClaims, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return printObserved(cmd, options.format, view, func(w io.Writer) error {
				return renderViewRowsTable(w, options.noColor, view.Rows, nil)
			})
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to refresh the claims View")
	return cmd
}
