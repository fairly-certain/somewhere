package cli

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

const (
	defaultIngressShareProvider = "tailscale-serve"
	defaultIngressShareScope    = "tailnet"
	defaultIngressShareTTL      = time.Hour
	minIngressShareTTL          = time.Minute
	maxIngressShareTTL          = 24 * time.Hour
)

type ingressActiveShare struct {
	Key               string `json:"key" yaml:"key"`
	ShareID           string `json:"share_id" yaml:"share_id"`
	Authority         string `json:"authority" yaml:"authority"`
	Machine           string `json:"machine" yaml:"machine"`
	MachineGeneration string `json:"machine_generation,omitempty" yaml:"machine_generation,omitempty"`
	Service           string `json:"service" yaml:"service"`
	Port              int    `json:"port" yaml:"port"`
	Provider          string `json:"provider" yaml:"provider"`
	Scope             string `json:"scope" yaml:"scope"`
	URL               string `json:"url" yaml:"url"`
	HTTPSPort         *int   `json:"https_port,omitempty" yaml:"https_port,omitempty"`
	CreatedAt         string `json:"created_at" yaml:"created_at"`
	ExpiresAt         string `json:"expires_at" yaml:"expires_at"`
	BlockDevPaths     bool   `json:"block_dev_paths" yaml:"block_dev_paths"`
	Stale             bool   `json:"stale,omitempty" yaml:"stale,omitempty"`
}

type ingressShareResult struct {
	Share ingressActiveShare   `json:"share" yaml:"share"`
	Rows  []ingressActiveShare `json:"rows" yaml:"rows"`
}

type ingressForkShareResult struct {
	SourceMachine       string               `json:"source_machine" yaml:"source_machine"`
	Copy                string               `json:"copy" yaml:"copy"`
	RevokedDestinations []string             `json:"revoked_destinations" yaml:"revoked_destinations"`
	Share               ingressActiveShare   `json:"share" yaml:"share"`
	Rows                []ingressActiveShare `json:"rows" yaml:"rows"`
}

type ingressRevokeResult struct {
	ShareID             string               `json:"share_id" yaml:"share_id"`
	Revoked             bool                 `json:"revoked" yaml:"revoked"`
	Rows                []ingressActiveShare `json:"rows" yaml:"rows"`
	ExternalRevokeError string               `json:"external_revoke_error,omitempty" yaml:"external_revoke_error,omitempty"`
}

func newIngressShareCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		port           int
		ttlRaw         string
		provider       string
		scope          string
		allowDevPaths  bool
		forkCopy       bool
		forkName       string
		forkInstance   string
		revokeAccess   []string
		keepCheckpoint bool
		key            string
		noWait         bool
		planOnly       bool
		applyPlan      string
	)
	cmd := &cobra.Command{
		Use:   "share <machine> [service]",
		Short: "Expose a running local machine's service over a time-bounded, Generation-fenced HTTPS share",
		Long: "Submits ingress.share.v1 (or ingress.fork-share.v1 with --fork) to swd to create a guarded\n" +
			"loopback forwarder and expose it through an ingress provider (Tailscale Serve, dns01-wildcard,\n" +
			"or cloudflare-tunnel). Shares expire automatically after --ttl, invalidate immediately if the\n" +
			"machine is stopped or recreated, and block dev-introspection paths (/.env, /.git, /@vite,\n" +
			"/actuator) by default. Pass --fork (and --revoke-access) to clone the machine into an isolated\n" +
			"copy and strip internal brokered access grants before sharing.",
		Args: cobra.RangeArgs(1, 2),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			expectedPlanHash, err := validatePlanFlags(cmd, planOnly, applyPlan)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			machine := strings.TrimSpace(args[0])
			if machine == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", "machine name must not be empty"))
			}
			service := ""
			if len(args) == 2 {
				service = strings.TrimSpace(args[1])
			}
			if port != 0 && (port < 1024 || port > 65535) {
				return printRefusal(cmd, options.format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("port %d must be between 1024 and 65535", port)))
			}
			ttlSeconds, err := parseIngressShareTTL(ttlRaw)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			normalizedScope := strings.ToLower(strings.TrimSpace(scope))
			if normalizedScope != "tailnet" && normalizedScope != "public" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("unsupported scope %q: expected \"tailnet\" or \"public\"", scope)))
			}
			normalizedProvider := strings.TrimSpace(provider)
			if normalizedProvider == "" {
				normalizedProvider = defaultIngressShareProvider
			}
			arguments := map[string]any{
				"machine":         machine,
				"provider":        normalizedProvider,
				"scope":           normalizedScope,
				"ttl_seconds":     ttlSeconds,
				"block_dev_paths": !allowDevPaths,
			}
			if service != "" {
				arguments["service"] = service
			}
			if port > 0 {
				arguments["port"] = port
			}

			useFork := forkCopy || strings.TrimSpace(forkName) != "" || len(revokeAccess) > 0 || keepCheckpoint
			if useFork {
				copyName := strings.TrimSpace(forkName)
				if copyName == "" {
					copyName = machine + "-share"
				}
				if strings.EqualFold(copyName, machine) {
					return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("--fork-name %q must differ from source machine %q", copyName, machine)))
				}
				arguments["copy"] = copyName
				arguments["keep_checkpoint"] = keepCheckpoint
				if inst := strings.TrimSpace(forkInstance); inst != "" {
					arguments["instance"] = inst
				}
				var cleanedDest []string
				for _, d := range revokeAccess {
					if trimmed := strings.TrimSpace(d); trimmed != "" {
						cleanedDest = append(cleanedDest, trimmed)
					}
				}
				if len(cleanedDest) > 0 {
					arguments["revoke_destinations"] = cleanedDest
				}
				if planOnly || expectedPlanHash != "" {
					plan, replanCmd, planErr := buildIngressSharePlan(cmd, machine, service, capabilityIngressForkShare, arguments, port, ttlSeconds, normalizedProvider, normalizedScope, allowDevPaths, true, copyName, strings.TrimSpace(forkInstance), cleanedDest, keepCheckpoint)
					if planErr != nil {
						return printRefusal(cmd, options.format, planErr)
					}
					if planOnly {
						return renderMutationPlan(cmd, options.format, plan)
					}
					if err := verifyPlanHash(plan, expectedPlanHash, replanCmd); err != nil {
						return printRefusal(cmd, options.format, err)
					}
				}
				settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressForkShare, key, noWait, arguments)
				if err != nil || done {
					return err
				}
				var res ingressForkShareResult
				if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
					return err
				}
				if structured(options.format) {
					return encodeOutput(cmd.OutOrStdout(), options.format, res)
				}
				return renderIngressForkShare(cmd.OutOrStdout(), res)
			}

			if planOnly || expectedPlanHash != "" {
				plan, replanCmd, planErr := buildIngressSharePlan(cmd, machine, service, capabilityIngressShare, arguments, port, ttlSeconds, normalizedProvider, normalizedScope, allowDevPaths, false, "", "", nil, false)
				if planErr != nil {
					return printRefusal(cmd, options.format, planErr)
				}
				if planOnly {
					return renderMutationPlan(cmd, options.format, plan)
				}
				if err := verifyPlanHash(plan, expectedPlanHash, replanCmd); err != nil {
					return printRefusal(cmd, options.format, err)
				}
			}

			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressShare, key, noWait, arguments)
			if err != nil || done {
				return err
			}
			var res ingressShareResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			return renderIngressShare(cmd.OutOrStdout(), res.Share)
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "Explicit declared guest web port (1024..=65535)")
	cmd.Flags().StringVar(&ttlRaw, "ttl", defaultIngressShareTTL.String(), "Share lifetime (1m to 24h, e.g. 30m, 1h, 4h)")
	cmd.Flags().StringVar(&provider, "provider", defaultIngressShareProvider, "Ingress provider kind (tailscale-serve, dns01-wildcard, cloudflare-tunnel, or an enrolled ingress_role bundle)")
	cmd.Flags().StringVar(&scope, "scope", defaultIngressShareScope, "Audience scope: tailnet or public")
	cmd.Flags().BoolVar(&allowDevPaths, "allow-dev-paths", false, "Disable the default dev-introspection path filter (/.env, /.git, /@vite, /actuator)")
	cmd.Flags().BoolVar(&forkCopy, "fork", false, "Fork the machine into an isolated copy (ingress.fork-share.v1) before sharing")
	cmd.Flags().StringVar(&forkName, "fork-name", "", "Name for the isolated forked copy (implies --fork; defaults to <machine>-share)")
	cmd.Flags().StringVar(&forkInstance, "instance", "", "Optional provider instance override when using --fork")
	cmd.Flags().StringSliceVar(&revokeAccess, "revoke-access", nil, "Comma-separated internal access destinations to revoke on the forked copy before sharing (implies --fork)")
	cmd.Flags().BoolVar(&keepCheckpoint, "keep-checkpoint", false, "Keep the temporary checkpoint created during --fork")
	cmd.Flags().BoolVar(&planOnly, "plan", false, "Compute and print the canonical share plan and plan hash without exposing any service")
	cmd.Flags().StringVar(&applyPlan, "apply-plan", "", "Apply only if the current canonical plan hash matches this value (fails with SW_PLAN_DRIFT otherwise)")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressRevokeCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "revoke <share-id>",
		Short: "Revoke an active ingress share immediately",
		Args:  cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			shareID := strings.TrimSpace(args[0])
			if shareID == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", "share_id must not be empty"))
			}
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressRevoke, key, noWait, map[string]any{
				"share_id": shareID,
			})
			if err != nil || done {
				return err
			}
			var res ingressRevokeResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if res.Revoked {
				if _, err = fmt.Fprintf(cmd.OutOrStdout(), "revoked ingress share %s\n", res.ShareID); err != nil {
					return err
				}
				if res.ExternalRevokeError != "" {
					_, err = fmt.Fprintf(cmd.ErrOrStderr(), "warning: external provider revoke failed (local listener shut down): %s\n", res.ExternalRevokeError)
					return err
				}
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "ingress share %s was already inactive\n", res.ShareID)
			return err
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressSharesCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	cmd := &cobra.Command{
		Use:     "shares",
		Aliases: []string{"ls-shares"},
		Short:   "List active ingress shares from swd's shares View",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, daemon, viewShares, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			rows, err := values[ingressActiveShare](view)
			if err != nil {
				return err
			}
			return printObserved(cmd, options.format, view, func(w io.Writer) error {
				return renderIngressSharesTable(w, rows)
			})
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Trigger swd's background share sweep before reading the shares View")
	return cmd
}

func parseIngressShareTTL(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return int(defaultIngressShareTTL.Seconds()), nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, clierror.New("SW_INGRESS_TTL_INVALID", fmt.Sprintf("invalid --ttl %q: use a Go duration such as 30m, 1h, or 4h", raw))
	}
	if d < minIngressShareTTL || d > maxIngressShareTTL {
		return 0, clierror.New("SW_INGRESS_TTL_INVALID", fmt.Sprintf("--ttl %s must be between %s and %s", d, minIngressShareTTL, maxIngressShareTTL))
	}
	return int(d.Seconds()), nil
}

func renderIngressShare(w io.Writer, share ingressActiveShare) error {
	devFilter := "enabled"
	if !share.BlockDevPaths {
		devFilter = "disabled"
	}
	_, err := fmt.Fprintf(
		w,
		"Share ID:   %s\nURL:        %s\nTarget:     %s/%s (:%d)\nProvider:   %s (%s)\nDev filter: %s\nExpires:    %s\nRevoke:     sw ingress revoke %s\n",
		share.ShareID,
		share.URL,
		share.Machine,
		share.Service,
		share.Port,
		share.Provider,
		share.Scope,
		devFilter,
		share.ExpiresAt,
		share.ShareID,
	)
	return err
}

func renderIngressForkShare(w io.Writer, res ingressForkShareResult) error {
	revoked := "none"
	if len(res.RevokedDestinations) > 0 {
		revoked = strings.Join(res.RevokedDestinations, ", ")
	}
	if _, err := fmt.Fprintf(
		w,
		"Source:     %s -> forked copy %s\nRevoked:    %s\n",
		res.SourceMachine,
		res.Copy,
		revoked,
	); err != nil {
		return err
	}
	if err := renderIngressShare(w, res.Share); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "Cleanup:    sw machine destroy %s\n", res.Copy)
	return err
}

func renderIngressSharesTable(w io.Writer, rows []ingressActiveShare) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "No active ingress shares.")
		return err
	}
	sorted := append([]ingressActiveShare(nil), rows...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Authority != sorted[j].Authority {
			return sorted[i].Authority < sorted[j].Authority
		}
		return sorted[i].ShareID < sorted[j].ShareID
	})
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "SHARE ID\tMACHINE\tSERVICE\tURL\tSCOPE\tPROVIDER\tEXPIRES\tSTATUS"); err != nil {
		return err
	}
	for _, s := range sorted {
		status := "active"
		if s.Stale {
			status = "stale"
		}
		if _, err := fmt.Fprintf(
			table,
			"%s\t%s\t%s(:%d)\t%s\t%s\t%s\t%s\t%s\n",
			s.ShareID,
			s.Machine,
			s.Service,
			s.Port,
			s.URL,
			s.Scope,
			s.Provider,
			s.ExpiresAt,
			status,
		); err != nil {
			return err
		}
	}
	return table.Flush()
}

func buildIngressSharePlan(
	cmd *cobra.Command,
	machine, service, capabilityName string,
	arguments map[string]any,
	port, ttlSeconds int,
	provider, scope string,
	allowDevPaths, useFork bool,
	copyName, forkInstance string,
	revokeDest []string,
	keepCheckpoint bool,
) (mutationPlan, string, error) {
	resolvedTarget := machine
	if service != "" {
		resolvedTarget = machine + "/" + service
	}
	params := make(map[string]any, len(arguments)+1)
	for k, v := range arguments {
		params[k] = v
	}
	if len(revokeDest) > 0 {
		sortedDest := append([]string(nil), revokeDest...)
		sort.Strings(sortedDest)
		params["revoke_destinations"] = sortedDest
	}
	if useFork {
		params["fork"] = true
	}

	parts := []string{cliBinaryName(cmd), "ingress", "share", shellQuoteArg(machine)}
	if service != "" {
		parts = append(parts, shellQuoteArg(service))
	}
	if port > 0 {
		parts = append(parts, "--port", strconv.Itoa(port))
	}
	if ttlSeconds != int(defaultIngressShareTTL.Seconds()) {
		parts = append(parts, "--ttl", (time.Duration(ttlSeconds) * time.Second).String())
	}
	if provider != defaultIngressShareProvider {
		parts = append(parts, "--provider", shellQuoteArg(provider))
	}
	if scope != defaultIngressShareScope {
		parts = append(parts, "--scope", shellQuoteArg(scope))
	}
	if allowDevPaths {
		parts = append(parts, "--allow-dev-paths")
	}
	if useFork {
		parts = append(parts, "--fork")
		if copyName != "" && copyName != machine+"-share" {
			parts = append(parts, "--fork-name", shellQuoteArg(copyName))
		}
		if forkInstance != "" {
			parts = append(parts, "--instance", shellQuoteArg(forkInstance))
		}
		if len(revokeDest) > 0 {
			sortedDest := append([]string(nil), revokeDest...)
			sort.Strings(sortedDest)
			parts = append(parts, "--revoke-access", shellQuoteArg(strings.Join(sortedDest, ",")))
		}
		if keepCheckpoint {
			parts = append(parts, "--keep-checkpoint")
		}
	}
	baseCmd := strings.Join(parts, " ")
	plan, err := buildMutationPlan("ingress share", capabilityName, resolvedTarget, params, baseCmd, nil)
	if err != nil {
		return mutationPlan{}, "", err
	}
	return plan, baseCmd + " --plan", nil
}
