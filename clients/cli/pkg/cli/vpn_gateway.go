package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type splitDNSFinding struct {
	Reason  string `json:"reason" yaml:"reason"`
	Domain  string `json:"domain,omitempty" yaml:"domain,omitempty"`
	Target  string `json:"target,omitempty" yaml:"target,omitempty"`
	Message string `json:"message" yaml:"message"`
}

type splitDNSAudit struct {
	Healthy             bool              `json:"healthy" yaml:"healthy"`
	ActiveGatewayIP     string            `json:"active_gateway_ip,omitempty" yaml:"active_gateway_ip,omitempty"`
	ActiveGatewayOnline bool              `json:"active_gateway_online" yaml:"active_gateway_online"`
	StaleDomains        []string          `json:"stale_domains,omitempty" yaml:"stale_domains,omitempty"`
	Findings            []splitDNSFinding `json:"findings,omitempty" yaml:"findings,omitempty"`
}

type gatewayReconcileResult struct {
	Placement      string        `json:"placement" yaml:"placement"`
	DryRun         bool          `json:"dry_run" yaml:"dry_run"`
	UpdatedDomains []string      `json:"updated_domains,omitempty" yaml:"updated_domains,omitempty"`
	ClearedDomains []string      `json:"cleared_domains,omitempty" yaml:"cleared_domains,omitempty"`
	Audit          splitDNSAudit `json:"audit" yaml:"audit"`
}

func (v *vpnOptions) gatewayCommand(options *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gateway",
		Short: "Manage the optional Tailscale Split-Tunnel Gateway and Split DNS reconciliation",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(
		v.gatewayStatusCommand(options),
		v.gatewayUseCommand(options),
		v.gatewayReconcileCommand(options),
	)
	return cmd
}

func (v *vpnOptions) gatewayStatusCommand(options *globalOptions) *cobra.Command {
	var domains []string
	var targetIP string
	cmd := &cobra.Command{
		Use:         "status",
		Short:       "Audit optional Tailscale Split-Tunnel Gateway placement and Split DNS drift",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload := map[string]any{"dry_run": true}
			if len(domains) > 0 {
				payload["domains"] = domains
			}
			if targetIP != "" {
				payload["target_ip"] = strings.TrimSpace(targetIP)
			}
			res, err := submitSimpleOperation[gatewayReconcileResult](cmd, v.daemon, capability.VpnGatewayReconcileV1, payload)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			return renderGatewayReconcile(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().StringSliceVar(&domains, "domain", nil, "Expected split-DNS domain to audit (repeatable)")
	cmd.Flags().StringVar(&targetIP, "target-ip", "", "Expected gateway Tailscale IPv4 address")
	return cmd
}

func (v *vpnOptions) gatewayUseCommand(options *globalOptions) *cobra.Command {
	var domains []string
	var targetIP, oauthBinding string
	var clearDNS, dryRun bool
	cmd := &cobra.Command{
		Use:         "use <off|local-linux|local-macos|remote>",
		Short:       "Switch the optional Tailscale Split-Tunnel Gateway placement and reconcile Split DNS",
		Args:        cobra.ExactArgs(1),
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			placement := strings.ToLower(strings.TrimSpace(args[0]))
			switch placement {
			case "off", "local-linux", "local-macos", "remote":
			default:
				return clierror.New("SW_ARGUMENTS_INVALID", fmt.Sprintf("unknown gateway placement %q (use off, local-linux, local-macos, or remote)", args[0]))
			}
			payload := map[string]any{
				"placement": placement,
				"clear":     clearDNS || placement == "off",
				"dry_run":   dryRun,
			}
			if len(domains) > 0 {
				payload["domains"] = domains
			}
			if targetIP != "" {
				payload["target_ip"] = strings.TrimSpace(targetIP)
			}
			if oauthBinding != "" {
				payload["oauth_binding"] = strings.TrimSpace(oauthBinding)
			}
			res, err := submitSimpleOperation[gatewayReconcileResult](cmd, v.daemon, capability.VpnGatewayReconcileV1, payload)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			return renderGatewayReconcile(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().StringSliceVar(&domains, "domain", nil, "Split-DNS domain to update or clear (repeatable)")
	cmd.Flags().StringVar(&targetIP, "target-ip", "", "Active gateway Tailscale IPv4 address")
	cmd.Flags().StringVar(&oauthBinding, "oauth-binding", "", "Secret binding carrying Tailscale OAuth credentials (default tailscale-dns-oauth)")
	cmd.Flags().BoolVar(&clearDNS, "clear", false, "Clear Split DNS entries for targeted or stale domains")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Audit and preview changes without mutating placement or Tailscale Split DNS")
	return cmd
}

func (v *vpnOptions) gatewayReconcileCommand(options *globalOptions) *cobra.Command {
	var domains []string
	var targetIP, oauthBinding string
	var clearDNS, dryRun bool
	cmd := &cobra.Command{
		Use:         "reconcile",
		Short:       "Reconcile or clear stale Tailscale Split DNS routes via secret-brokered OAuth",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload := map[string]any{
				"clear":   clearDNS,
				"dry_run": dryRun,
			}
			if len(domains) > 0 {
				payload["domains"] = domains
			}
			if targetIP != "" {
				payload["target_ip"] = strings.TrimSpace(targetIP)
			}
			if oauthBinding != "" {
				payload["oauth_binding"] = strings.TrimSpace(oauthBinding)
			}
			res, err := submitSimpleOperation[gatewayReconcileResult](cmd, v.daemon, capability.VpnGatewayReconcileV1, payload)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			return renderGatewayReconcile(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().StringSliceVar(&domains, "domain", nil, "Split-DNS domain to update or clear (repeatable)")
	cmd.Flags().StringVar(&targetIP, "target-ip", "", "Active gateway Tailscale IPv4 address")
	cmd.Flags().StringVar(&oauthBinding, "oauth-binding", "", "Secret binding carrying Tailscale OAuth credentials (default tailscale-dns-oauth)")
	cmd.Flags().BoolVar(&clearDNS, "clear", false, "Clear Split DNS entries for targeted or stale domains")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Audit drift without mutating Tailscale Split DNS")
	return cmd
}

func renderGatewayReconcile(w io.Writer, res gatewayReconcileResult) error {
	health := "healthy"
	if !res.Audit.Healthy {
		health = fmt.Sprintf("drift (%d finding(s))", len(res.Audit.Findings))
	}
	if _, err := fmt.Fprintf(w, "Gateway placement: %s (%s)\n", res.Placement, health); err != nil {
		return err
	}
	if res.Audit.ActiveGatewayIP != "" {
		state := "offline"
		if res.Audit.ActiveGatewayOnline {
			state = "online"
		}
		if _, err := fmt.Fprintf(w, "Active gateway IP: %s (%s)\n", res.Audit.ActiveGatewayIP, state); err != nil {
			return err
		}
	}
	if len(res.UpdatedDomains) > 0 {
		if _, err := fmt.Fprintf(w, "Updated Split DNS: %s\n", strings.Join(res.UpdatedDomains, ", ")); err != nil {
			return err
		}
	}
	if len(res.ClearedDomains) > 0 {
		if _, err := fmt.Fprintf(w, "Cleared Split DNS: %s\n", strings.Join(res.ClearedDomains, ", ")); err != nil {
			return err
		}
	}
	if len(res.Audit.Findings) == 0 {
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "\nREASON\tDOMAIN\tTARGET\tMESSAGE"); err != nil {
		return err
	}
	for _, f := range res.Audit.Findings {
		dom := f.Domain
		if dom == "" {
			dom = "-"
		}
		tgt := f.Target
		if tgt == "" {
			tgt = "-"
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Reason, dom, tgt, f.Message); err != nil {
			return err
		}
	}
	return tw.Flush()
}
