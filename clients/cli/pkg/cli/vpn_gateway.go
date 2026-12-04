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

type gatewayBridgeStatus struct {
	Running   bool   `json:"running" yaml:"running"`
	TailnetIP string `json:"tailnet_ip,omitempty" yaml:"tailnet_ip,omitempty"`
	AuthURL   string `json:"auth_url,omitempty" yaml:"auth_url,omitempty"`
	Hostname  string `json:"hostname,omitempty" yaml:"hostname,omitempty"`
	LastError string `json:"last_error,omitempty" yaml:"last_error,omitempty"`
}

type gatewayOAuthTest struct {
	OK              bool   `json:"ok" yaml:"ok"`
	Binding         string `json:"binding" yaml:"binding"`
	Message         string `json:"message" yaml:"message"`
	SplitDNSDomains *int   `json:"split_dns_domains,omitempty" yaml:"split_dns_domains,omitempty"`
}

type gatewayReconcileResult struct {
	Placement      string               `json:"placement" yaml:"placement"`
	DryRun         bool                 `json:"dry_run" yaml:"dry_run"`
	UpdatedDomains []string             `json:"updated_domains,omitempty" yaml:"updated_domains,omitempty"`
	ClearedDomains []string             `json:"cleared_domains,omitempty" yaml:"cleared_domains,omitempty"`
	Audit          splitDNSAudit        `json:"audit" yaml:"audit"`
	Bridge         *gatewayBridgeStatus `json:"bridge,omitempty" yaml:"bridge,omitempty"`
	OAuthTest      *gatewayOAuthTest    `json:"oauth_test,omitempty" yaml:"oauth_test,omitempty"`
}

func (v *vpnOptions) gatewayCommand(options *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gateway",
		Short: "Manage the optional Tailscale Split-Tunnel Gateway and Split DNS reconciliation",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(
		v.gatewayStatusCommand(options),
		v.gatewayTestCommand(options),
		v.gatewayUseCommand(options),
		v.gatewayReconcileCommand(options),
	)
	return cmd
}

func (v *vpnOptions) gatewayTestCommand(options *globalOptions) *cobra.Command {
	var oauthBinding string
	cmd := &cobra.Command{
		Use:         "test",
		Short:       "Verify Tailscale OAuth secret binding and read Split DNS without making changes",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload := map[string]any{
				"dry_run":    true,
				"test_oauth": true,
			}
			if oauthBinding != "" {
				payload["oauth_binding"] = strings.TrimSpace(oauthBinding)
			}
			res, err := submitSimpleOperation[gatewayReconcileResult](cmd, v.daemon, capability.VpnGatewayReconcileV1, payload)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				if err := output.Encode(cmd.OutOrStdout(), options.format, res); err != nil {
					return err
				}
			} else if err := renderGatewayReconcile(cmd.OutOrStdout(), res); err != nil {
				return err
			}
			if res.OAuthTest != nil && !res.OAuthTest.OK {
				return clierror.New("SW_VPN_OAUTH_TEST_FAILED", res.OAuthTest.Message)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&oauthBinding, "oauth-binding", "", "Secret binding carrying Tailscale OAuth credentials (default tailscale-dns-oauth)")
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
				"clear":     clearDNS,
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
	if res.OAuthTest != nil {
		status := "FAIL"
		if res.OAuthTest.OK {
			status = "OK"
		}
		if _, err := fmt.Fprintf(w, "OAuth test (%s): %s — %s\n", res.OAuthTest.Binding, status, res.OAuthTest.Message); err != nil {
			return err
		}
	}
	if res.Bridge != nil {
		if res.Bridge.Running && res.Bridge.TailnetIP != "" {
			if _, err := fmt.Fprintf(w, "Local bridge: running (%s)\n", res.Bridge.TailnetIP); err != nil {
				return err
			}
		} else if res.Bridge.AuthURL != "" {
			if _, err := fmt.Fprintf(w, "Local bridge: sign in required -> %s\n", res.Bridge.AuthURL); err != nil {
				return err
			}
		} else if res.Bridge.Running {
			if _, err := fmt.Fprintln(w, "Local bridge: starting"); err != nil {
				return err
			}
		}
		if res.Bridge.LastError != "" {
			if _, err := fmt.Fprintf(w, "Local bridge error: %s\n", res.Bridge.LastError); err != nil {
				return err
			}
		}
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

type vpnPackRuleSummary struct {
	Domain string `json:"domain" yaml:"domain"`
	Action string `json:"action" yaml:"action"`
	Reason string `json:"reason,omitempty" yaml:"reason,omitempty"`
}

type vpnPackProfileSummary struct {
	ID              string   `json:"id" yaml:"id"`
	Label           string   `json:"label" yaml:"label"`
	Driver          string   `json:"driver" yaml:"driver"`
	RoutingMode     string   `json:"routing_mode,omitempty" yaml:"routing_mode,omitempty"`
	MFAMode         string   `json:"mfa_mode,omitempty" yaml:"mfa_mode,omitempty"`
	OTPBinding      string   `json:"otp_binding,omitempty" yaml:"otp_binding,omitempty"`
	PasswordBinding string   `json:"password_binding,omitempty" yaml:"password_binding,omitempty"`
	Domains         []string `json:"domains,omitempty" yaml:"domains,omitempty"`
	Routes          []string `json:"routes,omitempty" yaml:"routes,omitempty"`
}

type vpnPackBindingStatus struct {
	Name       string `json:"name" yaml:"name"`
	Kind       string `json:"kind" yaml:"kind"`
	Purpose    string `json:"purpose" yaml:"purpose"`
	Configured bool   `json:"configured" yaml:"configured"`
}

type vpnPackSummary struct {
	Bundle              string                  `json:"bundle" yaml:"bundle"`
	Rules               []vpnPackRuleSummary    `json:"rules,omitempty" yaml:"rules,omitempty"`
	Profiles            []vpnPackProfileSummary `json:"profiles,omitempty" yaml:"profiles,omitempty"`
	RecommendedBindings []vpnPackBindingStatus  `json:"recommended_bindings,omitempty" yaml:"recommended_bindings,omitempty"`
}

type vpnPacksResult struct {
	Context string           `json:"context" yaml:"context"`
	Packs   []vpnPackSummary `json:"packs" yaml:"packs"`
}

// packsCommand is `sw vpn packs`: lists Context-scoped BP2 vpn_pack_role packs,
// split-tunnel domain rules, profile templates, and configured/missing secret bindings.
func (v *vpnOptions) packsCommand(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:         "packs",
		Short:       "List enrolled BP2 VPN packs, domain rules, templates, and recommended secret bindings",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := submitSimpleOperation[vpnPacksResult](cmd, v.daemon, capability.VpnPacksObserveV1, map[string]any{})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			return renderVPNPacks(cmd.OutOrStdout(), res)
		},
	}
}

func renderVPNPacks(w io.Writer, res vpnPacksResult) error {
	if len(res.Packs) == 0 {
		_, err := fmt.Fprintf(w, "No VPN packs enrolled in context %s.\n", res.Context)
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "PACK\tRULES\tTEMPLATES\tBINDINGS"); err != nil {
		return err
	}
	for _, p := range res.Packs {
		var bindings []string
		for _, b := range p.RecommendedBindings {
			state := "missing"
			if b.Configured {
				state = "ok"
			}
			bindings = append(bindings, fmt.Sprintf("%s(%s:%s)", b.Name, b.Kind, state))
		}
		bindCol := "-"
		if len(bindings) > 0 {
			bindCol = strings.Join(bindings, ", ")
		}
		if _, err := fmt.Fprintf(tw, "%s\t%d\t%d\t%s\n", p.Bundle, len(p.Rules), len(p.Profiles), bindCol); err != nil {
			return err
		}
	}
	return tw.Flush()
}
