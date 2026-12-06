package cli

import (
	"fmt"
	"io"
	"runtime"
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

type gatewayCapabilityCheck struct {
	Capability string `json:"capability" yaml:"capability"`
	State      string `json:"state" yaml:"state"`
	Detail     string `json:"detail" yaml:"detail"`
	Fix        string `json:"fix,omitempty" yaml:"fix,omitempty"`
}

type gatewayVerifyResult struct {
	Binding           string                   `json:"binding" yaml:"binding"`
	Tag               string                   `json:"tag" yaml:"tag"`
	OK                bool                     `json:"ok" yaml:"ok"`
	VantagePoint      string                   `json:"vantage_point,omitempty" yaml:"vantage_point,omitempty"`
	CheckedAt         string                   `json:"checked_at,omitempty" yaml:"checked_at,omitempty"`
	SetupVerdict      string                   `json:"setup_verdict,omitempty" yaml:"setup_verdict,omitempty"`
	LocalReachability string                   `json:"local_reachability,omitempty" yaml:"local_reachability,omitempty"`
	PeerReachability  string                   `json:"peer_reachability,omitempty" yaml:"peer_reachability,omitempty"`
	HelperProtocol    int                      `json:"helper_protocol" yaml:"helper_protocol"`
	HelperWarning     string                   `json:"helper_warning,omitempty" yaml:"helper_warning,omitempty"`
	GatewayIP         string                   `json:"gateway_ip,omitempty" yaml:"gateway_ip,omitempty"`
	AdvertisedPrefix  string                   `json:"advertised_prefix,omitempty" yaml:"advertised_prefix,omitempty"`
	Capabilities      []gatewayCapabilityCheck `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	NextAction        string                   `json:"next_action,omitempty" yaml:"next_action,omitempty"`
}

func (v *vpnOptions) gatewayCommand(options *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gateway",
		Short: "Manage the optional Tailscale Split-Tunnel Gateway and Split DNS reconciliation",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(
		v.gatewayStatusCommand(options),
		v.gatewayVerifyCommand(options),
		v.gatewayTestCommand(options),
		v.gatewayUseCommand(options),
		v.gatewayReconcileCommand(options),
	)
	return cmd
}

func (v *vpnOptions) gatewayVerifyCommand(options *globalOptions) *cobra.Command {
	var oauthBinding, tag, canaryHost, publicControl string
	cmd := &cobra.Command{
		Use:         "verify",
		Short:       "Verify Tailscale OAuth scopes, ACL tag readiness, OS resolver precedence, and live data-plane reachability",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload := map[string]any{}
			if oauthBinding != "" {
				payload["oauth_binding"] = strings.TrimSpace(oauthBinding)
			}
			if tag != "" {
				payload["tag"] = strings.TrimSpace(tag)
			}
			if canaryHost != "" {
				payload["canary_host"] = strings.TrimSpace(canaryHost)
			}
			if publicControl != "" {
				payload["public_control_host"] = strings.TrimSpace(publicControl)
			}
			res, err := submitSimpleOperation[gatewayVerifyResult](cmd, v.daemon, capability.VpnGatewayVerifyV1, payload)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				if err := output.Encode(cmd.OutOrStdout(), options.format, res); err != nil {
					return err
				}
			} else if err := renderGatewayVerify(cmd.OutOrStdout(), res); err != nil {
				return err
			}
			if !res.OK {
				return clierror.New("SW_VPN_GATEWAY_VERIFY_FAILED", res.NextAction)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&oauthBinding, "oauth-binding", "", "Secret binding carrying Tailscale OAuth credentials (default tailscale-dns-oauth)")
	cmd.Flags().StringVar(&tag, "tag", "", "Tailscale ACL tag to verify (default tag:sw-vpn-gw)")
	cmd.Flags().StringVar(&canaryHost, "canary-host", "", "Internal hostname to probe via native OS DNS and proxy-disabled HTTPS HEAD")
	cmd.Flags().StringVar(&publicControl, "public-control", "", "Public hostname to confirm split-tunneling does not hijack public DNS")
	return cmd
}

func renderGatewayVerify(w io.Writer, res gatewayVerifyResult) error {
	status := "OK"
	if !res.OK {
		status = "ISSUES FOUND"
	}
	if _, err := fmt.Fprintf(w, "Split-Tunnel Gateway Verify: %s (binding=%s, tag=%s, helper=v%d)\n", status, res.Binding, res.Tag, res.HelperProtocol); err != nil {
		return err
	}
	if res.VantagePoint != "" || res.CheckedAt != "" {
		vantage := res.VantagePoint
		if vantage == "" {
			vantage = "local-host"
		}
		if res.CheckedAt != "" {
			if _, err := fmt.Fprintf(w, "Vantage: %s (checked at %s)\n", vantage, res.CheckedAt); err != nil {
				return err
			}
		} else if _, err := fmt.Fprintf(w, "Vantage: %s\n", vantage); err != nil {
			return err
		}
	}
	if res.SetupVerdict != "" || res.LocalReachability != "" || res.PeerReachability != "" {
		setup := verdictOrUnknown(res.SetupVerdict)
		local := verdictOrUnknown(res.LocalReachability)
		peer := verdictOrUnknown(res.PeerReachability)
		if _, err := fmt.Fprintf(w, "Verdicts: setup=%s, local_reachability=%s, peer_reachability=%s\n", setup, local, peer); err != nil {
			return err
		}
	}
	if res.GatewayIP != "" {
		if _, err := fmt.Fprintf(w, "Gateway IP: %s (prefix: %s)\n", res.GatewayIP, res.AdvertisedPrefix); err != nil {
			return err
		}
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "\nCHECK\tSTATE\tDETAIL"); err != nil {
		return err
	}
	for _, c := range res.Capabilities {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\n", c.Capability, strings.ToUpper(c.State), c.Detail); err != nil {
			return err
		}
		if c.Fix != "" {
			if _, err := fmt.Fprintf(tw, "\tfix:\t%s\n", c.Fix); err != nil {
				return err
			}
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if res.NextAction != "" {
		_, err := fmt.Fprintf(w, "\nNext action: %s\n", res.NextAction)
		return err
	}
	return nil
}

func verdictOrUnknown(val string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "UNVERIFIED"
	}
	return strings.ToUpper(trimmed)
}

// shareCommand is `sw vpn share <on|off|status>`: ergonomic front door for toggling
// tailnet Split-Tunnel Gateway sharing on this host.
func (v *vpnOptions) shareCommand(options *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "share",
		Short: "Share this host's active work VPN over Tailscale Split DNS (on, off, status)",
		Args:  cobra.NoArgs,
	}
	var domains []string
	var oauthBinding string
	var takeOver, reauthTagged bool
	onCmd := &cobra.Command{
		Use:         "on",
		Short:       "Enable Tailscale Split-Tunnel Gateway sharing from this host",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			placement := "local-linux"
			if runtime.GOOS == "darwin" {
				placement = "local-macos"
			}
			payload := map[string]any{
				"placement": placement,
			}
			if takeOver {
				payload["take_over"] = true
			}
			if reauthTagged {
				payload["reauthenticate_tagged"] = true
			}
			if len(domains) > 0 {
				payload["domains"] = domains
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
	onCmd.Flags().StringSliceVar(&domains, "domain", nil, "Work domain suffix to share (repeatable)")
	onCmd.Flags().StringVar(&oauthBinding, "oauth-binding", "", "Secret binding carrying Tailscale OAuth credentials")
	onCmd.Flags().BoolVar(&takeOver, "take-over", false, "Explicitly adopt an existing Split DNS domain pointing at another nameserver")
	onCmd.Flags().BoolVar(&reauthTagged, "reauthenticate-tagged", false, "Re-authenticate the local gateway node using a fresh tag:sw-vpn-gw key")

	var offOAuth string
	offCmd := &cobra.Command{
		Use:         "off",
		Short:       "Withdraw owned Split DNS entries and stop Tailscale Split-Tunnel Gateway sharing",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			payload := map[string]any{"placement": "off"}
			if offOAuth != "" {
				payload["oauth_binding"] = strings.TrimSpace(offOAuth)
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
	offCmd.Flags().StringVar(&offOAuth, "oauth-binding", "", "Secret binding carrying Tailscale OAuth credentials")

	cmd.AddCommand(onCmd, offCmd, v.gatewayVerifyCommand(options))
	return cmd
}

// domainsCommand is `sw vpn domains [list|add|rm]`: manages split-tunnel domains on a VPN profile.
func (v *vpnOptions) domainsCommand(options *globalOptions) *cobra.Command {
	var profileID string
	cmd := &cobra.Command{
		Use:   "domains",
		Short: "List, add, or remove work domains routed through a VPN profile",
		Args:  cobra.NoArgs,
	}
	cmd.PersistentFlags().StringVar(&profileID, "profile", "", "Target VPN profile ID (defaults to the default profile)")

	listCmd := &cobra.Command{
		Use:         "list",
		Aliases:     []string{"ls"},
		Short:       "List split-tunnel domains for configured VPN profiles",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			profiles, err := v.vpnProfilesFromView(cmd, false)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			var filtered []vpnProfileRow
			for _, p := range profiles {
				if profileID == "" || p.ID == profileID {
					filtered = append(filtered, p)
				}
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, filtered)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "PROFILE\tDOMAIN\tSTATE")
			for _, p := range filtered {
				for _, d := range p.Domains {
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", p.ID, d, p.State)
				}
			}
			return tw.Flush()
		},
	}

	mutateDomains := func(cmd *cobra.Command, add bool, rawDomain string) error {
		domain := strings.ToLower(strings.Trim(strings.TrimSpace(rawDomain), "."))
		if domain == "" {
			return clierror.New("SW_ARGUMENTS_INVALID", "domain must not be empty")
		}
		profiles, err := v.vpnProfilesFromView(cmd, false)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		var target *vpnProfileRow
		for i := range profiles {
			if (profileID != "" && profiles[i].ID == profileID) || (profileID == "" && profiles[i].Default) {
				target = &profiles[i]
				break
			}
		}
		if target == nil && len(profiles) > 0 && profileID == "" {
			target = &profiles[0]
		}
		if target == nil {
			return clierror.New("SW_VPN_PROFILE_NOT_FOUND", "no matching VPN profile found; import a VPN profile first")
		}
		next := make([]string, 0, len(target.Domains))
		found := false
		for _, d := range target.Domains {
			norm := strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
			if norm == domain {
				found = true
				if !add {
					continue
				}
			}
			if norm != "" {
				next = append(next, norm)
			}
		}
		if add && !found {
			next = append(next, domain)
		}
		payload := map[string]any{
			"id":      target.ID,
			"driver":  target.Driver,
			"domains": next,
			"enabled": target.Enabled,
		}
		var out struct {
			Profile vpnProfileRow `json:"profile"`
		}
		out, err = submitSimpleOperation[struct {
			Profile vpnProfileRow `json:"profile"`
		}](cmd, v.daemon, capability.VpnProfileUpsertV1, payload)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, out.Profile)
		}
		action := "Added"
		if !add {
			action = "Removed"
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s %s on profile %s (%d domain(s) total).\n", action, domain, out.Profile.ID, len(out.Profile.Domains))
		return err
	}

	addCmd := &cobra.Command{
		Use:         "add <domain>",
		Short:       "Add a work domain suffix to the VPN profile (hot-applied without dropping the tunnel)",
		Args:        cobra.ExactArgs(1),
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			return mutateDomains(cmd, true, args[0])
		},
	}
	rmCmd := &cobra.Command{
		Use:         "rm <domain>",
		Aliases:     []string{"remove", "delete"},
		Short:       "Remove a work domain suffix from the VPN profile",
		Args:        cobra.ExactArgs(1),
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			return mutateDomains(cmd, false, args[0])
		},
	}

	cmd.AddCommand(listCmd, addCmd, rmCmd)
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
	var clearDNS, dryRun, takeOver, reauthTagged bool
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
			if takeOver {
				payload["take_over"] = true
			}
			if reauthTagged {
				payload["reauthenticate_tagged"] = true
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
	cmd.Flags().BoolVar(&takeOver, "take-over", false, "Explicitly adopt an existing Split DNS domain owned by another nameserver")
	cmd.Flags().BoolVar(&reauthTagged, "reauthenticate-tagged", false, "Re-authenticate the local gateway node using a fresh tag:sw-vpn-gw auth key")
	return cmd
}

func (v *vpnOptions) gatewayReconcileCommand(options *globalOptions) *cobra.Command {
	var domains []string
	var targetIP, oauthBinding string
	var clearDNS, dryRun, takeOver, reauthTagged bool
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
			if takeOver {
				payload["take_over"] = true
			}
			if reauthTagged {
				payload["reauthenticate_tagged"] = true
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
	cmd.Flags().BoolVar(&takeOver, "take-over", false, "Explicitly adopt an existing Split DNS domain owned by another nameserver")
	cmd.Flags().BoolVar(&reauthTagged, "reauthenticate-tagged", false, "Re-authenticate the local gateway node using a fresh tag:sw-vpn-gw auth key")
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
