package cli

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

type hostTailscaleReauthResult struct {
	BackendState      string `json:"backend_state"`
	Version           string `json:"version,omitempty"`
	DNSName           string `json:"dns_name,omitempty"`
	NodeID            string `json:"node_id,omitempty"`
	KeyExpiry         string `json:"key_expiry,omitempty"`
	KeyExpiryDisabled bool   `json:"key_expiry_disabled"`
	AuthURL           string `json:"auth_url,omitempty"`
	AdminMachinesURL  string `json:"admin_machines_url,omitempty"`
	Opened            bool   `json:"opened,omitempty"`
}

func newHostTailscaleReauth(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var openBrowser bool
	command := &cobra.Command{
		Use:   "tailscale-reauth",
		Short: "Trigger host Tailscale LocalAPI interactive re-authentication and print or open the login URL",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			var res hostTailscaleReauthResult
			if _, err := access.client.do(cmd.Context(), http.MethodPost, "/v1/host/tailscale/reauth", nil, &res); err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			authURL := strings.TrimSpace(res.AuthURL)
			if openBrowser && authURL != "" {
				opened, openErr := machineBrowserOpener()(cmd.Context(), authURL)
				if openErr != nil {
					return clierror.New("SW_TAILSCALE_REAUTH_OPEN_FAILED", "cannot open Tailscale login URL in browser").WithCause(openErr)
				}
				res.Opened = opened
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if authURL != "" {
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), authURL); err != nil {
					return err
				}
			}
			if res.AdminMachinesURL != "" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "tip: to disable key expiry permanently for unattended hosts, open %s\n", res.AdminMachinesURL)
			}
			return nil
		},
	}
	command.Flags().BoolVar(&openBrowser, "open", false, "Open the Tailscale login URL in the default browser")
	return command
}
