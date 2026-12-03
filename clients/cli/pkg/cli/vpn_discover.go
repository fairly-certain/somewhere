package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type discoveredVPNRow struct {
	Source           string   `json:"source" yaml:"source"`
	DisplayName      string   `json:"display_name" yaml:"display_name"`
	SuggestedID      string   `json:"suggested_id" yaml:"suggested_id"`
	Driver           string   `json:"driver" yaml:"driver"`
	ConfigPath       string   `json:"config_path" yaml:"config_path"`
	Remote           string   `json:"remote,omitempty" yaml:"remote,omitempty"`
	Protocol         string   `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	MFAMode          string   `json:"mfa_mode,omitempty" yaml:"mfa_mode,omitempty"`
	NeedsAuth        bool     `json:"needs_auth,omitempty" yaml:"needs_auth,omitempty"`
	HasExternalFiles bool     `json:"has_external_files,omitempty" yaml:"has_external_files,omitempty"`
	Domains          []string `json:"domains,omitempty" yaml:"domains,omitempty"`
	Routes           []string `json:"routes,omitempty" yaml:"routes,omitempty"`
	DNS              []string `json:"dns,omitempty" yaml:"dns,omitempty"`
	AlreadyImported  bool     `json:"already_imported,omitempty" yaml:"already_imported,omitempty"`
}

type discoveredVPNResult struct {
	Discovered       []discoveredVPNRow `json:"discovered" yaml:"discovered"`
	ScannedLocations []string           `json:"scanned_locations" yaml:"scanned_locations"`
}

// discoverCommand is `sw admin vpn discover`: scans common local VPN client directories
// (Viscosity, Tunnelblick, OpenVPN Connect, OpenVPN, WireGuard, Downloads) via swd.
func (v *vpnOptions) discoverCommand(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:         "discover",
		Short:       "Scan Viscosity, Tunnelblick, OpenVPN, and WireGuard configs on this host",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := submitSimpleOperation[discoveredVPNResult](cmd, v.daemon, capability.VpnProfilesDiscoverV1, map[string]any{})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			return renderDiscoveredVPNTable(cmd.OutOrStdout(), res.Discovered)
		},
	}
}

func renderDiscoveredVPNTable(w io.Writer, rows []discoveredVPNRow) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "No existing VPN configs found in common Viscosity, Tunnelblick, OpenVPN, WireGuard, or Downloads directories.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tSOURCE\tDRIVER\tREMOTE\t2FA\tSTATUS\tNAME"); err != nil {
		return err
	}
	for _, r := range rows {
		remote := r.Remote
		if remote == "" {
			remote = "-"
		}
		mfa := r.MFAMode
		if mfa == "" {
			mfa = "auto"
		}
		status := "available"
		if r.AlreadyImported {
			status = "imported"
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.SuggestedID, r.Source, r.Driver, remote, mfa, status, r.DisplayName); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w, "\nImport one with: sw admin vpn import <id-or-path> (or --all)")
	return err
}

// importCommand is `sw admin vpn import`: imports a discovered VPN by ID/name, an explicit
// `.ovpn`/`.conf` file path, or all discovered VPNs (`--all`) into swd's private 0600 store.
func (v *vpnOptions) importCommand(options *globalOptions) *cobra.Command {
	var idFlag, driverFlag, usernameFlag, mfaFlag, routingModeFlag, otpBindingFlag, passwordBindingFlag string
	var domains, routes, dns []string
	var makeDefault, importAll bool
	cmd := &cobra.Command{
		Use:         "import [id-or-path]",
		Short:       "Import an existing Viscosity, Tunnelblick, OpenVPN (.ovpn), or WireGuard (.conf) profile",
		Args:        cobra.MaximumNArgs(1),
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !importAll && len(args) == 0 {
				return clierror.New("SW_ARGUMENTS_INVALID", "provide a discovered VPN ID, a .ovpn/.conf file path, or --all").
					WithHint("Run `sw admin vpn discover` to list existing VPNs on this host.")
			}
			if importAll {
				return v.importAllDiscovered(cmd, options, usernameFlag, mfaFlag, routingModeFlag)
			}
			target := strings.TrimSpace(args[0])
			payload, err := v.buildImportPayload(cmd, target, idFlag, driverFlag, usernameFlag, mfaFlag, routingModeFlag, otpBindingFlag, passwordBindingFlag, domains, routes, dns, makeDefault)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			res, err := submitSimpleOperation[map[string]any](cmd, v.daemon, capability.VpnProfileUpsertV1, payload)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Imported VPN profile %s (driver=%s).\n", payload["id"], payload["driver"])
			return err
		},
	}
	cmd.Flags().StringVar(&idFlag, "id", "", "Profile ID override (lowercase letters, digits, hyphens)")
	cmd.Flags().StringVar(&driverFlag, "driver", "", "VPN driver override (openvpn, wireguard, openconnect, tailscale)")
	cmd.Flags().StringVar(&usernameFlag, "username", "", "Optional username to store in 0600 auth file")
	cmd.Flags().StringVar(&mfaFlag, "mfa", "", "2FA mode (auto, none, otp_prompt, static_challenge)")
	cmd.Flags().StringVar(&routingModeFlag, "routing-mode", "", "Routing mode: split_gateway (default), proxy_only, or full_tunnel")
	cmd.Flags().StringVar(&otpBindingFlag, "otp-binding", "", "Optional named secret binding (kind=otp) for automatic 2FA codes")
	cmd.Flags().StringVar(&passwordBindingFlag, "password-binding", "", "Optional named secret binding for dynamic password resolution")
	cmd.Flags().StringSliceVar(&domains, "domain", nil, "Split-tunnel domain suffix (repeatable)")
	cmd.Flags().StringSliceVar(&routes, "route", nil, "Split-tunnel CIDR route (repeatable)")
	cmd.Flags().StringSliceVar(&dns, "dns", nil, "DNS server IP (repeatable)")
	cmd.Flags().BoolVar(&makeDefault, "default", false, "Make this profile the default fallback VPN")
	cmd.Flags().BoolVar(&importAll, "all", false, "Import all unimported discovered VPN configs from this host")
	return cmd
}

func (v *vpnOptions) importAllDiscovered(cmd *cobra.Command, options *globalOptions, username, mfa, routingMode string) error {
	disc, err := submitSimpleOperation[discoveredVPNResult](cmd, v.daemon, capability.VpnProfilesDiscoverV1, map[string]any{})
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	imported := make([]string, 0, len(disc.Discovered))
	for _, item := range disc.Discovered {
		if item.AlreadyImported {
			continue
		}
		payload := map[string]any{
			"id":          item.SuggestedID,
			"driver":      item.Driver,
			"config_file": item.ConfigPath,
			"enabled":     true,
		}
		if mfa != "" {
			payload["mfa_mode"] = mfa
		} else if item.MFAMode != "" {
			payload["mfa_mode"] = item.MFAMode
		}
		if routingMode != "" {
			payload["routing_mode"] = routingMode
		}
		if username != "" {
			payload["username"] = username
		}
		if _, err := submitSimpleOperation[map[string]any](cmd, v.daemon, capability.VpnProfileUpsertV1, payload); err != nil {
			return printRefusal(cmd, options.format, err)
		}
		imported = append(imported, item.SuggestedID)
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, map[string]any{"imported": imported})
	}
	if len(imported) == 0 {
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "All discovered VPN configs are already imported.")
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Imported %d VPN profile(s): %s\n", len(imported), strings.Join(imported, ", "))
	return err
}

func (v *vpnOptions) buildImportPayload(
	cmd *cobra.Command,
	target, idFlag, driverFlag, usernameFlag, mfaFlag, routingModeFlag, otpBindingFlag, passwordBindingFlag string,
	domains, routes, dns []string,
	makeDefault bool,
) (map[string]any, error) {
	var configPath, profileID, driver, mfa string
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		abs, absErr := filepath.Abs(target)
		if absErr == nil {
			configPath = abs
		} else {
			configPath = target
		}
		base := strings.TrimSuffix(filepath.Base(configPath), filepath.Ext(configPath))
		profileID = slugifyVPNID(base)
		if strings.EqualFold(filepath.Ext(configPath), ".conf") {
			driver = "wireguard"
		} else {
			driver = "openvpn"
		}
	} else {
		disc, discErr := submitSimpleOperation[discoveredVPNResult](cmd, v.daemon, capability.VpnProfilesDiscoverV1, map[string]any{})
		if discErr != nil {
			return nil, discErr
		}
		var match *discoveredVPNRow
		for i := range disc.Discovered {
			cand := &disc.Discovered[i]
			if strings.EqualFold(cand.SuggestedID, target) || strings.EqualFold(cand.DisplayName, target) {
				match = cand
				break
			}
		}
		if match == nil {
			return nil, clierror.New("SW_VPN_PROFILE_NOT_FOUND", fmt.Sprintf("no file or discovered VPN matched %q", target)).
				WithHint("Run `sw admin vpn discover` to see available IDs, or pass an explicit .ovpn/.conf file path.")
		}
		configPath = match.ConfigPath
		profileID = match.SuggestedID
		driver = match.Driver
		mfa = match.MFAMode
	}
	if idFlag != "" {
		profileID = slugifyVPNID(idFlag)
	}
	if driverFlag != "" {
		driver = strings.ToLower(strings.TrimSpace(driverFlag))
	}
	if mfaFlag != "" {
		mfa = strings.ToLower(strings.TrimSpace(mfaFlag))
	}
	payload := map[string]any{
		"id":           profileID,
		"driver":       driver,
		"config_file":  configPath,
		"enabled":      true,
		"make_default": makeDefault,
	}
	if mfa != "" {
		payload["mfa_mode"] = mfa
	}
	if routingModeFlag != "" {
		payload["routing_mode"] = strings.ToLower(strings.TrimSpace(routingModeFlag))
	}
	if otpBindingFlag != "" {
		payload["otp_binding"] = strings.TrimSpace(otpBindingFlag)
	}
	if passwordBindingFlag != "" {
		payload["password_binding"] = strings.TrimSpace(passwordBindingFlag)
	}
	if usernameFlag != "" {
		payload["username"] = usernameFlag
	}
	if len(domains) > 0 {
		payload["domains"] = domains
	}
	if len(routes) > 0 {
		payload["routes"] = routes
	}
	if len(dns) > 0 {
		payload["dns"] = dns
	}
	return payload, nil
}

func slugifyVPNID(raw string) string {
	var b strings.Builder
	prevDash := true
	for _, r := range strings.ToLower(raw) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case !prevDash && b.Len() > 0:
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 32 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "vpn"
	}
	return out
}
