package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type vpnGuide struct {
	in     *bufio.Reader
	out    io.Writer
	secret func(string, map[string]any, any) error
}

func (g vpnGuide) ask(label string) (string, error) {
	_, _ = fmt.Fprint(g.out, label+" ")
	line, err := g.in.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("VPN setup stopped: %w", err)
	}
	return strings.TrimSpace(line), nil
}

func (g vpnGuide) confirm(label string) (bool, error) {
	answer, err := g.ask(label + " [y/N]")
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), err
}

func (v *vpnOptions) setupCommand() *cobra.Command {
	return &cobra.Command{Use: "setup [profile-or-path]", Short: "Set up a VPN with manual codes or 1Password", Args: cobra.MaximumNArgs(1), Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			if v.options.nonInteractive || isNonInteractiveCmd(cmd) || isNonTTYStdin(cmd.InOrStdin()) || structured(v.options.format) {
				return clierror.New("SW_ARGUMENTS_INVALID", "VPN setup needs interactive prompts").WithHint("Use sw vpn import with --otp-binding for scripted setup.")
			}
			g := vpnGuide{in: bufio.NewReader(cmd.InOrStdin()), out: cmd.ErrOrStderr(), secret: func(capName string, args map[string]any, dest any) error {
				if context := strings.TrimSpace(v.options.contextName); context != "" {
					args["context"] = context
				}
				op, err := submitSecretOp(cmd, v.daemon, capName, args)
				if err != nil || dest == nil {
					return err
				}
				return decodeOpResult(op.Result, dest)
			}}
			return v.guideSetup(cmd, g, args)
		}}
}

func (v *vpnOptions) guideSetup(cmd *cobra.Command, g vpnGuide, args []string) error {
	profiles, err := v.vpnProfilesFromView(cmd, true)
	if err != nil {
		return err
	}
	var target string
	if len(args) > 0 {
		target = strings.TrimSpace(args[0])
	} else {
		for _, p := range profiles {
			_, _ = fmt.Fprintf(g.out, "Configured · %s (%s)\n", p.ID, p.Driver)
		}
		disc, err := submitSimpleOperation[discoveredVPNResult](cmd, v.daemon, capability.VpnProfilesDiscoverV1, map[string]any{})
		if err != nil {
			return err
		}
		if err = renderDiscoveredVPNTable(g.out, disc.Discovered); err != nil {
			return err
		}
		target, err = g.ask("Enter a profile ID or the path to a VPN config:")
		if err != nil {
			return err
		}
	}
	if target == "" {
		return errors.New("a profile ID or path is required")
	}
	var payload map[string]any
	var driver, mfa string
	for _, p := range profiles {
		if p.ID == target {
			payload = map[string]any{"id": p.ID}
			driver, mfa = p.Driver, p.MFAMode
			break
		}
	}
	if payload == nil {
		payload, err = v.buildImportPayload(cmd, target, "", "", "", "", "", "", "", nil, nil, nil, false)
		if err != nil {
			return err
		}
		for _, p := range profiles {
			if p.ID == payload["id"] {
				return fmt.Errorf("profile %s already exists, run sw vpn setup %s to edit its MFA", p.ID, p.ID)
			}
		}
		driver, _ = payload["driver"].(string)
		mfa, _ = payload["mfa_mode"].(string)
		if driver == "openvpn" {
			username, err := g.ask("VPN username (leave blank for certificate-only access):")
			if err != nil {
				return err
			}
			if username != "" {
				payload["username"] = username
				password, err := readVPNSetupPassword(g.out)
				if err != nil {
					return err
				}
				if len(password) > 0 {
					payload["password"] = string(password)
				}
				clear(password)
			}
		}
		domains, err := g.ask("Work domains for split routing (comma-separated, optional):")
		if err != nil {
			return err
		}
		if domains != "" {
			var list []string
			for d := range strings.SplitSeq(domains, ",") {
				if d = strings.TrimSpace(d); d != "" {
					list = append(list, d)
				}
			}
			payload["domains"] = list
		}
	}
	id, _ := payload["id"].(string)
	if driver == "openvpn" || driver == "openconnect" {
		binding, err := g.chooseOTP(id)
		if err != nil {
			return err
		}
		if binding != "" {
			payload["otp_binding"] = binding
			if mfa == "none" {
				payload["mfa_mode"] = "auto"
			}
		} else {
			payload["clear_otp_binding"] = true
		}
	}
	save, err := g.confirm("Save VPN profile " + id + "?")
	if err != nil || !save {
		return err
	}
	if _, err = submitSimpleOperation[map[string]any](cmd, v.daemon, capability.VpnProfileUpsertV1, payload); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(g.out, "Saved %s. Run sw vpn connect %s to connect later.\n", id, id)
	connect, err := g.confirm("Connect now?")
	if err != nil || !connect {
		return err
	}
	if _, err = v.connectProfileThroughDaemon(cmd, v.daemon, id, codeSource{}); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Connected VPN profile %s.\n", id)
	return err
}

func readVPNSetupPassword(out io.Writer) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open a terminal to enter the VPN password privately: %w", err)
	}
	defer func() { _ = tty.Close() }()
	_, _ = fmt.Fprint(out, "VPN password (saved privately on this host, optional): ")
	value, err := term.ReadPassword(int(tty.Fd()))
	_, _ = fmt.Fprintln(out)
	return value, err
}

func (g vpnGuide) chooseOTP(profile string) (string, error) {
	mode, err := g.ask("Verification codes\n  1  Enter manually\n  2  1Password app with local approval\n  3  1Password service account for unattended use\n  4  Use a saved OTP binding\nChoose [1]:")
	if err != nil {
		return "", err
	}
	if mode == "" || mode == "1" {
		return "", nil
	}
	if mode != "2" && mode != "3" && mode != "4" {
		return "", errors.New("choose 1, 2, 3 or 4")
	}
	var existing secretBindingsResult
	if err = g.secret(capability.SecretsBindingsObserveV1, map[string]any{}, &existing); err != nil {
		return "", err
	}
	name := profile + "-otp"
	if mode == "4" {
		available := map[string]bool{}
		for _, b := range existing.Bindings {
			if b.Kind == "otp" && b.Policy != "deny" {
				available[b.Name] = true
				_, _ = fmt.Fprintln(g.out, b.Name)
			}
		}
		name, err = g.ask("Saved OTP binding name:")
		if err != nil {
			return "", err
		}
		if !available[name] {
			return "", errors.New("choose an enabled OTP binding")
		}
	} else {
		taken := make(map[string]bool)
		for _, b := range existing.Bindings {
			taken[b.Name] = true
		}
		for suffix := 2; taken[name]; suffix++ {
			name = fmt.Sprintf("%s-otp-%d", profile, suffix)
		}
		if err = g.linkOTP(mode, name); err != nil {
			return "", err
		}
	}
	var check secretTestResult
	if err = g.secret(capability.SecretsTestV1, map[string]any{"name": name}, &check); err != nil {
		return "", fmt.Errorf("verify %s before saving the profile: %w", name, err)
	}
	if !check.OK || !check.NonEmpty || check.Kind != "otp" {
		return "", fmt.Errorf("could not verify %s as an OTP binding", name)
	}
	_, _ = fmt.Fprintf(g.out, "Verified %s.\n", name)
	return name, nil
}

func (g vpnGuide) linkOTP(mode, name string) error {
	auth, provider := "desktop-biometric", "vpn-1password"
	if mode == "3" {
		auth, provider = "service-account", "vpn-1password-service"
		_, _ = fmt.Fprintln(g.out, "Use an approved service account with access to the VPN vault. Set OP_SERVICE_ACCOUNT_TOKEN in the swd environment before continuing. Never paste the token here.")
	} else {
		_, _ = fmt.Fprintln(g.out, "Install the op CLI and enable Settings → Developer → Integrate with 1Password CLI. Approve access on this computer when prompted.")
	}
	vault, err := g.ask("1Password vault name or ID:")
	if err != nil {
		return err
	}
	item, err := g.ask("Login item title or ID (never enter a password or code):")
	if err != nil {
		return err
	}
	if vault == "" || item == "" {
		return errors.New("both vault and item are required")
	}
	var providers secretProvidersResult
	if err = g.secret(capability.SecretsProvidersObserveV1, map[string]any{}, &providers); err != nil {
		return err
	}
	found := false
	for _, p := range providers.Providers {
		if p.ID == provider {
			if p.Kind != "1password" {
				return fmt.Errorf("provider %s is already in use", provider)
			}
			found = true
		}
	}
	ok, err := g.confirm(fmt.Sprintf("Save %s using %s and allow automatic OTP requests for this item?", name, provider))
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("automatic OTP setup cancelled")
	}
	if !found {
		if err = g.secret(capability.SecretsProviderUpsertV1, map[string]any{"id": provider, "kind": "1password", "auth_mode": auth}, &providers); err != nil {
			return err
		}
	}
	for _, p := range providers.Providers {
		if p.ID != provider {
			continue
		}
		if p.State != "ready" {
			return fmt.Errorf("1Password is %s. %s", p.State, p.Remediation)
		}
		return g.secret(capability.SecretsBindV1, map[string]any{"name": name, "provider": provider, "kind": "otp", "policy": "allow", "item": item, "vault": vault}, nil)
	}
	return fmt.Errorf("could not confirm 1Password provider %s", provider)
}
