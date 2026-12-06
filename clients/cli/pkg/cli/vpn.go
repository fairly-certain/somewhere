package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	defaultGatewayTarget = "sw-work-vpn.example.ts.net"
	vpnPlacementRemote   = "remote"
	vpnPlacementNative   = "native"
	vpnPlacementLocal    = "local"
)

func parseVPNPlacement(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return vpnPlacementRemote, nil
	}
	switch p {
	case vpnPlacementRemote, vpnPlacementNative, vpnPlacementLocal:
		return p, nil
	default:
		return "", clierror.New("SW_VPN_PLACEMENT_INVALID", fmt.Sprintf("unknown vpn.placement %q (expected remote or native)", raw))
	}
}

func vpnPlacementUnavailable(name string) error {
	return clierror.New("SW_VPN_PLACEMENT_UNAVAILABLE", fmt.Sprintf("%s VPN placement is not available yet; use remote or native", name))
}

type vpnOptions struct {
	record, project, target string
	nativeSettings          string
	options                 *globalOptions
	daemon                  daemonPaths
}

var gatewayAnnotations = map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true"}

func newVPNCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	v := &vpnOptions{options: options, daemon: daemon}
	command := &cobra.Command{Use: "vpn", Short: "Manage the shared work VPN gateway", Args: cobra.NoArgs}
	command.PersistentFlags().StringVar(&v.record, "record", "", "Non-secret gateway resource record (default ~/.config/somewhere/work-vpn/gcp.json)")
	command.PersistentFlags().StringVar(&v.project, "project", "", "Dedicated Google Cloud project ID; required for the first up")
	command.PersistentFlags().StringVar(&v.target, "gateway", defaultGatewayTarget, "Gateway Tailscale DNS name")
	command.PersistentFlags().StringVar(&v.nativeSettings, "native-settings", "", "Native gateway settings file (default ~/.local/state/somewhere/vpn-native/profile/settings.json)")
	infraCaps := map[string]string{
		"up":              capability.VpnGatewayUpV1,
		"down":            capability.VpnGatewayDownV1,
		"status":          capability.VpnGatewayStatusV1,
		"close-bootstrap": capability.VpnGatewayCloseBootstrapV1,
	}
	for _, operation := range []string{"up", "down", "status", "close-bootstrap"} {
		op := operation
		child := &cobra.Command{Use: op, Short: map[string]string{"up": "Reuse, start or recreate the gateway with its retained boot disk", "down": "Cleanly stop and delete only the gateway VM, retaining its disk", "status": "Inspect gateway infrastructure and private VPN control", "close-bootstrap": "Close Somewhere's temporary authenticated IAP bootstrap rule"}[op], Args: cobra.NoArgs,
			Annotations: gatewayAnnotations,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if p, err := parseVPNPlacement(v.options.config.VPN.Placement); err != nil {
					return err
				} else if p == vpnPlacementLocal {
					return vpnPlacementUnavailable(p)
				}
				args := v.commonDaemonArgs()
				if structured(options.format) {
					args["structured"] = true
				}
				result, err := submitSimpleOperation[struct {
					Output  string          `json:"output"`
					Gateway json.RawMessage `json:"gateway"`
				}](cmd, v.daemon, infraCaps[op], args)
				if err != nil {
					if op == "status" && v.record == "" && isMissingVPNGatewayRecordErr(err) {
						if handled, fallbackErr := v.renderVPNStatusWithoutGatewayRecord(cmd, options); handled {
							return fallbackErr
						}
					}
					if structured(options.format) {
						_ = encodeStructuredError(cmd.OutOrStdout(), options.format, structuredVPNError(err))
					}
					return err
				}
				if structured(options.format) {
					var gw any
					if err := json.Unmarshal(result.Gateway, &gw); err != nil {
						return err
					}
					return output.Encode(cmd.OutOrStdout(), options.format, gw)
				}
				if result.Output != "" {
					_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Output)
				}
				return err
			}}
		command.AddCommand(child)
	}
	command.AddCommand(v.installCommand(), v.upgradeCommand(options), v.rulesCommand(options), v.addressesCommand(options), v.tailnetCommand(options), v.clientCommand(options), v.watchCommand(), v.webCommand(options), v.boatCommand())
	for _, action := range []string{"connect", "disconnect", "control-status"} {
		command.AddCommand(v.controlCommand(options, action))
	}
	command.AddCommand(v.placementCommand(options), v.gatewayCommand(options), v.shareCommand(options), v.domainsCommand(options), v.packsCommand(options), v.setupCommand(), v.useCommand(), v.loginCommand(),
		v.listCommand(options), v.discoverCommand(options), v.importCommand(options),
		v.switchDefaultCommand(options), v.multiStartCommand(), v.multiHelperCommand(options),
		v.switchCommand(options, capabilityVPNOff), v.switchCommand(options, capabilityVPNOn))
	return command
}

func isMissingVPNGatewayRecordErr(err error) bool {
	if err == nil {
		return false
	}
	switch cliErrorCode(err) {
	case "SW_DAEMON_NOT_INSTALLED", "SW_DAEMON_UNAVAILABLE":
		return false
	}
	msg := strings.ToLower(err.Error())
	hasNotExist := strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "cannot find the file")
	hasGatewayRecord := strings.Contains(msg, "gcp.json") ||
		strings.Contains(msg, "load gateway record")
	return hasNotExist && hasGatewayRecord
}

type vpnFallbackStatus struct {
	Gateway  string          `json:"gateway" yaml:"gateway"`
	State    string          `json:"state" yaml:"state"`
	Profiles []vpnProfileRow `json:"profiles,omitempty" yaml:"profiles,omitempty"`
}

func (v *vpnOptions) renderVPNStatusWithoutGatewayRecord(cmd *cobra.Command, options *globalOptions) (bool, error) {
	profiles, err := v.vpnProfilesFromView(cmd, false)
	if err != nil && !isViewUnknownErr(err) {
		return false, nil
	}
	state := "unconfigured"
	if len(profiles) > 0 {
		state = "configured"
		for _, p := range profiles {
			if strings.EqualFold(p.State, "connected") {
				state = "connected"
				break
			}
		}
	}
	if structured(options.format) {
		return true, output.Encode(cmd.OutOrStdout(), options.format, vpnFallbackStatus{
			Gateway:  "unconfigured",
			State:    state,
			Profiles: profiles,
		})
	}
	if len(profiles) > 0 {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), "work-vpn gateway: unconfigured"); err != nil {
			return true, err
		}
		return true, renderVPNProfileTable(cmd.OutOrStdout(), profiles)
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), "vpn: unconfigured (no GCP work-vpn gateway record and no VPN profiles configured)")
	if err != nil {
		return true, err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), "hint: import a VPN profile with `sw vpn import <path>` or configure a GCP gateway with `sw vpn up --project <gcp-project>`.")
	return true, err
}

func (v *vpnOptions) commonDaemonArgs() map[string]any {
	args := map[string]any{}
	if v.record != "" {
		args["record"] = v.record
	}
	if v.project != "" {
		args["project"] = v.project
	}
	if v.target != "" && v.target != defaultGatewayTarget {
		args["target"] = v.target
	}
	if v.nativeSettings != "" {
		args["native_settings"] = v.nativeSettings
	}
	if v.options != nil && v.options.configPath != "" {
		args["config_path"] = v.options.configPath
	}
	return args
}

func (v *vpnOptions) runGCloudLogin(cmd *cobra.Command) error {
	access, err := v.daemon.open(cmd)
	if err != nil {
		return printRefusal(cmd, v.options.format, err)
	}
	key, err := newIntentKey()
	if err != nil {
		return err
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capability.GcloudLoginV1, key, false, map[string]any{})
	if err != nil {
		return printRefusal(cmd, v.options.format, refusedAt(err))
	}
	settled, err := followWrite(cmd, access, op, authority, func(interaction *contract.Interaction) (map[string]any, error) {
		account := ""
		if interaction.Request != nil {
			account = *interaction.Request
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", interaction.Purpose)
		gcloudArgs := []string{"auth", "login"}
		if account != "" {
			gcloudArgs = append(gcloudArgs, account)
		}
		if _, err := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{
			Name: "gcloud", Args: gcloudArgs,
			Stdin: os.Stdin, Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr(), Interactive: true,
		}); err != nil {
			return nil, fmt.Errorf("gcloud auth login: %w", err)
		}
		return map[string]any{}, nil
	})
	if err != nil {
		return printRefusal(cmd, v.options.format, err)
	}
	var out map[string]any
	if err := settledResult(settled, &out); err != nil {
		return printRefusal(cmd, v.options.format, err)
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), "Logged in to Google Cloud.")
	return err
}

func (v *vpnOptions) loginCommand() *cobra.Command {
	return &cobra.Command{Use: "login", Short: "Log in to Google Cloud as the cloud gateway's account, in a browser", Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		return v.runGCloudLogin(cmd)
	}}
}

func (v *vpnOptions) placementCommand(options *globalOptions) *cobra.Command {
	var start bool
	command := &cobra.Command{Use: "placement", Short: "Show where the work VPN gateway runs and its state from swd; --start runs setup, which starts an installed gateway on this computer", Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		if start {
			op, err := v.setupThroughDaemon(cmd, false)
			if err == nil && op.State != contract.OperationStateSucceeded {
				err = settledResult(op, &json.RawMessage{})
			}
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
		}
		rows, err := v.vpnView(cmd, start)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		row, ok := rows[contract.VPNRowKindPlacement]
		if !ok || row.Placement == nil {
			return printRefusal(cmd, options.format, clierror.New("SW_VPN_UNREAD", "swd has not read the gateway yet").
				WithHint("sw readiness vpn shows what the gateway needs; swd reads it every minute."))
		}
		out := *row.Placement
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, out)
		}
		lines := []string{"placement: " + string(out.Placement)}
		if out.GatewayRunning != nil {
			lines = append(lines, fmt.Sprintf("gateway running: %v", *out.GatewayRunning))
		}
		if out.VPN != nil {
			lines = append(lines, "vpn: "+string(out.VPN.State))
		}
		if out.Health != nil {
			for _, problem := range out.Health.Problems {
				lines = append(lines, "problem: "+problem)
			}
		}
		if sw, ok := rows[contract.VPNRowKindSwitch]; ok && sw.Switch != nil {
			lines = append(lines, "switch: "+sw.Switch.Detail)
		}
		for _, line := range lines {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), line); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().BoolVar(&start, "start", false, "Run setup through swd first, which starts the gateway on this computer when it is installed")
	return command
}

func (v *vpnOptions) vpnView(cmd *cobra.Command, refresh bool) (map[contract.VPNRowKind]contract.VPNRow, error) {
	view, err := observe(cmd, v.daemon, viewVPN, refresh)
	if err != nil {
		return nil, err
	}
	rows, err := values[contract.VPNRow](view)
	if err != nil {
		return nil, err
	}
	out := map[contract.VPNRowKind]contract.VPNRow{}
	for _, row := range rows {
		out[row.Kind] = row
	}
	return out, nil
}

func (v *vpnOptions) validatePlacement() error {
	name, err := parseVPNPlacement(v.options.config.VPN.Placement)
	if err != nil {
		return err
	}
	if name == vpnPlacementLocal {
		return vpnPlacementUnavailable(name)
	}
	return nil
}

func (v *vpnOptions) installCommand() *cobra.Command {
	var profile, binary, username, dnsServer string
	var routeList, dnsDomains, proxyDomains []string
	command := &cobra.Command{Use: "install", Short: "Install the private gateway through temporary authenticated IAP SSH", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		args := v.commonDaemonArgs()
		delete(args, "native_settings")
		if profile != "" {
			args["profile_dir"] = profile
		}
		if binary != "" {
			args["daemon_binary"] = binary
		}
		if username != "" {
			args["username"] = username
		}
		if len(routeList) > 0 {
			args["routes"] = routeList
		}
		if dnsServer != "" {
			args["dns_server"] = dnsServer
		}
		if len(dnsDomains) > 0 {
			args["dns_domains"] = dnsDomains
		}
		if len(proxyDomains) > 0 {
			args["proxy_domains"] = proxyDomains
		}
		result, err := submitSimpleOperation[struct {
			Output string `json:"output"`
		}](cmd, v.daemon, capability.VpnInstallV1, args)
		if err != nil {
			return printRefusal(cmd, v.options.format, err)
		}
		if result.Output != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Output)
		}
		return err
	}}
	command.Flags().StringVar(&profile, "profile-dir", "", "Private Viscosity profile directory containing config.conf and its certificate/key files")
	command.Flags().StringVar(&binary, "daemon-binary", "", "Linux amd64 sw-vpnd binary")
	command.Flags().StringVar(&username, "username", "", "Work VPN username; the password will be a fresh code")
	command.Flags().StringSliceVar(&routeList, "route", nil, "Explicit work IPv4 CIDRs, including the required DNS upstream")
	command.Flags().StringVar(&dnsServer, "dns-server", "", "VPN DNS upstream IPv4 address")
	command.Flags().StringSliceVar(&dnsDomains, "dns-domain", nil, "Work DNS suffixes served through the gateway")
	command.Flags().StringSliceVar(&proxyDomains, "proxy-domain", nil, "DNS suffixes whose web traffic always uses the gateway by hostname")
	return command
}

func (v *vpnOptions) controlCommand(options *globalOptions, action string) *cobra.Command {
	var source codeSource
	var bootstrap bool
	var profileFlag string
	use := action
	argsCheck := cobra.NoArgs
	if action == "connect" || action == "disconnect" {
		use = action + " [profile]"
		argsCheck = cobra.MaximumNArgs(1)
	}
	command := &cobra.Command{Use: use, Short: map[string]string{
		"connect":        "Connect a VPN profile (or work gateway), asking privately for a 2FA code when needed",
		"disconnect":     "Disconnect a VPN profile (or pause the work VPN gateway)",
		"control-status": "Read structured VPN state through Tailscale SSH",
	}[action], Args: argsCheck, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, args []string) error {
		if source.file != "" && source.stdin {
			return errors.New("--code-file and --code-stdin cannot be combined")
		}
		profileID := strings.TrimSpace(profileFlag)
		if len(args) > 0 && profileID == "" {
			profileID = strings.TrimSpace(args[0])
		}
		if action == "connect" && profileID != "" {
			prof, err := v.connectProfileThroughDaemon(cmd, v.daemon, profileID, source)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, prof)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Connected VPN profile %s (%s).\n", prof.ID, prof.Driver)
			return err
		}
		if action == "disconnect" && profileID != "" {
			res, err := submitSimpleOperation[struct {
				Profile vpnProfileRow `json:"profile"`
			}](cmd, v.daemon, capability.VpnProfileDisconnectV1, map[string]any{"id": profileID})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res.Profile)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Disconnected VPN profile %s.\n", profileID)
			return err
		}
		if action == "connect" {
			status, err := v.connectThroughDaemon(cmd, v.daemon, source)
			if err == nil {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(status)
			}
			if structured(options.format) {
				_ = encodeStructuredError(cmd.OutOrStdout(), options.format, structuredVPNError(err))
			}
			return err
		}
		capName := capability.VpnControlStatusV1
		if action == "disconnect" {
			capName = capability.VpnDisconnectV1
		}
		argsMap := v.commonDaemonArgs()
		if bootstrap {
			argsMap["bootstrap_iap"] = true
		}
		status, err := submitSimpleOperation[contract.VPNStatus](cmd, v.daemon, capName, argsMap)
		if err == nil {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(status)
		}
		if structured(options.format) {
			_ = encodeStructuredError(cmd.OutOrStdout(), options.format, structuredVPNError(err))
		}
		return err
	}}
	command.Flags().BoolVar(&bootstrap, "bootstrap-iap", false, "Use temporary authenticated IAP for initial or emergency control; closes access on return")
	if action == "connect" || action == "disconnect" {
		command.Flags().StringVar(&profileFlag, "profile", "", "Named multi-VPN profile ID (see `sw admin vpn list`)")
	}
	if action == "connect" {
		command.Flags().StringVar(&source.file, "code-file", "", "Read one fresh code from a private file when requested; otherwise prompt in the terminal")
		command.Flags().BoolVar(&source.stdin, "code-stdin", false, "Read one fresh code from stdin when requested, for apps; stdin must not be a terminal")
		command.Flags().StringVar(&source.attempt, "attempt", "", "Answer only this attempt of swd's code request, such as attempt-2; refuse if it has moved on")
	}
	return command
}

type codeSource struct {
	file, attempt string
	stdin         bool
}

func readCode(cmd *cobra.Command, source codeSource) ([]byte, error) {
	if source.stdin {
		return readCodeStdin(cmd.InOrStdin())
	}
	path := source.file
	if path != "" {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > 256 {
			return nil, errors.New("code file must be a private regular file of at most 256 bytes")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return trimLineEnd(data), nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("a fresh VPN code is required; run sw vpn connect in your terminal: %w", err)
	}
	defer func() { _ = tty.Close() }()
	_, _ = fmt.Fprint(cmd.ErrOrStderr(), "Fresh work VPN code: ")
	code, err := term.ReadPassword(int(tty.Fd()))
	_, _ = fmt.Fprintln(cmd.ErrOrStderr())
	return code, err
}
