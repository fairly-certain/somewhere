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

type vpnOptions struct {
	options *globalOptions
	daemon  daemonPaths
}

var gatewayAnnotations = map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true"}

func newVPNCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	v := &vpnOptions{options: options, daemon: daemon}
	command := &cobra.Command{Use: "vpn", Short: "Manage multi-VPN profiles and the Tailscale Split-Tunnel Gateway", Args: cobra.NoArgs}
	command.AddCommand(
		v.listCommand(options),
		v.statusCommand(options),
		v.connectCommand(options),
		v.disconnectCommand(options),
		v.deleteCommand(options),
		v.switchDefaultCommand(options),
		v.discoverCommand(options),
		v.importCommand(options),
		v.setupCommand(),
		v.domainsCommand(options),
		v.shareCommand(options),
		v.gatewayCommand(options),
		v.packsCommand(options),
		v.uplinkCommand(options),
		v.multiStartCommand(),
		v.multiHelperCommand(options),
		v.loginCommand(),
	)
	return command
}

type vpnExternalProbe struct {
	Target    string `json:"target" yaml:"target"`
	Reachable bool   `json:"reachable" yaml:"reachable"`
	Error     string `json:"error,omitempty" yaml:"error,omitempty"`
}

type vpnExternalStatus struct {
	State   string             `json:"state" yaml:"state"`
	Targets []vpnExternalProbe `json:"targets,omitempty" yaml:"targets,omitempty"`
}

type vpnStatusOutput struct {
	Mode             string             `json:"mode,omitempty" yaml:"mode,omitempty"`
	State            string             `json:"state" yaml:"state"`
	GatewayPlacement string             `json:"gateway_placement,omitempty" yaml:"gateway_placement,omitempty"`
	External         *vpnExternalStatus `json:"external,omitempty" yaml:"external,omitempty"`
	Profiles         []vpnProfileRow    `json:"profiles,omitempty" yaml:"profiles,omitempty"`
}

func (v *vpnOptions) statusCommand(options *globalOptions) *cobra.Command {
	var refresh bool
	cmd := &cobra.Command{
		Use:         "status",
		Short:       "Show configured multi-VPN profiles and Split-Tunnel Gateway status",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, v.daemon, viewVPN, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			type rawVPNRow struct {
				Kind            string          `json:"kind"`
				Placement       json.RawMessage `json:"placement,omitempty"`
				Profile         json.RawMessage `json:"profile,omitempty"`
				GatewaySplitDNS json.RawMessage `json:"gateway_split_dns,omitempty"`
			}
			rows, err := values[rawVPNRow](view)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			out := vpnStatusOutput{State: "unconfigured"}
			for _, r := range rows {
				switch {
				case r.Kind == "placement" && len(r.Placement) > 0:
					var p struct {
						Mode             string             `json:"mode"`
						GatewayPlacement string             `json:"gateway_placement"`
						External         *vpnExternalStatus `json:"external,omitempty"`
					}
					if json.Unmarshal(r.Placement, &p) == nil {
						out.Mode = p.Mode
						if p.GatewayPlacement != "" {
							out.GatewayPlacement = p.GatewayPlacement
						}
						if p.External != nil {
							out.External = p.External
						}
					}
				case r.Kind == "gateway_split_dns" && len(r.GatewaySplitDNS) > 0:
					var gw struct {
						Placement string `json:"placement"`
					}
					if json.Unmarshal(r.GatewaySplitDNS, &gw) == nil && gw.Placement != "" {
						out.GatewayPlacement = gw.Placement
					}
				case strings.HasPrefix(r.Kind, "profile:") && len(r.Profile) > 0:
					var prof vpnProfileRow
					if err := json.Unmarshal(r.Profile, &prof); err != nil {
						return printRefusal(cmd, options.format, fmt.Errorf("decode %s: %w", r.Kind, err))
					}
					out.Profiles = append(out.Profiles, prof)
				}
			}
			if out.Mode == "external" && out.External != nil && out.External.State != "" {
				out.State = out.External.State
			} else if len(out.Profiles) > 0 {
				out.State = "configured"
				for _, p := range out.Profiles {
					if strings.EqualFold(p.State, "connected") {
						out.State = "connected"
						break
					}
				}
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, out)
			}
			if out.GatewayPlacement != "" {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Split-Tunnel Gateway: %s\n", out.GatewayPlacement); err != nil {
					return err
				}
			}
			if out.Mode == "external" {
				extState := out.State
				if extState == "" {
					extState = "unconfigured"
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "vpn: external (%s)\n", extState); err != nil {
					return err
				}
				if out.External != nil {
					for _, target := range out.External.Targets {
						status := "reachable"
						if !target.Reachable {
							status = "unreachable"
							if target.Error != "" {
								status = fmt.Sprintf("unreachable (%s)", target.Error)
							}
						}
						if _, err := fmt.Fprintf(cmd.OutOrStdout(), "  - %s: %s\n", target.Target, status); err != nil {
							return err
						}
					}
				}
				if len(out.Profiles) > 0 {
					return renderVPNProfileTable(cmd.OutOrStdout(), out.Profiles)
				}
				return nil
			}
			if len(out.Profiles) > 0 {
				return renderVPNProfileTable(cmd.OutOrStdout(), out.Profiles)
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), "vpn: unconfigured (no VPN profiles configured)"); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "hint: import a VPN profile with `sw vpn import <path>` or discover local configs with `sw vpn discover`.")
			return err
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to re-read VPN status before printing")
	return cmd
}

func (v *vpnOptions) resolveTargetProfileID(cmd *cobra.Command, explicit string) (string, error) {
	if id := strings.TrimSpace(explicit); id != "" {
		return id, nil
	}
	profiles, err := v.vpnProfilesFromView(cmd, false)
	if err != nil {
		return "", err
	}
	for _, p := range profiles {
		if p.Default {
			return p.ID, nil
		}
	}
	if len(profiles) > 0 {
		return profiles[0].ID, nil
	}
	return "", clierror.New("SW_VPN_PROFILE_NOT_FOUND", "no VPN profile configured").
		WithHint("Import a VPN profile with `sw vpn import <path>` or discover local configs with `sw vpn discover`.")
}

func (v *vpnOptions) connectCommand(options *globalOptions) *cobra.Command {
	var source codeSource
	var profileFlag string
	cmd := &cobra.Command{
		Use:         "connect [profile]",
		Aliases:     []string{"up"},
		Short:       "Connect a VPN profile, prompting privately for a 2FA code when needed",
		Args:        cobra.MaximumNArgs(1),
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			if source.file != "" && source.stdin {
				return errors.New("--code-file and --code-stdin cannot be combined")
			}
			explicit := strings.TrimSpace(profileFlag)
			if len(args) > 0 && explicit == "" {
				explicit = strings.TrimSpace(args[0])
			}
			profileID, err := v.resolveTargetProfileID(cmd, explicit)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			prof, err := v.connectProfileThroughDaemon(cmd, v.daemon, profileID, source)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, prof)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Connected VPN profile %s (%s).\n", prof.ID, prof.Driver)
			return err
		},
	}
	cmd.Flags().StringVar(&profileFlag, "profile", "", "Named multi-VPN profile ID (see `sw vpn list`)")
	cmd.Flags().StringVar(&source.file, "code-file", "", "Read one fresh code from a private file when requested; otherwise prompt in the terminal")
	cmd.Flags().BoolVar(&source.stdin, "code-stdin", false, "Read one fresh code from stdin when requested, for apps; stdin must not be a terminal")
	cmd.Flags().StringVar(&source.attempt, "attempt", "", "Answer only this attempt of swd's code request, such as attempt-2; refuse if it has moved on")
	return cmd
}

func (v *vpnOptions) disconnectCommand(options *globalOptions) *cobra.Command {
	var profileFlag string
	cmd := &cobra.Command{
		Use:         "disconnect [profile]",
		Aliases:     []string{"down"},
		Short:       "Disconnect a named (or default) VPN profile",
		Args:        cobra.MaximumNArgs(1),
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			explicit := strings.TrimSpace(profileFlag)
			if len(args) > 0 && explicit == "" {
				explicit = strings.TrimSpace(args[0])
			}
			profileID, err := v.resolveTargetProfileID(cmd, explicit)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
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
		},
	}
	cmd.Flags().StringVar(&profileFlag, "profile", "", "Named multi-VPN profile ID (see `sw vpn list`)")
	return cmd
}

func (v *vpnOptions) deleteCommand(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:         "delete <profile>",
		Aliases:     []string{"rm", "remove"},
		Short:       "Disconnect and remove a configured VPN profile",
		Args:        cobra.ExactArgs(1),
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			profileID := strings.TrimSpace(args[0])
			res, err := submitSimpleOperation[map[string]any](cmd, v.daemon, capability.VpnProfileDeleteV1, map[string]any{"id": profileID})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted VPN profile %s.\n", profileID)
			return err
		},
	}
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
	return &cobra.Command{Use: "login", Short: "Log in to Google Cloud in a browser", Args: cobra.NoArgs, Annotations: gatewayAnnotations, RunE: func(cmd *cobra.Command, _ []string) error {
		return v.runGCloudLogin(cmd)
	}}
}

// maxCodeRenewals is how many times one unused code moves on to a renewed request.
const maxCodeRenewals = 2

// connectProfileThroughDaemon connects one named multi-VPN profile via swd's
// vpn.profile.connect.v1 Operation, prompting privately for a one-shot 2FA code
// whenever the VPN driver asks for CodeEntry.
func (v *vpnOptions) connectProfileThroughDaemon(cmd *cobra.Command, daemon daemonPaths, profileID string, source codeSource) (vpnProfileRow, error) {
	ctx := cmd.Context()
	access, err := daemon.open(cmd)
	if err != nil {
		return vpnProfileRow{}, err
	}
	client := access.client
	authority, err := client.authority(ctx)
	if err != nil {
		return vpnProfileRow{}, refusedAt(err)
	}
	var id string
	row, found, err := client.pendingAsk(ctx, capability.VpnProfileConnectV1)
	if err != nil {
		return vpnProfileRow{}, refusedAt(err)
	}
	joins := found && (profileID == "" || (row.Interaction != nil && row.Interaction.Subject == "vpn:"+profileID))
	if joins && profileID != "" && source == (codeSource{}) {
		// A connect left waiting for a code has already given up on the password manager.
		// Someone who asks again without a code in hand wants it asked again.
		cancelBestEffort(access, row.Operation)
		joins = false
	}
	if joins {
		id = row.Operation
	} else {
		key, err := newIntentKey()
		if err != nil {
			return vpnProfileRow{}, err
		}
		op, _, _, err := access.submitRoot(ctx, capability.VpnProfileConnectV1, key, false, map[string]any{"id": profileID})
		if holder, pending := pendingRefusal(err); pending {
			id = holder
		} else if err != nil {
			return vpnProfileRow{}, refusedAt(err)
		} else {
			id = op.ID
		}
	}
	codes, renewals := 0, 0
	var held []byte
	settled, err := followWithTwoStageInterrupt(ctx, cmd, client, id, authority, nil, func(op contract.Operation, attempt string, interaction *contract.Interaction) error {
		if interaction == nil {
			return v.answerAsk(cmd, client, op, attempt, source)
		}
		if source.attempt != "" && source.attempt != attempt {
			return vpnFailure{contract.ErrorCodeAttemptSuperseded, errors.New("the code request has changed; check the status before sending another code"), nil}
		}
		code := held
		held = nil
		if code == nil {
			if codes > 0 && (source.stdin || source.file != "") {
				return vpnFailure{contract.ErrorCodeAuthenticationFailed, errors.New("server requested another fresh code; run connect again"), nil}
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %s\n", interaction.Purpose)
			if code, err = readCode(cmd, source); err != nil {
				return vpnFailure{contract.ErrorCodeCodeRequired, err, nil}
			}
			codes++
		}
		err := client.answer(ctx, op.ID, attempt, map[string]any{"code": string(code)})
		var refused *daemonRefusal
		superseded := errors.As(err, &refused) && refused.detail.Code == contract.ErrorCodeAttemptSuperseded
		if superseded && source.attempt == "" && renewals < maxCodeRenewals {
			// The request was renewed while the person typed, so the server never saw this
			// code. Keep it for the request that took its place.
			renewals++
			held = code
			return nil
		}
		clear(code)
		if superseded {
			return vpnFailure{contract.ErrorCodeAttemptSuperseded, errors.New("the code request has changed; check the status before sending another code"), nil}
		}
		return refusedAt(err)
	})
	clear(held)
	if err != nil {
		return vpnProfileRow{}, err
	}
	var out struct {
		Profile vpnProfileRow `json:"profile"`
	}
	if err := settledResult(settled, &out); err != nil {
		return vpnProfileRow{}, err
	}
	return out.Profile, nil
}

func (v *vpnOptions) answerAsk(cmd *cobra.Command, client daemonClient, op contract.Operation, attempt string, source codeSource) error {
	if source.stdin {
		return errAskPending(op, attempt, hintContextFor(cmd, client))
	}
	return askInTerminal(cmd, client, op, attempt)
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
