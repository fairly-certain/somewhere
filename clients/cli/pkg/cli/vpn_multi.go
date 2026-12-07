package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

// vpnProfileRow decodes one `kind: "profile:<id>"` row emitted by forged's `vpn` View.
type vpnProfileRow struct {
	ID              string   `json:"id" yaml:"id"`
	Driver          string   `json:"driver" yaml:"driver"`
	Placement       string   `json:"placement,omitempty" yaml:"placement,omitempty"`
	RoutingMode     string   `json:"routing_mode,omitempty" yaml:"routing_mode,omitempty"`
	Default         bool     `json:"default,omitempty" yaml:"default,omitempty"`
	State           string   `json:"state" yaml:"state"`
	SwitchedOff     bool     `json:"switched_off,omitempty" yaml:"switched_off,omitempty"`
	Enabled         bool     `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Domains         []string `json:"domains,omitempty" yaml:"domains,omitempty"`
	Routes          []string `json:"routes,omitempty" yaml:"routes,omitempty"`
	SyntheticPrefix string   `json:"synthetic_prefix,omitempty" yaml:"synthetic_prefix,omitempty"`
	SocksAddr       string   `json:"socks_addr,omitempty" yaml:"socks_addr,omitempty"`
	HTTPAddr        string   `json:"http_addr,omitempty" yaml:"http_addr,omitempty"`
	MFAMode         string   `json:"mfa_mode,omitempty" yaml:"mfa_mode,omitempty"`
	OTPBinding      string   `json:"otp_binding,omitempty" yaml:"otp_binding,omitempty"`
	PasswordBinding string   `json:"password_binding,omitempty" yaml:"password_binding,omitempty"`
	Problem         string   `json:"problem,omitempty" yaml:"problem,omitempty"`
}

// listCommand is `sw vpn list`: reads all configured VPN profiles from swd's `vpn`
// View (falling back to the local `sw-vpnd multi` control socket if `--multi-socket` is
// given), showing simultaneous tunnels, drivers, domains, and proxy addresses.
func (v *vpnOptions) listCommand(options *globalOptions) *cobra.Command {
	var refresh bool
	var multiSocket string
	cmd := &cobra.Command{
		Use:         "list",
		Aliases:     []string{"ls"},
		Short:       "List all configured VPN profiles and their live states",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var profiles []vpnProfileRow
			var err error
			if multiSocket != "" {
				profiles, err = fetchMultiVPNProfiles(cmd.Context(), multiSocket)
			} else {
				profiles, err = v.vpnProfilesFromView(cmd, refresh)
			}
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, profiles)
			}
			return renderVPNProfileTable(cmd.OutOrStdout(), profiles)
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to re-read VPN status before listing")
	cmd.Flags().StringVar(&multiSocket, "multi-socket", "", "Read directly from a sw-vpnd multi control socket")
	return cmd
}

func (v *vpnOptions) vpnProfilesFromView(cmd *cobra.Command, refresh bool) ([]vpnProfileRow, error) {
	view, err := observe(cmd, v.daemon, viewVPN, refresh)
	if err != nil {
		return nil, err
	}
	type rawVPNRow struct {
		Kind    string          `json:"kind"`
		Profile json.RawMessage `json:"profile,omitempty"`
	}
	rows, err := values[rawVPNRow](view)
	if err != nil {
		return nil, err
	}
	out := make([]vpnProfileRow, 0, len(rows))
	for _, r := range rows {
		if !strings.HasPrefix(r.Kind, "profile:") || len(r.Profile) == 0 {
			continue
		}
		var prof vpnProfileRow
		if err := json.Unmarshal(r.Profile, &prof); err != nil {
			return nil, fmt.Errorf("decode %s: %w", r.Kind, err)
		}
		out = append(out, prof)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func renderVPNProfileTable(w io.Writer, profiles []vpnProfileRow) error {
	if len(profiles) == 0 {
		_, err := fmt.Fprintln(w, "No VPN profiles configured.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "NAME\tDRIVER\tROUTING\tPLACEMENT\tSTATE\tAUTH\tDOMAINS\tPROXY"); err != nil {
		return err
	}
	for _, p := range profiles {
		name := p.ID
		if p.Default {
			name += "*"
		}
		state := p.State
		if state == "" {
			state = "configured"
		}
		routing := p.RoutingMode
		if routing == "" {
			routing = "split_gateway"
		}
		auth := "-"
		switch {
		case p.OTPBinding != "" && p.PasswordBinding != "":
			auth = "otp:" + p.OTPBinding + ",pw:" + p.PasswordBinding
		case p.OTPBinding != "":
			auth = "otp:" + p.OTPBinding
		case p.PasswordBinding != "":
			auth = "pw:" + p.PasswordBinding
		case p.MFAMode != "" && p.MFAMode != "auto":
			auth = p.MFAMode
		}
		domains := "-"
		if len(p.Domains) > 0 {
			domains = strings.Join(p.Domains, ",")
		}
		proxy := "-"
		switch {
		case p.SocksAddr != "" && p.HTTPAddr != "":
			proxy = "socks:" + p.SocksAddr + " http:" + p.HTTPAddr
		case p.SocksAddr != "":
			proxy = "socks:" + p.SocksAddr
		case p.HTTPAddr != "":
			proxy = "http:" + p.HTTPAddr
		}
		placement := p.Placement
		if placement == "" {
			placement = "userspace"
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", name, p.Driver, routing, placement, state, auth, domains, proxy); err != nil {
			return err
		}
	}
	return tw.Flush()
}

// switchDefaultCommand is `sw vpn default <name>` (alias `switch`): updates the default
// fallback VPN via `vpn.profile.switch-default.v1` (or directly via `--multi-socket`).
func (v *vpnOptions) switchDefaultCommand(options *globalOptions) *cobra.Command {
	var multiSocket string
	cmd := &cobra.Command{
		Use:         "default <name>",
		Aliases:     []string{"switch"},
		Short:       "Switch the default fallback VPN profile",
		Args:        cobra.ExactArgs(1),
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if multiSocket != "" {
				res, err := postMultiVPNControl(cmd.Context(), multiSocket, "switch-default", name)
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				if structured(options.format) {
					return output.Encode(cmd.OutOrStdout(), options.format, res)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Default VPN switched to %s.\n", name)
				return err
			}
			res, err := submitSimpleOperation[map[string]any](cmd, v.daemon, capability.VpnProfileSwitchDefaultV1, map[string]any{"id": name})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Default VPN switched to %s.\n", name)
			return err
		},
	}
	cmd.Flags().StringVar(&multiSocket, "multi-socket", "", "Control socket for sw-vpnd multi (direct fallback)")
	return cmd
}

// multiStartCommand is `sw vpn multi-start`: starts `sw-netd serve --compat-vpnd`
// when `sw-netd` is available (or falls back to legacy `sw-vpnd multi` when
// `--legacy-vpnd` is passed or `sw-netd` is absent).
func (v *vpnOptions) multiStartCommand() *cobra.Command {
	var configPath, socketPath, httpProxy, socksProxy string
	var legacyVPND bool
	cmd := &cobra.Command{
		Use:         "multi-start",
		Short:       "Run the simultaneous userspace multi-VPN daemon (sw-netd or sw-vpnd multi)",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !legacyVPND {
				if netdBin, err := findNetd(); err == nil {
					args := []string{"serve", "--compat-vpnd"}
					if configPath != "" {
						args = append(args, "--vpns-config", configPath)
					}
					if socketPath != "" {
						args = append(args, "--compat-socket", socketPath)
					}
					if httpProxy != "" {
						args = append(args, "--http-proxy", httpProxy)
					}
					if socksProxy != "" {
						args = append(args, "--socks-proxy", socksProxy)
					}
					_, runErr := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{
						Name:        netdBin,
						Args:        args,
						Stdin:       os.Stdin,
						Stdout:      cmd.OutOrStdout(),
						Stderr:      cmd.ErrOrStderr(),
						Interactive: true,
					})
					return runErr
				}
			}

			bin, err := findVPND()
			if err != nil {
				return clierror.New("SW_VPND_NOT_FOUND", err.Error()).
					WithHint("Install sw-netd or sw-vpnd alongside sw or ensure it is on PATH.")
			}
			args := []string{"multi"}
			if configPath != "" {
				args = append(args, "--config", configPath)
			}
			if socketPath != "" {
				args = append(args, "--socket", socketPath)
			}
			if httpProxy != "" {
				args = append(args, "--http-proxy", httpProxy)
			}
			if socksProxy != "" {
				args = append(args, "--socks-proxy", socksProxy)
			}
			_, err = (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{
				Name:        bin,
				Args:        args,
				Stdin:       os.Stdin,
				Stdout:      cmd.OutOrStdout(),
				Stderr:      cmd.ErrOrStderr(),
				Interactive: true,
			})
			return err
		},
	}
	cmd.Flags().StringVar(&configPath, "vpn-config", "", "Multi-VPN YAML/JSON config file (default ~/.config/somewhere/vpns.yaml)")
	cmd.Flags().StringVar(&socketPath, "socket", "", "Control socket path (default ~/.local/state/somewhere/vpns/control.sock)")
	cmd.Flags().StringVar(&httpProxy, "http-proxy", "", "Unified HTTP CONNECT proxy address (e.g. 127.0.0.1:8118)")
	cmd.Flags().StringVar(&socksProxy, "socks-proxy", "", "Unified SOCKS5 proxy address (e.g. 127.0.0.1:1080)")
	cmd.Flags().BoolVar(&legacyVPND, "legacy-vpnd", false, "Force legacy sw-vpnd multi instead of sw-netd serve --compat-vpnd")
	return cmd
}

func findNetd() (string, error) {
	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), "sw-netd")
		if info, statErr := os.Stat(sibling); statErr == nil && !info.IsDir() {
			return sibling, nil
		}
	}
	return exec.LookPath("sw-netd")
}

func findVPND() (string, error) {
	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), "sw-vpnd")
		if info, statErr := os.Stat(sibling); statErr == nil && !info.IsDir() {
			return sibling, nil
		}
	}
	return exec.LookPath("sw-vpnd")
}

func multiVPNHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

func fetchMultiVPNProfiles(ctx context.Context, socketPath string) ([]vpnProfileRow, error) {
	client := multiVPNHTTPClient(socketPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/vpns", http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, clierror.New("SW_VPN_MULTI_UNREACHABLE", fmt.Sprintf("cannot reach VPN daemon at %s: %v", socketPath, err)).
			WithHint("Start the multi-VPN daemon with sw vpn multi-start.")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return fetchNetdStatusProfiles(ctx, client)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, clierror.New("SW_VPN_MULTI_FAILED", fmt.Sprintf("GET /v1/vpns returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
	}
	var payload struct {
		VPNs []vpnProfileRow `json:"vpns"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.VPNs, nil
}

func fetchNetdStatusProfiles(ctx context.Context, client *http.Client) ([]vpnProfileRow, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/status", http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, clierror.New("SW_VPN_MULTI_UNREACHABLE", fmt.Sprintf("cannot reach sw-netd status endpoint: %v", err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, clierror.New("SW_VPN_MULTI_FAILED", fmt.Sprintf("GET /v1/status returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
	}
	var payload struct {
		Profiles []struct {
			Meta struct {
				ID      string         `json:"id"`
				Driver  string         `json:"driver"`
				Domains []string       `json:"domains,omitempty"`
				Routes  []string       `json:"routes,omitempty"`
				Config  map[string]any `json:"config,omitempty"`
			} `json:"meta"`
			State string `json:"state"`
			Error *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error,omitempty"`
		} `json:"profiles"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	out := make([]vpnProfileRow, 0, len(payload.Profiles))
	for _, p := range payload.Profiles {
		drv := p.Meta.Driver
		if drv == "hostiface" {
			drv = "host-interface"
		}
		enabled := true
		if b, ok := p.Meta.Config["compat_enabled"].(bool); ok {
			enabled = b
		}
		isDefault, _ := p.Meta.Config["compat_default"].(bool)
		routingMode, _ := p.Meta.Config["compat_routing_mode"].(string)
		socksAddr, _ := p.Meta.Config["compat_socks_listen"].(string)
		httpAddr, _ := p.Meta.Config["compat_http_listen"].(string)
		mfaMode, _ := p.Meta.Config["mfa_mode"].(string)
		problem := ""
		if p.Error != nil {
			switch {
			case p.Error.Code != "" && p.Error.Message != "":
				problem = p.Error.Code + ": " + p.Error.Message
			case p.Error.Message != "":
				problem = p.Error.Message
			default:
				problem = p.Error.Code
			}
		}
		out = append(out, vpnProfileRow{
			ID:          p.Meta.ID,
			Driver:      drv,
			RoutingMode: routingMode,
			Default:     isDefault,
			State:       normalizeNetdProfileState(p.State),
			Enabled:     enabled,
			Domains:     p.Meta.Domains,
			Routes:      p.Meta.Routes,
			SocksAddr:   socksAddr,
			HTTPAddr:    httpAddr,
			MFAMode:     mfaMode,
			Problem:     problem,
		})
	}
	return out, nil
}

func normalizeNetdProfileState(state string) string {
	switch state {
	case "needs_auth":
		return "needs_code"
	case "reconnecting":
		return "connecting"
	case "disconnected_guarded":
		return "disconnected"
	default:
		return state
	}
}

func postMultiVPNControl(ctx context.Context, socketPath, action, vpn string) (map[string]any, error) {
	body, err := json.Marshal(map[string]string{"action": action, "vpn": vpn})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/control", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := multiVPNHTTPClient(socketPath).Do(req)
	if err != nil {
		return nil, clierror.New("SW_VPN_MULTI_UNREACHABLE", fmt.Sprintf("cannot reach sw-vpnd multi at %s: %v", socketPath, err)).
			WithHint("Start the multi-VPN daemon with sw vpn multi-start.")
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, clierror.New("SW_VPN_MULTI_FAILED", fmt.Sprintf("multi-vpn %s %s failed (%d): %s", action, vpn, resp.StatusCode, strings.TrimSpace(string(raw))))
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}
