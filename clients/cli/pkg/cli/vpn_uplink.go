package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type netdUplinkGrant struct {
	ID         string    `json:"uplink_id" yaml:"uplink_id"`
	ProfileID  string    `json:"profile_id" yaml:"profile_id"`
	SocketPath string    `json:"socket_path" yaml:"socket_path"`
	AllowHosts []string  `json:"allow_hosts,omitempty" yaml:"allow_hosts,omitempty"`
	AllowCIDRs []string  `json:"allow_cidrs,omitempty" yaml:"allow_cidrs,omitempty"`
	RejectQUIC bool      `json:"reject_quic,omitempty" yaml:"reject_quic,omitempty"`
	CreatedAt  time.Time `json:"created_at" yaml:"created_at"`
	ExpiresAt  time.Time `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
}

type netdCreateUplinkRequest struct {
	ID         string   `json:"uplink_id,omitempty"`
	ProfileID  string   `json:"profile_id"`
	AllowHosts []string `json:"allow_hosts,omitempty"`
	AllowCIDRs []string `json:"allow_cidrs,omitempty"`
	RejectQUIC bool     `json:"reject_quic,omitempty"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"`
}

type netdRevokeUplinkResponse struct {
	Revoked  bool   `json:"revoked" yaml:"revoked"`
	UplinkID string `json:"uplink_id" yaml:"uplink_id"`
}

func defaultNetdSocketPath() string {
	rootSock := "/run/somewhere/netd/control.sock"
	if runtime.GOOS == "darwin" {
		rootSock = "/var/run/somewhere/netd/control.sock"
	}
	if _, err := os.Stat(rootSock); err == nil {
		return rootSock
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "somewhere", "netd", "control.sock")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".local", "state", "somewhere", "netd", "control.sock")
	}
	return rootSock
}

func resolveNetdSocketFlag(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	return defaultNetdSocketPath()
}

func (v *vpnOptions) uplinkCommand(options *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "uplink",
		Short: "Create, list, and revoke per-sandbox sw-netd data-plane uplinks",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(
		v.uplinkCreateCommand(options),
		v.uplinkListCommand(options),
		v.uplinkRevokeCommand(options),
	)
	return cmd
}

func (v *vpnOptions) uplinkCreateCommand(options *globalOptions) *cobra.Command {
	var (
		profileID  string
		uplinkID   string
		allowHosts []string
		allowCIDRs []string
		ttlSeconds int
		rejectQUIC bool
		socketPath string
	)
	cmd := &cobra.Command{
		Use:         "create",
		Short:       "Create a scoped per-sandbox sw-netd uplink socket",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(profileID) == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_NET_INVALID_ARGUMENT", "--profile is required"))
			}
			grant, err := createNetdUplink(cmd.Context(), resolveNetdSocketFlag(socketPath), netdCreateUplinkRequest{
				ID:         strings.TrimSpace(uplinkID),
				ProfileID:  strings.TrimSpace(profileID),
				AllowHosts: allowHosts,
				AllowCIDRs: allowCIDRs,
				RejectQUIC: rejectQUIC,
				TTLSeconds: ttlSeconds,
			})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, grant)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Created uplink %s for profile %s at %s\n", grant.ID, grant.ProfileID, grant.SocketPath)
			return err
		},
	}
	cmd.Flags().StringVar(&profileID, "profile", "", "Target VPN profile ID (required)")
	cmd.Flags().StringVar(&uplinkID, "id", "", "Optional explicit uplink identifier")
	cmd.Flags().StringArrayVar(&allowHosts, "allow-host", nil, "Allowed hostname pattern (repeatable, e.g. *.corp.example)")
	cmd.Flags().StringArrayVar(&allowCIDRs, "allow-cidr", nil, "Allowed destination CIDR prefix (repeatable, e.g. 10.20.0.0/16)")
	cmd.Flags().IntVar(&ttlSeconds, "ttl", 0, "Optional uplink TTL in seconds")
	cmd.Flags().BoolVar(&rejectQUIC, "reject-quic", false, "Reject UDP/443 (QUIC) traffic on this uplink")
	cmd.Flags().StringVar(&socketPath, "socket", "", "sw-netd control.sock path (auto-discovered by default)")
	return cmd
}

func (v *vpnOptions) uplinkListCommand(options *globalOptions) *cobra.Command {
	var socketPath string
	cmd := &cobra.Command{
		Use:         "list",
		Aliases:     []string{"ls"},
		Short:       "List active sw-netd per-sandbox uplinks",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			grants, err := listNetdUplinks(cmd.Context(), resolveNetdSocketFlag(socketPath))
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, grants)
			}
			return renderNetdUplinkTable(cmd.OutOrStdout(), grants)
		},
	}
	cmd.Flags().StringVar(&socketPath, "socket", "", "sw-netd control.sock path (auto-discovered by default)")
	return cmd
}

func (v *vpnOptions) uplinkRevokeCommand(options *globalOptions) *cobra.Command {
	var socketPath string
	cmd := &cobra.Command{
		Use:         "revoke <uplink-id>",
		Aliases:     []string{"rm", "delete"},
		Short:       "Revoke an active sw-netd per-sandbox uplink and tear down its connections",
		Args:        cobra.ExactArgs(1),
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.TrimSpace(args[0])
			res, err := revokeNetdUplink(cmd.Context(), resolveNetdSocketFlag(socketPath), id)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Revoked uplink %s.\n", res.UplinkID)
			return err
		},
	}
	cmd.Flags().StringVar(&socketPath, "socket", "", "sw-netd control.sock path (auto-discovered by default)")
	return cmd
}

func renderNetdUplinkTable(w io.Writer, grants []netdUplinkGrant) error {
	if len(grants) == 0 {
		_, err := fmt.Fprintln(w, "No active uplinks.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tPROFILE\tSOCKET\tALLOW_HOSTS\tALLOW_CIDRS\tEXPIRES"); err != nil {
		return err
	}
	for _, g := range grants {
		hosts := "-"
		if len(g.AllowHosts) > 0 {
			hosts = strings.Join(g.AllowHosts, ",")
		}
		cidrs := "-"
		if len(g.AllowCIDRs) > 0 {
			cidrs = strings.Join(g.AllowCIDRs, ",")
		}
		expires := "never"
		if !g.ExpiresAt.IsZero() {
			expires = g.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", g.ID, g.ProfileID, g.SocketPath, hosts, cidrs, expires); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func createNetdUplink(ctx context.Context, socketPath string, reqBody netdCreateUplinkRequest) (netdUplinkGrant, error) {
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return netdUplinkGrant{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/uplinks", bytes.NewReader(raw))
	if err != nil {
		return netdUplinkGrant{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := multiVPNHTTPClient(socketPath).Do(req)
	if err != nil {
		return netdUplinkGrant{}, clierror.New("SW_NETD_UNREACHABLE", fmt.Sprintf("cannot reach sw-netd at %s: %v", socketPath, err)).
			WithHint("Start sw-netd with `sw vpn multi-start` or pass --socket <path>.")
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return netdUplinkGrant{}, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return netdUplinkGrant{}, decodeNetdError(resp.StatusCode, body)
	}
	var grant netdUplinkGrant
	if err := json.Unmarshal(body, &grant); err != nil {
		return netdUplinkGrant{}, err
	}
	return grant, nil
}

func listNetdUplinks(ctx context.Context, socketPath string) ([]netdUplinkGrant, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/uplinks", http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := multiVPNHTTPClient(socketPath).Do(req)
	if err != nil {
		return nil, clierror.New("SW_NETD_UNREACHABLE", fmt.Sprintf("cannot reach sw-netd at %s: %v", socketPath, err)).
			WithHint("Start sw-netd with `sw vpn multi-start` or pass --socket <path>.")
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, decodeNetdError(resp.StatusCode, body)
	}
	var payload struct {
		Uplinks []netdUplinkGrant `json:"uplinks"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	return payload.Uplinks, nil
}

func revokeNetdUplink(ctx context.Context, socketPath, uplinkID string) (netdRevokeUplinkResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "http://unix/v1/uplinks/"+url.PathEscape(uplinkID), http.NoBody)
	if err != nil {
		return netdRevokeUplinkResponse{}, err
	}
	resp, err := multiVPNHTTPClient(socketPath).Do(req)
	if err != nil {
		return netdRevokeUplinkResponse{}, clierror.New("SW_NETD_UNREACHABLE", fmt.Sprintf("cannot reach sw-netd at %s: %v", socketPath, err)).
			WithHint("Start sw-netd with `sw vpn multi-start` or pass --socket <path>.")
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return netdRevokeUplinkResponse{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return netdRevokeUplinkResponse{}, decodeNetdError(resp.StatusCode, body)
	}
	var out netdRevokeUplinkResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return netdRevokeUplinkResponse{}, err
	}
	if out.UplinkID == "" {
		out.UplinkID = uplinkID
	}
	return out, nil
}

func decodeNetdError(status int, body []byte) error {
	var env struct {
		Error struct {
			Code       string `json:"code"`
			Message    string `json:"message"`
			NextAction string `json:"next_action,omitempty"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &env) == nil && env.Error.Code != "" {
		err := clierror.New(env.Error.Code, env.Error.Message)
		if env.Error.NextAction != "" {
			err = err.WithHint(env.Error.NextAction)
		}
		return err
	}
	return clierror.New("SW_NETD_FAILED", fmt.Sprintf("sw-netd returned HTTP %d: %s", status, strings.TrimSpace(string(body))))
}
