package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type vpnAddressPoolStats struct {
	Prefix         string `json:"prefix"`
	Used           int    `json:"used"`
	Capacity       int    `json:"capacity"`
	UtilizationPct int    `json:"utilization_pct"`
	ActiveFlows    int    `json:"active_flows"`
	Evictions      uint64 `json:"evictions"`
	ExhaustedCount uint64 `json:"exhausted_count"`
}

type vpnAddressEntry struct {
	Address     string    `json:"address"`
	Name        string    `json:"name"`
	ActiveFlows int       `json:"active_flows"`
	LastUsed    time.Time `json:"last_used"`
}

type vpnAddressesSnapshot struct {
	Stats   vpnAddressPoolStats `json:"stats"`
	Entries []vpnAddressEntry   `json:"entries"`
}

type vpnPruneAddressesRequest struct {
	OlderThan string `json:"older_than,omitempty"`
	Match     string `json:"match,omitempty"`
}

type vpnPruneAddressesResponse struct {
	Removed int                 `json:"removed"`
	Stats   vpnAddressPoolStats `json:"stats"`
}

func nativeSocketClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
			},
		},
	}
}

func (v *vpnOptions) addressesCommand(options *globalOptions) *cobra.Command {
	command := &cobra.Command{
		Use:         "addresses",
		Short:       "Inspect or prune synthetic hostname addresses on the native gateway",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return v.listAddresses(cmd, options)
		},
	}
	var olderThan, match string
	prune := &cobra.Command{
		Use:         "prune",
		Short:       "Prune idle synthetic hostname addresses without restarting the VPN",
		Args:        cobra.NoArgs,
		Annotations: gatewayAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			socket, err := v.nativeControlSocket()
			if err != nil {
				return err
			}
			body, err := json.Marshal(vpnPruneAddressesRequest{OlderThan: olderThan, Match: match})
			if err != nil {
				return err
			}
			req, err := http.NewRequestWithContext(cmd.Context(), http.MethodPost, "http://unix/v1/addresses/prune", bytes.NewReader(body))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			httpResp, err := nativeSocketClient(socket).Do(req)
			if err != nil {
				return err
			}
			defer func() { _ = httpResp.Body.Close() }()
			if httpResp.StatusCode >= 300 {
				return fmt.Errorf("prune addresses failed with HTTP %d", httpResp.StatusCode)
			}
			var resp vpnPruneAddressesResponse
			if err := json.NewDecoder(httpResp.Body).Decode(&resp); err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, resp)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "pruned %d idle address(es); pool %s now %d/%d (%d%%, %d active)\n",
				resp.Removed, resp.Stats.Prefix, resp.Stats.Used, resp.Stats.Capacity, resp.Stats.UtilizationPct, resp.Stats.ActiveFlows)
			return err
		},
	}
	prune.Flags().StringVar(&olderThan, "older-than", "", "Only prune entries idle for at least this duration (e.g. 24h, 30m)")
	prune.Flags().StringVar(&match, "match", "", "Only prune hostnames matching this glob pattern (e.g. *.staging-ns25.*)")
	command.AddCommand(prune)
	return command
}

func (v *vpnOptions) listAddresses(cmd *cobra.Command, options *globalOptions) error {
	socket, err := v.nativeControlSocket()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, "http://unix/v1/addresses", nil)
	if err != nil {
		return err
	}
	httpResp, err := nativeSocketClient(socket).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = httpResp.Body.Close() }()
	if httpResp.StatusCode >= 300 {
		return fmt.Errorf("list addresses failed with HTTP %d", httpResp.StatusCode)
	}
	var snap vpnAddressesSnapshot
	if err := json.NewDecoder(httpResp.Body).Decode(&snap); err != nil {
		return err
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, snap)
	}
	st := snap.Stats
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "pool %s: %d/%d (%d%%, %d active, %d evicted, %d exhausted)\n",
		st.Prefix, st.Used, st.Capacity, st.UtilizationPct, st.ActiveFlows, st.Evictions, st.ExhaustedCount); err != nil {
		return err
	}
	for _, e := range snap.Entries {
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "  %-15s  %-48s  active=%d  last=%s\n",
			e.Address, e.Name, e.ActiveFlows, e.LastUsed.Local().Format(time.DateTime)); err != nil {
			return err
		}
	}
	return nil
}

func (v *vpnOptions) nativeControlSocket() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	defaultState := filepath.Join(home, ".local", "state", "somewhere", "vpn-native")
	settingsPath := v.nativeSettings
	if settingsPath == "" {
		settingsPath = filepath.Join(defaultState, "profile", "settings.json")
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		return "", fmt.Errorf("read native gateway settings %s: %w", settingsPath, err)
	}
	var cfg struct {
		StateDir string `json:"state_dir"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", fmt.Errorf("parse native gateway settings %s: %w", settingsPath, err)
	}
	if cfg.StateDir == "" {
		cfg.StateDir = defaultState
	}
	return filepath.Join(cfg.StateDir, "control.sock"), nil
}
