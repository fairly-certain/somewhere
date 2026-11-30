package workvpn

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// TailnetState contains only the enrolment information needed by the owner.
type TailnetState struct {
	BackendState string `json:"BackendState"`
	AuthURL      string `json:"AuthURL,omitempty"`
	Self         struct {
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
	} `json:"Self"`
}

// EnsureTailnet preserves an existing login or pending enrolment instead of issuing competing login links.
func EnsureTailnet(ctx context.Context, r runner.Runner, c Config) (TailnetState, error) {
	if err := c.Validate(); err != nil {
		return TailnetState{}, err
	}
	args := []string{"set", "--hostname=forge-work-vpn", "--ssh", "--accept-dns=false", "--accept-routes=false", "--advertise-routes=" + strings.Join(c.TailnetRoutes(), ",")}
	if _, err := r.Run(ctx, runner.Command{Name: "tailscale", Args: args, DiscardOutput: true}); err != nil {
		return TailnetState{}, fmt.Errorf("cannot configure gateway Tailscale preferences: %w", err)
	}
	state, err := readTailnet(ctx, r)
	if err != nil {
		return state, err
	}
	if state.BackendState == "Running" || state.AuthURL != "" {
		return state, nil
	}
	args[0] = "up"
	args = append(args, "--timeout=5s")
	// A pending login normally reaches this timeout. Never print or log the CLI's login output.
	_, _ = r.Run(ctx, runner.Command{Name: "tailscale", Args: args, DiscardOutput: true})
	return readTailnet(ctx, r)
}

func readTailnet(ctx context.Context, r runner.Runner) (TailnetState, error) {
	result, err := r.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"status", "--json"}})
	if err != nil {
		return TailnetState{}, fmt.Errorf("cannot read gateway Tailscale state: %w", err)
	}
	var state TailnetState
	if err := json.Unmarshal(result.Stdout, &state); err != nil {
		return state, fmt.Errorf("invalid gateway Tailscale response: %w", err)
	}
	return state, nil
}
