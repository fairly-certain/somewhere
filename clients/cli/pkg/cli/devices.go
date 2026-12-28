package cli

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// sw devices status reads swd's read-only device seat diagnostics (GET /v1/devices/status):
// the local seat's readiness, OS permissions, drain state and Tailscale health, and each
// enrolled peer's canonical route with the remediation hints swd derived for it. It never
// drives a seat. A delegated agent run reads it under its grant with --delegation, which
// names the read-only diagnostics scope alongside the grant's Decision.

const (
	devicesStatusPath = "/v1/devices/status"
	// deviceScopeHeader names a delegated run's device scope; diagnostics:read is the only
	// one swd accepts, and only on GET /v1/devices/status.
	deviceScopeHeader     = "Sw-Device-Scope"
	deviceScopeDiagnostic = "diagnostics:read"
)

// The canonical network path kinds (plugged_in_protocol::seat::NetworkPath).
const (
	networkPathDirectLAN          = "direct_lan"
	networkPathTailscaleDirect    = "tailscale_direct"
	networkPathTailscalePeerRelay = "tailscale_peer_relay"
	networkPathTailscaleDERP      = "tailscale_derp"
	networkPathIdle               = "idle"
	networkPathUnavailable        = "unavailable"
)

// devicesStatus is the GET /v1/devices/status document.
type devicesStatus struct {
	ContractVersion int           `json:"contract_version"`
	Scope           string        `json:"scope"`
	Delegated       bool          `json:"delegated"`
	Policy          devicesPolicy `json:"policy"`
	Local           devicesLocal  `json:"local"`
	Peers           []devicesPeer `json:"peers"`
	PeersError      string        `json:"peers_error,omitempty"`
}

type devicesPolicy struct {
	AllowRouterPortmappingHints bool `json:"allow_router_portmapping_hints"`
}

type devicesLocal struct {
	Daemon        string           `json:"daemon"`
	Draining      bool             `json:"draining"`
	AgentRunning  bool             `json:"agent_running"`
	Readiness     string           `json:"readiness"`
	OS            string           `json:"os"`
	FormFactor    string           `json:"form_factor"`
	Roles         []string         `json:"roles"`
	OSPermissions map[string]any   `json:"os_permissions,omitempty"`
	Sources       []devicesSource  `json:"sources,omitzero"`
	Tailscale     devicesTailscale `json:"tailscale"`
	Error         string           `json:"error,omitempty"`
}

// A nil slice means the host did not report sources. Preserve an explicit
// empty list and distinguish an absent token flag from false.
type devicesSource struct {
	Mode           string `json:"mode,omitempty"`
	Readiness      string `json:"readiness,omitempty"`
	TokenPersisted *bool  `json:"token_persisted,omitempty"`
}

func formatDeviceSources(sources []devicesSource) string {
	if sources == nil {
		return "unknown"
	}
	if len(sources) == 0 {
		return "none reported"
	}
	rows := make([]string, 0, len(sources))
	for _, source := range sources {
		token := "unknown"
		if source.TokenPersisted != nil {
			token = yesNo(*source.TokenPersisted)
		}
		row := fmt.Sprintf("%s=%s (saved token=%s)", cmpOr(source.Mode, "unknown"), cmpOr(source.Readiness, "unknown"), token)
		if source.TokenPersisted != nil && *source.TokenPersisted {
			row += " [capture unverified]"
		}
		rows = append(rows, row)
	}
	return strings.Join(rows, ", ")
}

type devicesTailscale struct {
	Reachable      bool     `json:"reachable"`
	BackendState   string   `json:"backend_state,omitempty"`
	HealthWarnings []string `json:"health_warnings"`
}

type devicesPeer struct {
	Daemon           string               `json:"daemon"`
	DisplayName      string               `json:"display_name"`
	Reachable        bool                 `json:"reachable"`
	Draining         bool                 `json:"draining"`
	AgentRunning     bool                 `json:"agent_running"`
	Readiness        string               `json:"readiness"`
	OS               string               `json:"os"`
	FormFactor       string               `json:"form_factor"`
	Roles            []string             `json:"roles"`
	OSPermissions    map[string]any       `json:"os_permissions,omitempty"`
	Sources          []devicesSource      `json:"sources,omitzero"`
	NetworkPath      devicesNetworkPath   `json:"network_path"`
	NetworkPathKind  string               `json:"network_path_kind"`
	RemediationHints []devicesRemediation `json:"remediation_hints"`
	Error            string               `json:"error,omitempty"`
}

type devicesNetworkPath struct {
	Kind   string `json:"kind"`
	Region string `json:"region,omitempty"`
}

type devicesRemediation struct {
	ID       string `json:"id"`
	Priority int    `json:"priority"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

// newDevicesCommand is sw devices, mounted under sw admin and hidden at the top level.
func newDevicesCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "devices",
		Short: "Read device seat diagnostics: readiness, OS permissions, drain state and peer routes",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newDevicesStatusCommand(options, daemon))
	return cmd
}

// newDevicesStatusCommand is sw devices status.
func newDevicesStatusCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var delegation string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the local seat and each enrolled peer's readiness, drain state, route and remediation hints",
		Long: `Reads swd's read-only device diagnostics: the local seat's readiness, OS permissions, drain state and
Tailscale health, and for each enrolled peer its readiness, drain state, OS permissions and canonical
network path (direct_lan, tailscale_direct, tailscale_peer_relay, tailscale_derp, idle or unavailable),
with the ordered remediation hints swd derived for a degraded route. An idle peer has no recent traffic;
it is not relayed. Nothing here drives a seat.

A delegated agent run passes --delegation with its grant's Decision; the grant needs a device-diagnostics
ceiling, and the read is recorded on it.`,
		Example: `  sw devices status
  sw devices status -o json
  sw devices status --delegation dec_01JBQ8M7A4C6E8G0J274N6Q8UN -o json`,
		Args: cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := daemon.clientForCmd(cmd).withErrOut(cmd.ErrOrStderr())
			if dec := strings.TrimSpace(delegation); dec != "" {
				headers := http.Header{}
				headers.Set(contract.DelegationHeader, dec)
				headers.Set(deviceScopeHeader, deviceScopeDiagnostic)
				client = client.withHeaders(headers)
			}
			var status devicesStatus
			if _, err := client.do(cmd.Context(), http.MethodGet, devicesStatusPath, nil, &status); err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			out := cmd.OutOrStdout()
			switch options.format {
			case output.JSON, output.YAML:
				return encodeOutput(out, options.format, status)
			case output.JSONL:
				return encodeOutput(out, jsonForStream(options.format), status)
			case output.Quiet:
				return writeDevicesQuiet(out, status)
			case output.Table:
				return writeDevicesStatus(out, status)
			}
			return writeDevicesStatus(out, status)
		},
	}
	cmd.Flags().StringVar(&delegation, "delegation", "", "A delegated run's grant Decision (dec_…); sends the read-only diagnostics:read device scope")
	return cmd
}

// writeDevicesQuiet prints one line per peer, daemon, route kind and readiness, or the local
// seat's when no peer is enrolled.
func writeDevicesQuiet(out io.Writer, status devicesStatus) error {
	if len(status.Peers) == 0 {
		_, err := fmt.Fprintf(out, "%s\tlocal\t%s\n", status.Local.Daemon, orDash(status.Local.Readiness))
		return err
	}
	for _, p := range status.Peers {
		if _, err := fmt.Fprintf(out, "%s\t%s\t%s\n", p.Daemon, orDash(peerRouteKind(p)), orDash(p.Readiness)); err != nil {
			return err
		}
	}
	return nil
}

// writeDevicesStatus prints the local seat's summary, a table of peers, and the ordered
// remediation hints of each peer that has any.
func writeDevicesStatus(out io.Writer, status devicesStatus) error {
	local := status.Local
	tailscale := "unreachable"
	if local.Tailscale.Reachable {
		tailscale = cmpOr(local.Tailscale.BackendState, "unknown")
	}
	agent := "stopped"
	if local.AgentRunning {
		agent = "running"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Local: %s (%s/%s) readiness=%s agent=%s draining=%s tailscale=%s\n",
		orDash(local.Daemon), orDash(local.OS), orDash(local.FormFactor), orDash(local.Readiness), agent, yesNo(local.Draining), tailscale)
	fmt.Fprintf(&b, "  Reported sources: %s\n", formatDeviceSources(local.Sources))
	reqMissing, optMissing := classifyOSPermissions(local.OSPermissions)
	if len(reqMissing) > 0 {
		fmt.Fprintf(&b, "  Missing OS permissions: %s\n", formatPermissionGapSummary(reqMissing))
		for _, gap := range reqMissing {
			if gap.Detail != "" {
				fmt.Fprintf(&b, "    - %s: %s\n", cmpOr(gap.Title, gap.Name), gap.Detail)
			}
		}
	}
	if len(optMissing) > 0 {
		fmt.Fprintf(&b, "  Optional OS permissions not granted: %s\n", formatPermissionGapNames(optMissing))
	}
	if local.Error != "" {
		fmt.Fprintf(&b, "  Agent error: %s\n", local.Error)
	}
	for _, warning := range local.Tailscale.HealthWarnings {
		fmt.Fprintf(&b, "  Tailscale health: %s\n", warning)
	}
	if status.Delegated {
		fmt.Fprintf(&b, "Read as a delegated run under scope %s.\n", cmpOr(status.Scope, deviceScopeDiagnostic))
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return err
	}
	if status.PeersError != "" {
		if _, err := fmt.Fprintf(out, "Peers unavailable: %s\n", status.PeersError); err != nil {
			return err
		}
	}
	if len(status.Peers) == 0 {
		if status.PeersError == "" {
			_, err := fmt.Fprintln(out, "No peer is enrolled.")
			return err
		}
		return nil
	}
	if _, err := fmt.Fprintln(out); err != nil {
		return err
	}
	table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "PEER\tDAEMON\tROUTE\tREADINESS\tDRAINING\tOS")
	for _, p := range status.Peers {
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n",
			orDash(p.DisplayName), p.Daemon, formatNetworkPath(p), orDash(p.Readiness), yesNo(p.Draining), orDash(p.OS))
	}
	if err := table.Flush(); err != nil {
		return err
	}
	b.Reset()
	for _, p := range status.Peers {
		name := cmpOr(p.DisplayName, p.Daemon)
		fmt.Fprintf(&b, "\nReported sources for %s: %s\n", name, formatDeviceSources(p.Sources))
		if p.Error != "" {
			if p.Reachable && !p.AgentRunning {
				fmt.Fprintf(&b, "\n%s agent is not running: %s\n", name, p.Error)
			} else {
				fmt.Fprintf(&b, "\n%s is unreachable: %s\n", name, p.Error)
			}
		}
		reqMissing, optMissing := classifyOSPermissions(p.OSPermissions)
		if len(reqMissing) > 0 {
			fmt.Fprintf(&b, "\n%s is missing OS permissions: %s\n", name, formatPermissionGapSummary(reqMissing))
			for _, gap := range reqMissing {
				if gap.Detail != "" {
					fmt.Fprintf(&b, "  - %s: %s\n", cmpOr(gap.Title, gap.Name), gap.Detail)
				}
			}
		}
		if len(optMissing) > 0 {
			fmt.Fprintf(&b, "\n%s optional OS permissions not granted: %s\n", name, formatPermissionGapNames(optMissing))
		}
		hints := peerHints(p)
		if len(hints) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\nRemediation for %s (%s):\n", name, formatNetworkPath(p))
		for i, h := range hints {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, h.Title)
			if h.Detail != "" {
				fmt.Fprintf(&b, "     %s\n", h.Detail)
			}
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// peerRouteKind is the peer's canonical route kind, from network_path_kind or the tagged
// network_path.
func peerRouteKind(p devicesPeer) string {
	return cmpOr(p.NetworkPathKind, p.NetworkPath.Kind)
}

// formatNetworkPath names a peer's route, with the DERP region when swd reported one.
func formatNetworkPath(p devicesPeer) string {
	kind := peerRouteKind(p)
	if kind == networkPathTailscaleDERP && p.NetworkPath.Region != "" {
		return kind + " (" + p.NetworkPath.Region + ")"
	}
	return orDash(kind)
}

// peerHints are a peer's remediation hints in priority order. A healthy or idle route never
// shows any: an idle peer has no recent traffic and is not DERP-relayed.
func peerHints(p devicesPeer) []devicesRemediation {
	switch peerRouteKind(p) {
	case networkPathDirectLAN, networkPathTailscaleDirect, networkPathTailscalePeerRelay, networkPathIdle:
		return nil
	}
	hints := append([]devicesRemediation(nil), p.RemediationHints...)
	sort.SliceStable(hints, func(i, j int) bool { return hints[i].Priority < hints[j].Priority })
	return hints
}

// osPermissionGap describes one non-granted OS permission parsed from either the structured
// PermissionReport (`entries: [...]`) or a legacy flat `name -> status` map.
type osPermissionGap struct {
	Name             string
	Title            string
	Status           string
	Detail           string
	ResponsibleApp   string
	RequiresRelaunch bool
	Optional         bool
}

func isPermissionSatisfied(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "granted", "not_required", "not_applicable":
		return true
	default:
		return false
	}
}

func isOptionalOSPermission(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "full_disk_access":
		return true
	default:
		return false
	}
}

// classifyOSPermissions extracts missing required and optional OS permissions from either
// the structured PermissionReport object (`entries: [...]`, `responsible_app`, `os_label`,
// `app_bundle_path`) or a legacy flat map (`{"screen_recording": "denied"}`).
func classifyOSPermissions(perms map[string]any) (required []osPermissionGap, optional []osPermissionGap) {
	if len(perms) == 0 {
		return nil, nil
	}
	responsibleApp, _ := perms["responsible_app"].(string)
	if rawEntries, hasEntries := perms["entries"]; hasEntries {
		entries, ok := rawEntries.([]any)
		if !ok {
			return nil, nil
		}
		for _, item := range entries {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			kind, _ := entry["kind"].(string)
			status, _ := entry["status"].(string)
			if strings.TrimSpace(kind) == "" || isPermissionSatisfied(status) {
				continue
			}
			title, _ := entry["display_title"].(string)
			detail, _ := entry["detail"].(string)
			relaunch, _ := entry["requires_relaunch"].(bool)
			gap := osPermissionGap{
				Name:             kind,
				Title:            title,
				Status:           status,
				Detail:           detail,
				ResponsibleApp:   responsibleApp,
				RequiresRelaunch: relaunch,
				Optional:         isOptionalOSPermission(kind),
			}
			if gap.Optional {
				optional = append(optional, gap)
			} else {
				required = append(required, gap)
			}
		}
		sort.Slice(required, func(i, j int) bool { return required[i].Name < required[j].Name })
		sort.Slice(optional, func(i, j int) bool { return optional[i].Name < optional[j].Name })
		return required, optional
	}

	// Legacy flat map format (`{"accessibility": "granted", "screen_recording": "denied"}`).
	for name, raw := range perms {
		switch name {
		case "os_label", "responsible_app", "app_bundle_path":
			continue
		}
		switch v := raw.(type) {
		case string:
			if isPermissionSatisfied(v) {
				continue
			}
			gap := osPermissionGap{
				Name:     name,
				Status:   v,
				Optional: isOptionalOSPermission(name),
			}
			if gap.Optional {
				optional = append(optional, gap)
			} else {
				required = append(required, gap)
			}
		case bool:
			if !v {
				gap := osPermissionGap{
					Name:     name,
					Status:   "denied",
					Optional: isOptionalOSPermission(name),
				}
				if gap.Optional {
					optional = append(optional, gap)
				} else {
					required = append(required, gap)
				}
			}
		}
	}
	sort.Slice(required, func(i, j int) bool { return required[i].Name < required[j].Name })
	sort.Slice(optional, func(i, j int) bool { return optional[i].Name < optional[j].Name })
	return required, optional
}

func formatPermissionGapSummary(gaps []osPermissionGap) string {
	parts := make([]string, 0, len(gaps))
	app := ""
	for _, g := range gaps {
		parts = append(parts, g.Name+"="+g.Status)
		if app == "" && g.ResponsibleApp != "" {
			app = g.ResponsibleApp
		}
	}
	summary := strings.Join(parts, ", ")
	if app != "" {
		return summary + " (for " + app + ")"
	}
	return summary
}

func formatPermissionGapNames(gaps []osPermissionGap) string {
	parts := make([]string, 0, len(gaps))
	for _, g := range gaps {
		parts = append(parts, g.Name)
	}
	return strings.Join(parts, ", ")
}

// missingPermissions lists each required OS permission not granted, as name=state, sorted by name.
func missingPermissions(perms map[string]any) []string {
	req, _ := classifyOSPermissions(perms)
	out := make([]string, 0, len(req))
	for _, g := range req {
		out = append(out, g.Name+"="+g.Status)
	}
	return out
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
