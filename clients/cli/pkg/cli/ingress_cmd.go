package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// ingressServiceEndpoint is one abstract ServiceEndpoint row from swd's endpoints View
// and ingress.observe.v1 output. Owning daemons never embed hardcoded `.localhost` URLs
// or preview tokens; each viewer projects the right URL for its own location (F201).
type ingressServiceEndpoint struct {
	Key               string `json:"key" yaml:"key"`
	Authority         string `json:"authority" yaml:"authority"`
	ProviderInstance  string `json:"provider_instance" yaml:"provider_instance"`
	Machine           string `json:"machine" yaml:"machine"`
	MachineGeneration string `json:"machine_generation,omitempty" yaml:"machine_generation,omitempty"`
	Realm             string `json:"realm,omitempty" yaml:"realm,omitempty"`
	Service           string `json:"service" yaml:"service"`
	Port              int    `json:"port" yaml:"port"`
	Protocol          string `json:"protocol" yaml:"protocol"`
	HostRewrite       string `json:"host_rewrite,omitempty" yaml:"host_rewrite,omitempty"`
	State             string `json:"state" yaml:"state"`
	PinnedLocalhost   bool   `json:"pinned_localhost,omitempty" yaml:"pinned_localhost,omitempty"`
	Incarnation       string `json:"incarnation,omitempty" yaml:"incarnation,omitempty"`
	Exposure          string `json:"exposure,omitempty" yaml:"exposure,omitempty"`
	Observed          bool   `json:"observed,omitempty" yaml:"observed,omitempty"`
	MuxPort           *int   `json:"mux_port,omitempty" yaml:"mux_port,omitempty"`
}

type ingressPortPin struct {
	Port              int    `json:"port" yaml:"port"`
	Machine           string `json:"machine" yaml:"machine"`
	MachineGeneration string `json:"machine_generation,omitempty" yaml:"machine_generation,omitempty"`
	PinnedAt          string `json:"pinned_at" yaml:"pinned_at"`
	Stale             bool   `json:"stale,omitempty" yaml:"stale,omitempty"`
}

type ingressPortConflict struct {
	Port  int    `json:"port" yaml:"port"`
	Error string `json:"error" yaml:"error"`
}

type ingressObserved struct {
	Source      string                   `json:"source" yaml:"source"`
	Serving     bool                     `json:"serving" yaml:"serving"`
	MuxPort     *int                     `json:"mux_port,omitempty" yaml:"mux_port,omitempty"`
	MuxConflict string                   `json:"mux_conflict,omitempty" yaml:"mux_conflict,omitempty"`
	Ports       []int                    `json:"ports" yaml:"ports"`
	Pins        []ingressPortPin         `json:"pins" yaml:"pins"`
	Conflicts   []ingressPortConflict    `json:"conflicts" yaml:"conflicts"`
	Unlisted    []string                 `json:"unlisted,omitempty" yaml:"unlisted,omitempty"`
	Rows        []ingressServiceEndpoint `json:"rows" yaml:"rows"`
}

type ingressPinResult struct {
	Pin             ingressPortPin `json:"pin" yaml:"pin"`
	ReplacedMachine string         `json:"replaced_machine,omitempty" yaml:"replaced_machine,omitempty"`
}

type ingressUnpinResult struct {
	Port            int    `json:"port" yaml:"port"`
	Removed         bool   `json:"removed" yaml:"removed"`
	PreviousMachine string `json:"previous_machine,omitempty" yaml:"previous_machine,omitempty"`
}

type ingressAttachResult struct {
	Endpoint     ingressServiceEndpoint   `json:"endpoint" yaml:"endpoint"`
	Endpoints    []ingressServiceEndpoint `json:"endpoints" yaml:"endpoints"`
	MuxPort      *int                     `json:"mux_port,omitempty" yaml:"mux_port,omitempty"`
	TailscaleURL string                   `json:"tailscale_url,omitempty" yaml:"tailscale_url,omitempty"`
}

type ingressDetachResult struct {
	Machine   string                   `json:"machine" yaml:"machine"`
	Service   string                   `json:"service" yaml:"service"`
	Detached  bool                     `json:"detached" yaml:"detached"`
	Endpoints []ingressServiceEndpoint `json:"endpoints" yaml:"endpoints"`
}

// projectEndpointURL computes the canonical browser URL for an abstract ServiceEndpoint
// from the viewer's own location. Local-only endpoints owned by another authority return ""
// so viewers never receive a broken `.localhost` link that points at the wrong host (F201).
func projectEndpointURL(ep ingressServiceEndpoint, local bool) string {
	if !local || strings.TrimSpace(ep.Machine) == "" || ep.Port < 1 || ep.Port > 65535 {
		return ""
	}
	scheme := "http"
	if strings.EqualFold(strings.TrimSpace(ep.Protocol), "https") {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%d/", scheme, swLocalhostDomain(ep.Machine, ep.Realm), ep.Port)
}

// projectMuxEndpointURL computes the conflict-free mux URL for a local ServiceEndpoint.
func projectMuxEndpointURL(ep ingressServiceEndpoint, muxPort int, local bool) string {
	if !local || muxPort < 1 || muxPort > 65535 || strings.TrimSpace(ep.Machine) == "" || strings.TrimSpace(ep.Service) == "" {
		return ""
	}
	return fmt.Sprintf("http://%s--%s:%d/", ep.Service, swLocalhostDomain(ep.Machine, ep.Realm), muxPort)
}

// projectPinnedURL returns `http://localhost:<port>/` when the endpoint is local and
// currently holds the bare-localhost pin for its machine Generation.
func projectPinnedURL(ep ingressServiceEndpoint, local bool) string {
	if !local || !ep.PinnedLocalhost || ep.Port < 1 || ep.Port > 65535 {
		return ""
	}
	return fmt.Sprintf("http://localhost:%d/", ep.Port)
}

// projectPeerEndpointURL computes the canonical viewer-local URL for a ServiceEndpoint owned
// by an enrolled Tailnet peer (`http://<machine>.<peer>[.<realm>].sw.localhost:<port>/`).
func projectPeerEndpointURL(ep ingressServiceEndpoint, peerLabel string) string {
	peerLabel = sanitizeDNSLabel(peerLabel)
	if peerLabel == "" || strings.TrimSpace(ep.Machine) == "" || ep.Port < 1 || ep.Port > 65535 {
		return ""
	}
	scheme := "http"
	if strings.EqualFold(strings.TrimSpace(ep.Protocol), "https") {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%d/", scheme, swPeerLocalhostDomain(ep.Machine, peerLabel, ep.Realm), ep.Port)
}

// projectPeerMuxEndpointURL computes the conflict-free mux URL for a peer ServiceEndpoint.
func projectPeerMuxEndpointURL(ep ingressServiceEndpoint, peerLabel string, muxPort int) string {
	peerLabel = sanitizeDNSLabel(peerLabel)
	if peerLabel == "" || muxPort < 1 || muxPort > 65535 || strings.TrimSpace(ep.Machine) == "" {
		return ""
	}
	if service := strings.TrimSpace(ep.Service); service != "" {
		return fmt.Sprintf("http://%s--%s:%d/", service, swPeerLocalhostDomain(ep.Machine, peerLabel, ep.Realm), muxPort)
	}
	if ep.Port < 1 || ep.Port > 65535 {
		return ""
	}
	return fmt.Sprintf("http://%d--%s:%d/", ep.Port, swPeerLocalhostDomain(ep.Machine, peerLabel, ep.Realm), muxPort)
}

func swPeerLocalhostDomain(machine, peerLabel, realm string) string {
	machine = strings.TrimSpace(machine)
	peerLabel = strings.TrimSpace(peerLabel)
	realm = strings.TrimSpace(realm)
	if realm != "" {
		return machine + "." + peerLabel + "." + realm + ".sw.localhost"
	}
	return machine + "." + peerLabel + ".sw.localhost"
}

func sanitizeDNSLabel(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
			prevDash = false
		case b.Len() > 0 && !prevDash:
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 63 {
			break
		}
	}
	return strings.TrimRight(b.String(), "-")
}

const localTailscaleStatusTimeout = 750 * time.Millisecond

// localTailscalePeerLabel queries /v1/host/tailscale/status best-effort and returns
// the local host's sanitized Tailscale short DNS label when Tailscale is Running.
// It decodes only backend_state and dns_name (never auth_url) and returns "" silently
// on any error, timeout, non-Running state, or delegated 403.
func localTailscalePeerLabel(ctx context.Context, client daemonClient) string {
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, localTailscaleStatusTimeout)
	defer cancel()
	shortClient, closeIdle := client.withRequestTimeout(localTailscaleStatusTimeout)
	defer closeIdle()
	var status struct {
		BackendState string `json:"backend_state"`
		DNSName      string `json:"dns_name"`
	}
	if _, err := shortClient.doOnce(reqCtx, http.MethodGet, "/v1/host/tailscale/status", nil, &status); err != nil {
		return ""
	}
	if !strings.EqualFold(strings.TrimSpace(status.BackendState), "Running") {
		return ""
	}
	trimmed := strings.TrimSuffix(strings.TrimSpace(status.DNSName), ".")
	if trimmed == "" {
		return ""
	}
	short, _, _ := strings.Cut(trimmed, ".")
	return sanitizeDNSLabel(short)
}

func loadLocalTailnetPeerLabel(cmd *cobra.Command, daemon daemonPaths) string {
	if cmd == nil {
		return ""
	}
	return localTailscalePeerLabel(cmd.Context(), daemon.clientForCmd(cmd))
}

func observedServicesForMachine(ctx context.Context, client daemonClient, machine string) []string {
	page, err := client.viewPageWithArgs(ctx, viewEndpoints, nil, 0)
	if err != nil {
		return nil
	}
	rows, err := values[ingressServiceEndpoint](observedView{Rows: page.Rows})
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var services []string
	for _, ep := range rows {
		if !strings.EqualFold(ep.Machine, machine) {
			continue
		}
		if !ep.Observed && ep.ProviderInstance != "_observed" {
			continue
		}
		svc := strings.TrimSpace(ep.Service)
		if svc != "" && !seen[svc] {
			seen[svc] = true
			services = append(services, svc)
		}
	}
	sort.Strings(services)
	return services
}

func ingressDetachHint(ctx context.Context, client daemonClient, machine string) string {
	if services := observedServicesForMachine(ctx, client, machine); len(services) > 0 {
		example := "<svc>"
		if len(services) == 1 {
			example = services[0]
		}
		return fmt.Sprintf("Hint: %s has attached service(s): %s. Remove with: sw ingress detach %s %s", machine, strings.Join(services, ", "), machine, example)
	}
	page, err := client.viewPageWithArgs(ctx, viewMachines, nil, 0)
	if err != nil {
		return ""
	}
	rows, err := values[struct {
		Machine          string `json:"machine"`
		ProviderInstance string `json:"provider_instance"`
		Fleet            *struct {
			Name     string `json:"name"`
			Provider string `json:"provider"`
		} `json:"fleet"`
	}](observedView{Rows: page.Rows})
	if err != nil {
		return ""
	}
	for _, row := range rows {
		isHostdir := row.ProviderInstance == "hostdir" ||
			strings.HasPrefix(row.ProviderInstance, "hostdir-") ||
			strings.HasPrefix(row.Machine, "hostdir/") ||
			(row.Fleet != nil && (row.Fleet.Provider == "hostdir" || strings.HasPrefix(row.Fleet.Provider, "hostdir-")))
		if !isHostdir {
			continue
		}
		_, bare, ok := strings.Cut(row.Machine, "/")
		if !ok {
			bare = row.Machine
		}
		if strings.EqualFold(bare, machine) || (row.Fleet != nil && strings.EqualFold(row.Fleet.Name, machine)) {
			return fmt.Sprintf("Hint: %s is an enrolled hostdir folder, not an observed port attachment. Remove with: sw machine detach %s", machine, machine)
		}
	}
	return ""
}

// loadEnrolledPeerLabels reads swd's peers View (best-effort) and maps each enrolled peer's
// display_name, node short-name, and daemon ID to its normalized DNS label.
func loadEnrolledPeerLabels(cmd *cobra.Command, daemon daemonPaths) map[string]string {
	out := map[string]string{}
	view, err := observe(cmd, daemon, viewPeers, false)
	if err != nil {
		return out
	}
	for _, raw := range view.Rows {
		var row struct {
			Daemon      string `json:"daemon"`
			Node        string `json:"node"`
			DisplayName string `json:"display_name"`
			State       string `json:"state"`
			Current     *struct {
				Daemon      string `json:"daemon"`
				Node        string `json:"node"`
				DisplayName string `json:"display_name"`
				State       string `json:"state"`
			} `json:"current"`
		}
		if json.Unmarshal(raw, &row) != nil {
			continue
		}
		daemonID, node, display, state := row.Daemon, row.Node, row.DisplayName, row.State
		if row.Current != nil {
			if daemonID == "" {
				daemonID = row.Current.Daemon
			}
			if node == "" {
				node = row.Current.Node
			}
			if display == "" {
				display = row.Current.DisplayName
			}
			if state == "" {
				state = row.Current.State
			}
		}
		if strings.EqualFold(state, "revoked") {
			continue
		}
		nodeShort, _, _ := strings.Cut(strings.TrimSpace(node), ".")
		label := sanitizeDNSLabel(display)
		if label == "" {
			label = sanitizeDNSLabel(nodeShort)
		}
		if label == "" {
			label = sanitizeDNSLabel(daemonID)
		}
		if label == "" {
			continue
		}
		for _, alias := range []string{daemonID, node, nodeShort, display, label} {
			if k := strings.ToLower(strings.TrimSpace(alias)); k != "" {
				out[k] = label
			}
		}
	}
	return out
}

func peerLabelForAuthority(authority string, peerLabels map[string]string) string {
	if len(peerLabels) == 0 {
		return ""
	}
	return peerLabels[strings.ToLower(strings.TrimSpace(authority))]
}

func swLocalhostDomain(machine, realm string) string {
	machine = strings.TrimSpace(machine)
	realm = strings.TrimSpace(realm)
	if realm != "" {
		return machine + "." + realm + ".sw.localhost"
	}
	return machine + ".sw.localhost"
}

func endpointIsLocal(ep ingressServiceEndpoint, localAuthority string) bool {
	if strings.TrimSpace(ep.Authority) == "" || strings.TrimSpace(localAuthority) == "" {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(ep.Authority), strings.TrimSpace(localAuthority))
}

func newIngressCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ingress",
		Short: "Inspect local web service endpoints and manage bare localhost:<port> pins",
		Long: "Inspect abstract service endpoints published by swd's ingress family and pin or unpin\n" +
			"bare http://localhost:<port>/ routes for OAuth callbacks or legacy localhost-only credentials.\n" +
			"URLs are projected locally by the CLI from the endpoints View (http://<machine>.sw.localhost:<port>/).",
		Args: cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runIngressStatus(cmd, options, daemon, false, "", false)
		},
	}

	cmd.AddCommand(
		newIngressStatusCommand(options, daemon),
		newIngressListCommand(options, daemon),
		newIngressListenersCommand(options, daemon),
		newIngressURLCommand(options, daemon),
		newIngressPinCommand(options, daemon),
		newIngressUnpinCommand(options, daemon),
		newIngressAttachCommand(options, daemon),
		newIngressDetachCommand(options, daemon),
		newIngressBindCommand(options, daemon),
		newIngressRebindCommand(options, daemon),
		newIngressUnbindCommand(options, daemon),
		newIngressBindingsCommand(options, daemon),
		newIngressWitnessCommand(options, daemon),
		newIngressShareCommand(options, daemon),
		newIngressSharesCommand(options, daemon),
		newIngressRevokeCommand(options, daemon),
		newIngressGrantCommand(options, daemon),
		newIngressGrantsCommand(options, daemon),
		newIngressGrantRevokeCommand(options, daemon),
		newIngressPersonaCommand(options, daemon),
		newIngressPersonasCommand(options, daemon),
		newIngressPersonaClearCommand(options, daemon),
	)
	return cmd
}

type ingressObservedListener struct {
	Port            int    `json:"port" yaml:"port"`
	PID             int    `json:"pid" yaml:"pid"`
	ProcessName     string `json:"process_name" yaml:"process_name"`
	CWD             string `json:"cwd" yaml:"cwd"`
	Incarnation     string `json:"incarnation" yaml:"incarnation"`
	Attached        bool   `json:"attached" yaml:"attached"`
	AttachedMachine string `json:"attached_machine,omitempty" yaml:"attached_machine,omitempty"`
	AttachedService string `json:"attached_service,omitempty" yaml:"attached_service,omitempty"`
}

type ingressListenersObserved struct {
	Authority string                    `json:"authority" yaml:"authority"`
	Listeners []ingressObservedListener `json:"listeners" yaml:"listeners"`
}

func newIngressListenersCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		asJSON bool
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "listeners",
		Short: "List local listening TCP ports (>= 1024) observed by swd",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			format := effectiveIngressFormat(options.format, asJSON)
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capability.IngressListenersObserveV1, key, noWait, map[string]any{})
			if err != nil || done {
				return err
			}
			var res ingressListenersObserved
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return printRefusal(cmd, format, err)
			}
			if structured(format) {
				return encodeOutput(cmd.OutOrStdout(), format, res)
			}
			return renderIngressListenersTable(cmd.OutOrStdout(), res.Listeners)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit JSON output")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func renderIngressListenersTable(w io.Writer, listeners []ingressObservedListener) error {
	if len(listeners) == 0 {
		_, err := fmt.Fprintln(w, "No local listening TCP ports (>= 1024) found.")
		return err
	}
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "PORT\tPID\tPROCESS\tATTACHED\tCWD"); err != nil {
		return err
	}
	for _, l := range listeners {
		pid := "-"
		if l.PID > 0 {
			pid = strconv.Itoa(l.PID)
		}
		proc := strings.TrimSpace(l.ProcessName)
		if proc == "" {
			proc = "-"
		}
		attached := "-"
		if l.Attached {
			switch {
			case l.AttachedService != "" && l.AttachedMachine != "":
				attached = l.AttachedService + "--" + l.AttachedMachine
			case l.AttachedMachine != "":
				attached = l.AttachedMachine
			default:
				attached = "yes"
			}
		}
		cwd := strings.TrimSpace(l.CWD)
		if cwd == "" {
			cwd = "-"
		}
		if _, err := fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%s\n", l.Port, pid, proc, attached, cwd); err != nil {
			return err
		}
	}
	return table.Flush()
}

func newIngressStatusCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		reread bool
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Observe local ingress proxy status, bound ports, conflicts, pins, and endpoints",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runIngressStatus(cmd, options, daemon, reread, key, noWait)
		},
	}
	cmd.Flags().BoolVar(&reread, "reread", false, "Read every running machine's routes file again immediately instead of waiting for TTL")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressListCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		refresh bool
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls", "endpoints"},
		Short:   "List abstract service endpoints from swd's endpoints View with viewer-projected URLs",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			format := effectiveIngressFormat(options.format, asJSON)
			view, err := observe(cmd, daemon, viewEndpoints, refresh)
			if err != nil {
				return printRefusal(cmd, format, err)
			}
			rows, err := values[ingressServiceEndpoint](view)
			if err != nil {
				return err
			}
			localAuthority := localHostName(options.config)
			peerLabels := loadEnrolledPeerLabels(cmd, daemon)
			localTailnetLabel := loadLocalTailnetPeerLabel(cmd, daemon)
			return printObserved(cmd, format, view, func(w io.Writer) error {
				return renderIngressEndpointsTable(w, rows, 0, localAuthority, peerLabels, localTailnetLabel)
			})
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Trigger swd's recurring ingress observer before reading the endpoints View")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit JSON output")
	return cmd
}

type ingressURLOutput struct {
	Machine         string `json:"machine" yaml:"machine"`
	Service         string `json:"service" yaml:"service"`
	Port            int    `json:"port" yaml:"port"`
	Authority       string `json:"authority" yaml:"authority"`
	URL             string `json:"url" yaml:"url"`
	MuxURL          string `json:"mux_url,omitempty" yaml:"mux_url,omitempty"`
	TailscaleURL    string `json:"tailscale_url,omitempty" yaml:"tailscale_url,omitempty"`
	PinnedLocalhost string `json:"pinned_localhost,omitempty" yaml:"pinned_localhost,omitempty"`
	Opened          bool   `json:"opened,omitempty" yaml:"opened,omitempty"`
}

const defaultIngressMuxPort = 7480

func newIngressURLCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		port         int
		muxPort      int
		useMux       bool
		useTailscale bool
		openBrowser  bool
		refresh      bool
	)
	cmd := &cobra.Command{
		Use:   "url <machine> [service]",
		Short: "Print or open a viewer-projected URL for a named service from swd's endpoints View",
		Long: "Resolves a machine's declared service (such as frontend, storybook, or mailpit) from\n" +
			"swd's abstract endpoints View and projects the canonical *.sw.localhost URL locally.",
		Args: cobra.RangeArgs(1, 2),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if port < 0 || port > 65535 {
				return printRefusal(cmd, options.format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("port %d must be between 1 and 65535", port)))
			}
			view, err := observe(cmd, daemon, viewEndpoints, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			rows, err := values[ingressServiceEndpoint](view)
			if err != nil {
				return err
			}
			service := ""
			if len(args) == 2 {
				service = strings.TrimSpace(args[1])
			}
			ep, err := selectIngressEndpoint(rows, strings.TrimSpace(args[0]), service, port)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			localAuthority := localHostName(options.config)
			local := endpointIsLocal(ep, localAuthority)
			resolvedMuxPort := muxPort
			if !cmd.Flags().Changed("mux-port") && ep.MuxPort != nil && *ep.MuxPort > 0 {
				resolvedMuxPort = *ep.MuxPort
			}
			if resolvedMuxPort == 0 {
				resolvedMuxPort = defaultIngressMuxPort
			}
			var directURL, muxURL, tailscaleURL, pinnedURL string
			if local {
				directURL = projectEndpointURL(ep, true)
				muxURL = projectMuxEndpointURL(ep, resolvedMuxPort, true)
				pinnedURL = projectPinnedURL(ep, true)
				if localTailnetLabel := loadLocalTailnetPeerLabel(cmd, daemon); localTailnetLabel != "" {
					if (useMux || prefersMuxURL(ep)) && resolvedMuxPort > 0 {
						tailscaleURL = projectPeerMuxEndpointURL(ep, localTailnetLabel, resolvedMuxPort)
					} else {
						tailscaleURL = projectPeerEndpointURL(ep, localTailnetLabel)
					}
				}
				if useTailscale && tailscaleURL == "" {
					return printRefusal(cmd, options.format, clierror.New("SW_TAILSCALE_UNAVAILABLE", "Tailscale is not running on this host").
						WithHint("Start Tailscale and confirm 'tailscale status' reports Running."))
				}
			} else {
				peerLabels := loadEnrolledPeerLabels(cmd, daemon)
				peerLabel := peerLabelForAuthority(ep.Authority, peerLabels)
				if peerLabel == "" {
					return printRefusal(cmd, options.format, clierror.New("SW_INGRESS_REMOTE_UNAVAILABLE", fmt.Sprintf("endpoint %s/%s is owned by remote host %s which is not an enrolled Tailnet peer", ep.Machine, ep.Service, ep.Authority)))
				}
				directURL = projectPeerEndpointURL(ep, peerLabel)
				muxURL = projectPeerMuxEndpointURL(ep, peerLabel, resolvedMuxPort)
			}
			chosen := directURL
			if (useMux || prefersMuxURL(ep)) && muxURL != "" {
				chosen = muxURL
			}
			if useTailscale && local && tailscaleURL != "" {
				chosen = tailscaleURL
			}
			out := ingressURLOutput{
				Machine:         ep.Machine,
				Service:         ep.Service,
				Port:            ep.Port,
				Authority:       ep.Authority,
				URL:             chosen,
				MuxURL:          muxURL,
				TailscaleURL:    tailscaleURL,
				PinnedLocalhost: pinnedURL,
			}
			if openBrowser && chosen != "" {
				opened, openErr := machineBrowserOpener()(cmd.Context(), chosen)
				if openErr != nil {
					return printRefusal(cmd, options.format, clierror.New("SW_MACHINE_URL_OPEN_FAILED", "cannot open URL in browser").WithCause(openErr))
				}
				out.Opened = opened
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, out)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), out.URL)
			return err
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "Select the endpoint declared on this guest port")
	cmd.Flags().BoolVar(&useMux, "mux", false, "Emit the conflict-free mux URL (http://<service>--<machine>.sw.localhost:7480/)")
	cmd.Flags().IntVar(&muxPort, "mux-port", defaultIngressMuxPort, "Mux port used with --mux")
	cmd.Flags().BoolVar(&useTailscale, "tailscale", false, "Emit the Tailscale peer URL for a local endpoint (requires Tailscale running)")
	cmd.Flags().BoolVar(&openBrowser, "open", false, "Open the projected URL in the default browser")
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Trigger swd's recurring ingress observer before reading the endpoints View")
	return cmd
}

func selectIngressEndpoint(rows []ingressServiceEndpoint, machine, service string, port int) (ingressServiceEndpoint, error) {
	if _, bare, ok := strings.Cut(machine, "/"); ok && bare != "" {
		machine = bare
	}
	var matches []ingressServiceEndpoint
	for _, ep := range rows {
		if !strings.EqualFold(ep.Machine, machine) {
			continue
		}
		if service != "" && !strings.EqualFold(ep.Service, service) {
			continue
		}
		if port > 0 && ep.Port != port {
			continue
		}
		matches = append(matches, ep)
	}
	if len(matches) == 0 {
		if service != "" {
			return ingressServiceEndpoint{}, clierror.New("SW_INGRESS_ROUTE_UNDECLARED", fmt.Sprintf("no endpoint for machine %q service %q in endpoints View", machine, service))
		}
		return ingressServiceEndpoint{}, clierror.New("SW_INGRESS_ROUTE_UNDECLARED", fmt.Sprintf("no endpoint for machine %q in endpoints View", machine))
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	for _, preferred := range []string{"frontend", "web", "app"} {
		for _, ep := range matches {
			if strings.EqualFold(ep.Service, preferred) {
				return ep, nil
			}
		}
	}
	names := make([]string, len(matches))
	for i, ep := range matches {
		names[i] = fmt.Sprintf("%s(:%d)", ep.Service, ep.Port)
	}
	sort.Strings(names)
	return ingressServiceEndpoint{}, clierror.New("SW_INGRESS_SERVICE_AMBIGUOUS", fmt.Sprintf("machine %q declares multiple services (%s); pass a service name or --port", machine, strings.Join(names, ", ")))
}

func newIngressPinCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		port   int
		force  bool
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "pin <machine>",
		Short: "Pin bare http://localhost:<port>/ to one running local machine's current Generation",
		Long: "Submits ingress.pin.v1 to swd under an exclusive ingress:port:<port> Lease.\n" +
			"The pin is bound to the machine's current resource Generation so recreating the machine\n" +
			"invalidates the pin rather than silently routing bare localhost traffic to a replacement.",
		Args: cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if port < 1024 || port > 65535 {
				return printRefusal(cmd, options.format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("port %d must be between 1024 and 65535", port)))
			}
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressPin, key, noWait, map[string]any{
				"machine": strings.TrimSpace(args[0]),
				"port":    port,
				"force":   force,
			})
			if err != nil || done {
				return err
			}
			var res ingressPinResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			return renderIngressPin(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "Declared guest web port (1024..=65535) to pin on bare localhost")
	_ = cmd.MarkFlagRequired("port")
	cmd.Flags().BoolVar(&force, "force", false, "Replace an existing bare localhost:<port> pin held by another machine")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressUnpinCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		port   int
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "unpin [port]",
		Short: "Release a bare http://localhost:<port>/ pin",
		Args:  cobra.MaximumNArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedPort := port
			if len(args) == 1 {
				parsed, err := strconv.Atoi(strings.TrimSpace(args[0]))
				if err != nil {
					return printRefusal(cmd, options.format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("invalid port %q: must be an integer between 1024 and 65535", args[0])))
				}
				if resolvedPort != 0 && resolvedPort != parsed {
					return printRefusal(cmd, options.format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("conflicting ports %d and --port %d", parsed, resolvedPort)))
				}
				resolvedPort = parsed
			}
			if resolvedPort < 1024 || resolvedPort > 65535 {
				return printRefusal(cmd, options.format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("port %d must be between 1024 and 65535", resolvedPort)))
			}
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressUnpin, key, noWait, map[string]any{
				"port": resolvedPort,
			})
			if err != nil || done {
				return err
			}
			var res ingressUnpinResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			return renderIngressUnpin(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "Loopback port (1024..=65535) to unpin from bare localhost")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressAttachCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		hostRewrite string
		incarnation string
		realm       string
		key         string
		noWait      bool
	)
	cmd := &cobra.Command{
		Use:   "attach <machine> <service> <port>",
		Short: "Attach an already-running loopback host listener to the local ingress mux proxy",
		Long: "Submits ingress.attach.v1 to swd to expose an already-running loopback listener as an\n" +
			"observed endpoint at http://<service>--<machine>[.<realm>].sw.localhost:<mux_port>/ with zero kill authority.",
		Args: cobra.ExactArgs(3),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			machine := strings.TrimSpace(args[0])
			if err := validateMachineName(machine); err != nil {
				return printRefusal(cmd, options.format, err)
			}
			service := strings.TrimSpace(args[1])
			if err := validateServiceLabel(service); err != nil {
				return printRefusal(cmd, options.format, err)
			}
			port, err := strconv.Atoi(strings.TrimSpace(args[2]))
			if err != nil || port < 1024 || port > 65535 {
				return printRefusal(cmd, options.format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("port %q must be an integer between 1024 and 65535", args[2])))
			}
			rewrite := strings.ToLower(strings.TrimSpace(hostRewrite))
			if rewrite != "preserve" && rewrite != "localhost" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("invalid --host-rewrite %q: must be \"preserve\" or \"localhost\"", hostRewrite)))
			}
			arguments := map[string]any{
				"machine":      machine,
				"service":      service,
				"port":         port,
				"host_rewrite": rewrite,
			}
			if cmd.Flags().Changed("incarnation") {
				inc := strings.TrimSpace(incarnation)
				if inc == "" {
					return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", "--incarnation must not be empty"))
				}
				arguments["incarnation"] = inc
			}
			if trimmedRealm := strings.TrimSpace(realm); trimmedRealm != "" {
				if err := validateMachineName(trimmedRealm); err != nil {
					return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("realm %q must match [a-z0-9][a-z0-9-]{0,62}", trimmedRealm)))
				}
				arguments["realm"] = trimmedRealm
			}
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capability.IngressAttachV1, key, noWait, arguments)
			if err != nil || done {
				return err
			}
			var res ingressAttachResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return err
			}
			if localTailnetLabel := localTailscalePeerLabel(cmd.Context(), client); localTailnetLabel != "" && res.MuxPort != nil && *res.MuxPort > 0 {
				res.TailscaleURL = projectPeerMuxEndpointURL(res.Endpoint, localTailnetLabel, *res.MuxPort)
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			return renderIngressAttach(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().StringVar(&hostRewrite, "host-rewrite", "preserve", "Upstream Host header mode: preserve or localhost")
	cmd.Flags().StringVar(&incarnation, "incarnation", "", "Optional listener incarnation identity")
	cmd.Flags().StringVar(&realm, "realm", "", "Optional realm label for <service>--<machine>.<realm>.sw.localhost")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressDetachCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "detach <machine> <service>",
		Short: "Detach an observed host listener route without killing or signaling its process",
		Args:  cobra.ExactArgs(2),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			machine := strings.TrimSpace(args[0])
			if err := validateMachineName(machine); err != nil {
				return printRefusal(cmd, options.format, err)
			}
			service := strings.TrimSpace(args[1])
			if err := validateServiceLabel(service); err != nil {
				return printRefusal(cmd, options.format, err)
			}
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capability.IngressDetachV1, key, noWait, map[string]any{
				"machine": machine,
				"service": service,
			})
			if err != nil || done {
				return err
			}
			var res ingressDetachResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if err := renderIngressDetach(cmd.OutOrStdout(), res); err != nil {
				return err
			}
			if !res.Detached {
				if hint := ingressDetachHint(cmd.Context(), client, res.Machine); hint != "" {
					_, err = fmt.Fprintln(cmd.OutOrStdout(), hint)
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func runIngressStatus(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, reread bool, key string, noWait bool) error {
	settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressObserve, key, noWait, map[string]any{
		"reread": reread,
	})
	if err != nil || done {
		return err
	}
	var res ingressObserved
	if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
		return err
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, res)
	}
	localTailnetLabel := localTailscalePeerLabel(cmd.Context(), client)
	return renderIngressStatusWithTailnet(cmd.OutOrStdout(), res, localTailnetLabel)
}

// submitAndFollowIngress submits an ingress capability Intent and follows it via
// followAnsweringPlan so any approval or preflight interaction surfaces cleanly.
func submitAndFollowIngress(
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	capName, key string,
	noWait bool,
	arguments map[string]any,
) (contract.Operation, daemonClient, bool, error) {
	op, client, done, err := submitAndFollowIngressRaw(cmd, options, daemon, capName, key, noWait, arguments)
	if err != nil {
		return contract.Operation{}, daemonClient{}, false, printRefusal(cmd, options.format, err)
	}
	return op, client, done, nil
}

func submitAndFollowIngressRaw(
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	capName, key string,
	noWait bool,
	arguments map[string]any,
) (contract.Operation, daemonClient, bool, error) {
	explicit := key != ""
	if explicit && !intentKeyPattern.MatchString(key) {
		return contract.Operation{}, daemonClient{}, false, clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit")
	}
	if !explicit {
		var err error
		if key, err = newIntentKey(); err != nil {
			return contract.Operation{}, daemonClient{}, false, err
		}
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return contract.Operation{}, daemonClient{}, false, err
	}
	if capName != capabilityIngressObserve && capName != capabilityIngressPersonasObserve && capName != capability.IngressBindingsObserveV1 && capName != capability.IngressListenersObserveV1 {
		access = access.withWriteIntent()
	}
	op, accepted, authority, err := access.submitRoot(cmd.Context(), capName, key, explicit, arguments)
	if err != nil {
		return contract.Operation{}, daemonClient{}, false, refusedAt(err)
	}
	if options.format != output.Quiet {
		verb := "Accepted"
		if !accepted {
			verb = "Following"
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s %s: %s (key %s)\n", verb, op.ID, capName, key)
	}
	if noWait {
		if options.format == output.Quiet {
			return op, access.client, true, nil
		}
		return op, access.client, true, renderOperation(cmd, options, op)
	}
	settled, err := followWithTwoStageInterrupt(
		cmd.Context(),
		cmd,
		access.client,
		op.ID,
		authority,
		streamEntries(cmd, options.format),
		func(waitingOp contract.Operation, attempt string, interaction *contract.Interaction) error {
			if interaction == nil {
				return askInTerminal(cmd, access.client, waitingOp, attempt)
			}
			return answerInteractionInTerminal(cmd, access.client, waitingOp, attempt, interaction)
		},
	)
	if err != nil {
		return contract.Operation{}, daemonClient{}, false, refusedAt(err)
	}
	if settled.State != contract.OperationStateSucceeded {
		return contract.Operation{}, daemonClient{}, false, operationFailureError(settled)
	}
	if options.format == output.Quiet || options.format == output.JSONL {
		return settled, access.client, true, nil
	}
	return settled, access.client, false, nil
}

func decodeIngressResult(ctx context.Context, client daemonClient, op contract.Operation, out any) error {
	var err error
	op, _, err = client.hydrateOutputPointer(ctx, op)
	if err != nil && op.State == contract.OperationStateSucceeded {
		return err
	}
	if op.Result == nil {
		return clierror.New("SW_INGRESS_FAILED", fmt.Sprintf("operation %s settled without a result payload", op.ID)).WithOperation(op.ID)
	}
	raw, err := json.Marshal(*op.Result)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func renderIngressStatus(w io.Writer, res ingressObserved) error {
	return renderIngressStatusWithTailnet(w, res, "")
}

func renderIngressStatusWithTailnet(w io.Writer, res ingressObserved, localTailnetLabel string) error {
	muxPort := 0
	muxLabel := "disabled"
	if res.MuxPort != nil && *res.MuxPort > 0 {
		muxPort = *res.MuxPort
		muxLabel = fmt.Sprintf("127.0.0.1:%d (http://<service>--<machine>.sw.localhost:%d/)", muxPort, muxPort)
	} else if res.MuxConflict != "" {
		muxLabel = "conflict: " + res.MuxConflict
	}
	portsLabel := "none"
	if len(res.Ports) > 0 {
		parts := make([]string, len(res.Ports))
		for i, p := range res.Ports {
			parts[i] = strconv.Itoa(p)
		}
		portsLabel = strings.Join(parts, ", ")
	}
	if !res.Serving {
		if _, err := fmt.Fprintln(w, "Local ingress proxy: not serving"); err != nil {
			return err
		}
		if res.MuxPort != nil || res.MuxConflict != "" {
			if _, err := fmt.Fprintf(w, "Mux port:            %s\n", muxLabel); err != nil {
				return err
			}
		}
		if len(res.Ports) > 0 {
			if _, err := fmt.Fprintf(w, "Bound ports:         %s\n", portsLabel); err != nil {
				return err
			}
		}
	} else {
		if _, err := fmt.Fprintf(w, "Local ingress proxy: serving\nMux port:            %s\nBound ports:         %s\n", muxLabel, portsLabel); err != nil {
			return err
		}
	}
	if len(res.Conflicts) > 0 {
		if _, err := fmt.Fprintln(w, "\nPort conflicts:"); err != nil {
			return err
		}
		for _, c := range res.Conflicts {
			if _, err := fmt.Fprintf(w, "  :%d  %s\n", c.Port, c.Error); err != nil {
				return err
			}
		}
	}
	if len(res.Pins) > 0 {
		if _, err := fmt.Fprintln(w, "\nBare localhost pins:"); err != nil {
			return err
		}
		table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(table, "URL\tMACHINE\tGENERATION\tSTATUS")
		for _, pin := range res.Pins {
			status := "active"
			if pin.Stale {
				status = "STALE (re-run sw ingress pin)"
			}
			gen := pin.MachineGeneration
			if gen == "" {
				gen = "-"
			}
			_, _ = fmt.Fprintf(table, "http://localhost:%d/\t%s\t%s\t%s\n", pin.Port, pin.Machine, gen, status)
		}
		if err := table.Flush(); err != nil {
			return err
		}
	}
	if len(res.Unlisted) > 0 {
		if _, err := fmt.Fprintf(w, "\nUnlisted instances: %s\n", strings.Join(res.Unlisted, ", ")); err != nil {
			return err
		}
	}
	if len(res.Rows) > 0 {
		if _, err := fmt.Fprintln(w, "\nEndpoints:"); err != nil {
			return err
		}
		return renderIngressEndpointsTable(w, res.Rows, muxPort, "", nil, localTailnetLabel)
	}
	if res.Serving {
		_, err := fmt.Fprintln(w, "\nEndpoints: none")
		return err
	}
	return nil
}

func renderIngressEndpointsTable(w io.Writer, rows []ingressServiceEndpoint, muxPort int, localAuthority string, peerLabels map[string]string, localTailnetLabel string) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "No service endpoints observed.")
		return err
	}
	sorted := append([]ingressServiceEndpoint(nil), rows...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Authority != sorted[j].Authority {
			return sorted[i].Authority < sorted[j].Authority
		}
		if sorted[i].Machine != sorted[j].Machine {
			return sorted[i].Machine < sorted[j].Machine
		}
		if sorted[i].Port != sorted[j].Port {
			return sorted[i].Port < sorted[j].Port
		}
		return sorted[i].Service < sorted[j].Service
	})
	showTailscale := strings.TrimSpace(localTailnetLabel) != ""
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	header := "MACHINE\tSERVICE\tPORT\tSTATE\tURL\tLOCALHOST PIN"
	if showTailscale {
		header = "MACHINE\tSERVICE\tPORT\tSTATE\tURL\tTAILSCALE URL\tLOCALHOST PIN"
	}
	if _, err := fmt.Fprintln(table, header); err != nil {
		return err
	}
	for _, ep := range sorted {
		local := endpointIsLocal(ep, localAuthority)
		epMuxPort := muxPort
		if epMuxPort <= 0 && ep.MuxPort != nil && *ep.MuxPort > 0 {
			epMuxPort = *ep.MuxPort
		}
		if epMuxPort <= 0 && prefersMuxURL(ep) {
			epMuxPort = defaultIngressMuxPort
		}
		projected := ""
		if local {
			projected = projectEndpointURL(ep, true)
			if projected != "" {
				if prefersMuxURL(ep) && epMuxPort > 0 {
					if muxURL := projectMuxEndpointURL(ep, epMuxPort, true); muxURL != "" {
						projected = muxURL
					}
				}
				if ep.HostRewrite == "localhost" {
					projected += " (host=localhost)"
				}
			}
		} else if peerLabel := peerLabelForAuthority(ep.Authority, peerLabels); peerLabel != "" {
			if prefersMuxURL(ep) && epMuxPort > 0 {
				projected = projectPeerMuxEndpointURL(ep, peerLabel, epMuxPort)
			} else {
				projected = projectPeerEndpointURL(ep, peerLabel)
			}
		}
		if projected == "" {
			if ep.Authority != "" {
				projected = "(remote: " + ep.Authority + ")"
			} else {
				projected = "-"
			}
		}
		pinCol := "-"
		if pinned := projectPinnedURL(ep, local); pinned != "" {
			pinCol = pinned
		}
		stateCol := ep.State
		if ep.Observed {
			if stateCol == "" {
				stateCol = "observed"
			} else if !strings.EqualFold(stateCol, "observed") {
				stateCol += " (observed)"
			}
		}
		if ep.Incarnation != "" {
			stateCol += fmt.Sprintf(" (incarnation=%s)", ep.Incarnation)
		}
		if showTailscale {
			tsCol := "-"
			if local {
				var tsURL string
				if prefersMuxURL(ep) && epMuxPort > 0 {
					tsURL = projectPeerMuxEndpointURL(ep, localTailnetLabel, epMuxPort)
				} else {
					tsURL = projectPeerEndpointURL(ep, localTailnetLabel)
				}
				if tsURL != "" {
					tsCol = tsURL
				}
			}
			if _, err := fmt.Fprintf(table, "%s\t%s\t%d\t%s\t%s\t%s\t%s\n", ep.Machine, ep.Service, ep.Port, stateCol, projected, tsCol, pinCol); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(table, "%s\t%s\t%d\t%s\t%s\t%s\n", ep.Machine, ep.Service, ep.Port, stateCol, projected, pinCol); err != nil {
			return err
		}
	}
	return table.Flush()
}

func renderIngressPin(w io.Writer, res ingressPinResult) error {
	line := fmt.Sprintf("http://localhost:%d/ -> %s", res.Pin.Port, res.Pin.Machine)
	if res.Pin.MachineGeneration != "" {
		line += fmt.Sprintf(" (generation %s)", res.Pin.MachineGeneration)
	}
	if res.ReplacedMachine != "" {
		line += fmt.Sprintf(" [replaced %s]", res.ReplacedMachine)
	}
	_, err := fmt.Fprintln(w, line)
	return err
}

func renderIngressUnpin(w io.Writer, res ingressUnpinResult) error {
	if !res.Removed {
		_, err := fmt.Fprintf(w, "http://localhost:%d/ was not pinned\n", res.Port)
		return err
	}
	if res.PreviousMachine != "" {
		_, err := fmt.Fprintf(w, "unpinned http://localhost:%d/ (was %s)\n", res.Port, res.PreviousMachine)
		return err
	}
	_, err := fmt.Fprintf(w, "unpinned http://localhost:%d/\n", res.Port)
	return err
}

func prefersMuxURL(ep ingressServiceEndpoint) bool {
	if ep.Observed || ep.ProviderInstance == "_observed" {
		return true
	}
	return ep.ProviderInstance == "hostdir" || strings.HasPrefix(ep.ProviderInstance, "hostdir-")
}

func renderIngressAttach(w io.Writer, res ingressAttachResult) error {
	var line string
	if res.MuxPort != nil && *res.MuxPort > 0 {
		muxURL := projectMuxEndpointURL(res.Endpoint, *res.MuxPort, true)
		line = fmt.Sprintf("%s -> 127.0.0.1:%d", muxURL, res.Endpoint.Port)
	} else {
		line = fmt.Sprintf("127.0.0.1:%d (warning: mux listener is unavailable; check sw ingress status)", res.Endpoint.Port)
	}
	if res.Endpoint.Observed {
		line += " [observed]"
	}
	if res.Endpoint.Incarnation != "" {
		line += fmt.Sprintf(" (incarnation %s)", res.Endpoint.Incarnation)
	}
	if _, err := fmt.Fprintln(w, line); err != nil {
		return err
	}
	if res.TailscaleURL != "" {
		if _, err := fmt.Fprintf(w, "Tailscale: %s (from enrolled peers)\n", res.TailscaleURL); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "Detach:    sw ingress detach %s %s (port attachment only; leaves process running)\n", res.Endpoint.Machine, res.Endpoint.Service)
	return err
}

func renderIngressDetach(w io.Writer, res ingressDetachResult) error {
	if !res.Detached {
		_, err := fmt.Fprintf(w, "%s--%s was not attached\n", res.Service, res.Machine)
		return err
	}
	_, err := fmt.Fprintf(w, "detached %s--%s (process untouched)\n", res.Service, res.Machine)
	return err
}
