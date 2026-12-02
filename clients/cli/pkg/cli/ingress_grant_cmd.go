package cli

import (
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const (
	defaultIngressGrantTTL = 15 * time.Minute
	minIngressGrantTTL     = time.Minute
	maxIngressGrantTTL     = time.Hour
)

var allowedIngressGrantMethods = map[string]struct{}{
	"GET":     {},
	"HEAD":    {},
	"OPTIONS": {},
	"POST":    {},
	"PUT":     {},
	"PATCH":   {},
	"DELETE":  {},
}

type ingressActiveGrant struct {
	Key               string   `json:"key" yaml:"key"`
	GrantID           string   `json:"grant_id" yaml:"grant_id"`
	Authority         string   `json:"authority" yaml:"authority"`
	Machine           string   `json:"machine" yaml:"machine"`
	MachineGeneration string   `json:"machine_generation,omitempty" yaml:"machine_generation,omitempty"`
	Service           string   `json:"service" yaml:"service"`
	Port              int      `json:"port" yaml:"port"`
	AgentPrincipal    string   `json:"agent_principal" yaml:"agent_principal"`
	Methods           []string `json:"methods" yaml:"methods"`
	PathPrefixes      []string `json:"path_prefixes" yaml:"path_prefixes"`
	Persona           string   `json:"persona,omitempty" yaml:"persona,omitempty"`
	TokenSHA256       string   `json:"token_sha256" yaml:"token_sha256"`
	CreatedAt         string   `json:"created_at" yaml:"created_at"`
	ExpiresAt         string   `json:"expires_at" yaml:"expires_at"`
	Stale             bool     `json:"stale,omitempty" yaml:"stale,omitempty"`
}

type ingressGrantResult struct {
	Grant      ingressActiveGrant   `json:"grant" yaml:"grant"`
	Token      string               `json:"token" yaml:"token"`
	RedeemPath string               `json:"redeem_path" yaml:"redeem_path"`
	RedeemURL  string               `json:"redeem_url,omitempty" yaml:"redeem_url,omitempty"`
	Rows       []ingressActiveGrant `json:"rows" yaml:"rows"`
}

type ingressGrantRevokeResult struct {
	GrantID string               `json:"grant_id" yaml:"grant_id"`
	Revoked bool                 `json:"revoked" yaml:"revoked"`
	Rows    []ingressActiveGrant `json:"rows" yaml:"rows"`
}

func newIngressGrantCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		agentPrincipal string
		port           int
		methods        []string
		paths          []string
		ttlRaw         string
		persona        string
		key            string
		noWait         bool
	)
	cmd := &cobra.Command{
		Use:   "grant <machine> [service]",
		Short: "Issue a short-lived, scoped local browser grant for an agent run",
		Long: "Submits ingress.grant.v1 to swd to mint a short-lived, machine-Generation-bound,\n" +
			"method/path-scoped capability grant for an agent browser (Playwright, preview_*, or\n" +
			"Tier 2 evals). The raw token is returned once and redeemed at /__sw_grant on the\n" +
			"machine's *.sw.localhost origin for an HttpOnly host-only cookie; swd persists only\n" +
			"the token's SHA-256 digest and never exposes personal vaults or host cookies.",
		Args: cobra.RangeArgs(1, 2),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			machine := strings.TrimSpace(args[0])
			if machine == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", "machine name must not be empty"))
			}
			service := ""
			if len(args) == 2 {
				service = strings.TrimSpace(args[1])
			}
			agent := strings.TrimSpace(agentPrincipal)
			if agent == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", "--agent principal is required (e.g. --agent agent:claude/session-1)"))
			}
			if port != 0 && (port < 1024 || port > 65535) {
				return printRefusal(cmd, options.format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("port %d must be between 1024 and 65535", port)))
			}
			ttlSeconds, err := parseIngressGrantTTL(ttlRaw)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			normalizedMethods, err := normalizeIngressGrantMethods(methods)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			normalizedPaths, err := normalizeIngressGrantPaths(paths)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}

			arguments := map[string]any{
				"machine":         machine,
				"agent_principal": agent,
				"methods":         normalizedMethods,
				"path_prefixes":   normalizedPaths,
				"ttl_seconds":     ttlSeconds,
			}
			if service != "" {
				arguments["service"] = service
			}
			if port > 0 {
				arguments["port"] = port
			}
			if trimmedPersona := strings.TrimSpace(persona); trimmedPersona != "" {
				arguments["persona"] = trimmedPersona
			}

			settled, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressGrant, key, noWait, arguments)
			if err != nil || done {
				return err
			}
			var res ingressGrantResult
			if err := decodeIngressResult(settled, &res); err != nil {
				return err
			}
			res.RedeemURL = buildIngressGrantRedeemURL(res.Grant, res.RedeemPath, res.Token)
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			return renderIngressGrant(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().StringVar(&agentPrincipal, "agent", "", "Agent principal receiving the scoped grant (e.g. agent:claude/session-1)")
	cmd.Flags().IntVar(&port, "port", 0, "Explicit declared guest web port (1024..=65535)")
	cmd.Flags().StringSliceVar(&methods, "methods", []string{"GET", "HEAD"}, "Comma-separated allowed HTTP methods (default GET,HEAD)")
	cmd.Flags().StringSliceVar(&paths, "paths", []string{"/"}, "Comma-separated allowed URL path prefixes, each starting with / (default /)")
	cmd.Flags().StringVar(&ttlRaw, "ttl", defaultIngressGrantTTL.String(), "Grant lifetime (1m to 1h, e.g. 5m, 15m, 1h)")
	cmd.Flags().StringVar(&persona, "persona", "", "Optional Phase 4B dev persona label (reserved for workload identity)")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressGrantsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	cmd := &cobra.Command{
		Use:     "grants",
		Aliases: []string{"ls-grants"},
		Short:   "List active scoped agent browser grants from swd's grants View",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, daemon, viewGrants, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			rows, err := values[ingressActiveGrant](view)
			if err != nil {
				return err
			}
			return printObserved(cmd, options.format, view, func(w io.Writer) error {
				return renderIngressGrantsTable(w, rows)
			})
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Trigger swd's background grant sweep before reading the grants View")
	return cmd
}

func newIngressGrantRevokeCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "grant-revoke <grant-id>",
		Short: "Revoke an active scoped agent browser grant immediately",
		Args:  cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			grantID := strings.TrimSpace(args[0])
			if grantID == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", "grant_id must not be empty"))
			}
			settled, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressGrantRevoke, key, noWait, map[string]any{
				"grant_id": grantID,
			})
			if err != nil || done {
				return err
			}
			var res ingressGrantRevokeResult
			if err := decodeIngressResult(settled, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, res)
			}
			if res.Revoked {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "revoked ingress grant %s\n", res.GrantID)
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "ingress grant %s was already inactive\n", res.GrantID)
			return err
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func parseIngressGrantTTL(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return int(defaultIngressGrantTTL.Seconds()), nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, clierror.New("SW_INGRESS_TTL_INVALID", fmt.Sprintf("invalid --ttl %q: use a Go duration such as 5m, 15m, or 1h", raw))
	}
	if d < minIngressGrantTTL || d > maxIngressGrantTTL {
		return 0, clierror.New("SW_INGRESS_TTL_INVALID", fmt.Sprintf("--ttl %s must be between %s and %s", d, minIngressGrantTTL, maxIngressGrantTTL))
	}
	return int(d.Seconds()), nil
}

func normalizeIngressGrantMethods(raw []string) ([]string, error) {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		upper := strings.ToUpper(strings.TrimSpace(item))
		if upper == "" {
			continue
		}
		if _, ok := allowedIngressGrantMethods[upper]; !ok {
			return nil, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("unsupported HTTP method %q for ingress grant (allowed: GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE)", upper))
		}
		if _, dup := seen[upper]; !dup {
			seen[upper] = struct{}{}
			out = append(out, upper)
		}
	}
	if len(out) == 0 {
		return []string{"GET", "HEAD"}, nil
	}
	return out, nil
}

func normalizeIngressGrantPaths(raw []string) ([]string, error) {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "..") {
			return nil, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("grant path prefix %q must start with '/' and contain no '..'", trimmed))
		}
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return []string{"/"}, nil
	}
	return out, nil
}

func buildIngressGrantRedeemURL(grant ingressActiveGrant, redeemPath, token string) string {
	if strings.TrimSpace(grant.Machine) == "" || grant.Port < 1 || grant.Port > 65535 || strings.TrimSpace(token) == "" {
		return ""
	}
	path := strings.TrimSpace(redeemPath)
	if path == "" {
		path = "/__sw_grant"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	q := url.Values{}
	q.Set("token", token)
	return fmt.Sprintf("http://%s:%d%s?%s", swLocalhostDomain(grant.Machine, ""), grant.Port, path, q.Encode())
}

func renderIngressGrant(w io.Writer, res ingressGrantResult) error {
	g := res.Grant
	redeem := res.RedeemURL
	if redeem == "" {
		redeem = res.RedeemPath
	}
	_, err := fmt.Fprintf(
		w,
		"Grant ID:   %s\nAgent:      %s\nTarget:     %s/%s (:%d)\nScope:      methods=%s paths=%s\nRedeem URL: %s\nExpires:    %s\nRevoke:     sw ingress grant-revoke %s\nNote:       raw token is printed once; redeeming sets an HttpOnly host-only cookie (__sw_grant).\n",
		g.GrantID,
		g.AgentPrincipal,
		g.Machine,
		g.Service,
		g.Port,
		strings.Join(g.Methods, ","),
		strings.Join(g.PathPrefixes, ","),
		redeem,
		g.ExpiresAt,
		g.GrantID,
	)
	return err
}

func renderIngressGrantsTable(w io.Writer, rows []ingressActiveGrant) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "No active ingress grants.")
		return err
	}
	sorted := append([]ingressActiveGrant(nil), rows...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Authority != sorted[j].Authority {
			return sorted[i].Authority < sorted[j].Authority
		}
		return sorted[i].GrantID < sorted[j].GrantID
	})
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "GRANT ID\tAGENT\tMACHINE\tSERVICE\tMETHODS\tPATHS\tEXPIRES\tSTATUS"); err != nil {
		return err
	}
	for _, g := range sorted {
		status := "active"
		if g.Stale {
			status = "stale"
		}
		if _, err := fmt.Fprintf(
			table,
			"%s\t%s\t%s\t%s(:%d)\t%s\t%s\t%s\t%s\n",
			g.GrantID,
			g.AgentPrincipal,
			g.Machine,
			g.Service,
			g.Port,
			strings.Join(g.Methods, ","),
			strings.Join(g.PathPrefixes, ","),
			g.ExpiresAt,
			status,
		); err != nil {
			return err
		}
	}
	return table.Flush()
}
