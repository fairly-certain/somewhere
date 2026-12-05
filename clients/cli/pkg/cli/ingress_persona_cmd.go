package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

const (
	defaultIngressPersonaTTL = 4 * time.Hour
	minIngressPersonaTTL     = time.Minute
	maxIngressPersonaTTL     = 24 * time.Hour
)

type ingressPersonaSpec struct {
	Name         string         `json:"name" yaml:"name"`
	Sub          string         `json:"sub" yaml:"sub"`
	Email        string         `json:"email,omitempty" yaml:"email,omitempty"`
	DisplayName  string         `json:"display_name,omitempty" yaml:"display_name,omitempty"`
	Roles        []string       `json:"roles,omitempty" yaml:"roles,omitempty"`
	Claims       map[string]any `json:"claims,omitempty" yaml:"claims,omitempty"`
	AgentAllowed bool           `json:"agent_allowed" yaml:"agent_allowed"`
}

type ingressActivePersonaBinding struct {
	Key               string   `json:"key" yaml:"key"`
	Authority         string   `json:"authority" yaml:"authority"`
	Machine           string   `json:"machine" yaml:"machine"`
	MachineGeneration string   `json:"machine_generation,omitempty" yaml:"machine_generation,omitempty"`
	Persona           string   `json:"persona" yaml:"persona"`
	Sub               string   `json:"sub" yaml:"sub"`
	Email             string   `json:"email,omitempty" yaml:"email,omitempty"`
	Roles             []string `json:"roles,omitempty" yaml:"roles,omitempty"`
	ActingPrincipal   string   `json:"acting_principal" yaml:"acting_principal"`
	CreatedAt         string   `json:"created_at" yaml:"created_at"`
	ExpiresAt         string   `json:"expires_at" yaml:"expires_at"`
	Stale             bool     `json:"stale,omitempty" yaml:"stale,omitempty"`
}

type ingressPersonasObserved struct {
	Authority  string                        `json:"authority" yaml:"authority"`
	IssuerPath string                        `json:"issuer_path" yaml:"issuer_path"`
	JWKSPath   string                        `json:"jwks_path" yaml:"jwks_path"`
	KeyID      string                        `json:"key_id" yaml:"key_id"`
	Catalog    []ingressPersonaSpec          `json:"catalog" yaml:"catalog"`
	Rows       []ingressActivePersonaBinding `json:"rows" yaml:"rows"`
}

type ingressPersonaSetResult struct {
	Binding    ingressActivePersonaBinding   `json:"binding" yaml:"binding"`
	IssuerPath string                        `json:"issuer_path" yaml:"issuer_path"`
	JWKSPath   string                        `json:"jwks_path" yaml:"jwks_path"`
	KeyID      string                        `json:"key_id" yaml:"key_id"`
	Rows       []ingressActivePersonaBinding `json:"rows" yaml:"rows"`
}

type ingressPersonaClearResult struct {
	Machine string                        `json:"machine" yaml:"machine"`
	Cleared bool                          `json:"cleared" yaml:"cleared"`
	Rows    []ingressActivePersonaBinding `json:"rows" yaml:"rows"`
}

func newIngressPersonaCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		ttlRaw string
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "persona <machine> <persona>",
		Short: "Bind a configured dev SSO persona to a local machine's current Generation",
		Long: "Submits ingress.persona.set.v1 to swd to bind a persona defined in personas.yaml\n" +
			"(beside config.toml) to a running local machine's current Generation. While active,\n" +
			"swd strips any untrusted client X-Somewhere-* headers and injects short-lived EdDSA\n" +
			"(Ed25519) JWTs (X-Somewhere-JWT) and trusted-proxy headers on upstream requests.\n" +
			"Agent grants remain strictly isolated and never inherit a human's machine persona.",
		Args: cobra.ExactArgs(2),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			machine := strings.TrimSpace(args[0])
			persona := strings.TrimSpace(args[1])
			if machine == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", "machine name must not be empty"))
			}
			if persona == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_INTENT_ARGUMENTS", "persona name must not be empty"))
			}
			ttlSeconds, err := parseIngressPersonaTTL(ttlRaw)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressPersonaSet, key, noWait, map[string]any{
				"machine":     machine,
				"persona":     persona,
				"ttl_seconds": ttlSeconds,
			})
			if err != nil || done {
				return err
			}
			var res ingressPersonaSetResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			return renderIngressPersonaSet(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().StringVar(&ttlRaw, "ttl", defaultIngressPersonaTTL.String(), "Binding lifetime (1m to 24h, e.g. 1h, 4h, 8h)")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressPersonaClearCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "persona-clear <machine>",
		Short: "Clear the active dev SSO persona binding on a local machine",
		Args:  cobra.ExactArgs(1),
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
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressPersonaClear, key, noWait, map[string]any{
				"machine": machine,
			})
			if err != nil || done {
				return err
			}
			var res ingressPersonaClearResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if res.Cleared {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "cleared dev persona binding for %s\n", res.Machine)
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "no active dev persona binding for %s\n", res.Machine)
			return err
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressPersonasCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:     "personas",
		Aliases: []string{"ls-personas"},
		Short:   "List configured dev SSO personas, active machine bindings, and OIDC JWKS paths",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capabilityIngressPersonasObserve, key, noWait, map[string]any{})
			if err != nil || done {
				return err
			}
			var res ingressPersonasObserved
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			return renderIngressPersonasObserved(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func parseIngressPersonaTTL(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return int(defaultIngressPersonaTTL.Seconds()), nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, clierror.New("SW_INGRESS_TTL_INVALID", fmt.Sprintf("invalid --ttl %q: use a Go duration such as 1h, 4h, or 8h", raw))
	}
	if d < minIngressPersonaTTL || d > maxIngressPersonaTTL {
		return 0, clierror.New("SW_INGRESS_TTL_INVALID", fmt.Sprintf("--ttl %s must be between %s and %s", d, minIngressPersonaTTL, maxIngressPersonaTTL))
	}
	return int(d.Seconds()), nil
}

func renderIngressPersonaSet(w io.Writer, res ingressPersonaSetResult) error {
	b := res.Binding
	roles := "-"
	if len(b.Roles) > 0 {
		roles = strings.Join(b.Roles, ",")
	}
	_, err := fmt.Fprintf(
		w,
		"Machine:    %s\nPersona:    %s (sub=%s, roles=%s)\nOIDC JWKS:  http://%s:<port>%s (kid=%s)\nExpires:    %s\nClear:      sw ingress persona-clear %s\n",
		b.Machine,
		b.Persona,
		b.Sub,
		roles,
		swLocalhostDomain(b.Machine, ""),
		res.JWKSPath,
		res.KeyID,
		b.ExpiresAt,
		b.Machine,
	)
	return err
}

func renderIngressPersonasObserved(w io.Writer, obs ingressPersonasObserved) error {
	if _, err := fmt.Fprintf(w, "OIDC Issuer path: %s  JWKS: %s  Key ID: %s\n\n", obs.IssuerPath, obs.JWKSPath, obs.KeyID); err != nil {
		return err
	}
	if len(obs.Catalog) == 0 {
		if _, err := fmt.Fprintln(w, "Configured personas: none (create personas.yaml beside ~/.config/somewhere/config.toml)."); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintln(w, "Configured personas:"); err != nil {
			return err
		}
		specs := append([]ingressPersonaSpec(nil), obs.Catalog...)
		sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		if _, err := fmt.Fprintln(tw, "PERSONA\tSUB\tEMAIL\tROLES\tAGENT ALLOWED"); err != nil {
			return err
		}
		for _, p := range specs {
			email := p.Email
			if email == "" {
				email = "-"
			}
			roles := "-"
			if len(p.Roles) > 0 {
				roles = strings.Join(p.Roles, ",")
			}
			allowed := "no"
			if p.AgentAllowed {
				allowed = "yes"
			}
			if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.Sub, email, roles, allowed); err != nil {
				return err
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if len(obs.Rows) == 0 {
		_, err := fmt.Fprintln(w, "Active machine bindings: none.")
		return err
	}
	if _, err := fmt.Fprintln(w, "Active machine bindings:"); err != nil {
		return err
	}
	rows := append([]ingressActivePersonaBinding(nil), obs.Rows...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].Machine < rows[j].Machine })
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "MACHINE\tPERSONA\tSUB\tROLES\tEXPIRES\tSTATUS"); err != nil {
		return err
	}
	for _, r := range rows {
		roles := "-"
		if len(r.Roles) > 0 {
			roles = strings.Join(r.Roles, ",")
		}
		status := "active"
		if r.Stale {
			status = "stale"
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Machine, r.Persona, r.Sub, roles, r.ExpiresAt, status); err != nil {
			return err
		}
	}
	return tw.Flush()
}
