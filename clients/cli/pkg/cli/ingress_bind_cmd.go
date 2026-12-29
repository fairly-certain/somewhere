package cli

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const (
	viewBindings         = "bindings"
	minBindingTTLSeconds = 60
	maxBindingTTLSeconds = 86400
)

type ingressBindingTransition struct {
	From string `json:"from,omitempty" yaml:"from,omitempty"`
	To   string `json:"to,omitempty" yaml:"to,omitempty"`
	At   string `json:"at" yaml:"at"`
}

type ingressBinding struct {
	Key                 string                     `json:"key,omitempty" yaml:"key,omitempty"`
	BindingID           string                     `json:"binding_id" yaml:"binding_id"`
	AttemptKey          string                     `json:"attempt_key,omitempty" yaml:"attempt_key,omitempty"`
	Authority           string                     `json:"authority,omitempty" yaml:"authority,omitempty"`
	ConsumerScope       string                     `json:"consumer_scope,omitempty" yaml:"consumer_scope,omitempty"`
	ConsumerGeneration  string                     `json:"consumer_generation,omitempty" yaml:"consumer_generation,omitempty"`
	ListenPort          int                        `json:"listen_port,omitempty" yaml:"listen_port,omitempty"`
	ListenURL           string                     `json:"listen_url" yaml:"listen_url"`
	ProviderInstance    string                     `json:"provider_instance,omitempty" yaml:"provider_instance,omitempty"`
	Machine             string                     `json:"machine" yaml:"machine"`
	ResourceID          string                     `json:"resource_id,omitempty" yaml:"resource_id,omitempty"`
	MachineGeneration   string                     `json:"machine_generation,omitempty" yaml:"machine_generation,omitempty"`
	Service             string                     `json:"service" yaml:"service"`
	TargetPort          int                        `json:"target_port,omitempty" yaml:"target_port,omitempty"`
	HostRewrite         string                     `json:"host_rewrite,omitempty" yaml:"host_rewrite,omitempty"`
	Mode                string                     `json:"mode" yaml:"mode"`
	PinnedIncarnation   string                     `json:"pinned_incarnation,omitempty" yaml:"pinned_incarnation,omitempty"`
	ObservedIncarnation string                     `json:"observed_incarnation,omitempty" yaml:"observed_incarnation,omitempty"`
	Status              string                     `json:"status,omitempty" yaml:"status,omitempty"`
	SharedTarget        bool                       `json:"shared_target,omitempty" yaml:"shared_target,omitempty"`
	ConsumerCount       int                        `json:"consumer_count,omitempty" yaml:"consumer_count,omitempty"`
	TapEnabled          bool                       `json:"tap_enabled,omitempty" yaml:"tap_enabled,omitempty"`
	FixtureRef          string                     `json:"fixture_ref,omitempty" yaml:"fixture_ref,omitempty"`
	WiretapSessionID    string                     `json:"wiretap_session_id,omitempty" yaml:"wiretap_session_id,omitempty"`
	CreatedAt           string                     `json:"created_at,omitempty" yaml:"created_at,omitempty"`
	ExpiresAt           string                     `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	LastError           string                     `json:"last_error,omitempty" yaml:"last_error,omitempty"`
	Transitions         []ingressBindingTransition `json:"transitions,omitempty" yaml:"transitions,omitempty"`
}

func (b ingressBinding) displayIncarnation() string {
	if b.ObservedIncarnation != "" {
		return b.ObservedIncarnation
	}
	return cmpOr(b.PinnedIncarnation, "-")
}

type ingressBindResult struct {
	Binding *ingressBinding  `json:"binding" yaml:"binding"`
	Rows    []ingressBinding `json:"rows,omitempty" yaml:"rows,omitempty"`
}

type ingressRebindResult = ingressBindResult

type ingressUnbindResult struct {
	BindingID string           `json:"binding_id" yaml:"binding_id"`
	Unbound   bool             `json:"unbound" yaml:"unbound"`
	Rows      []ingressBinding `json:"rows,omitempty" yaml:"rows,omitempty"`
}

type ingressBindingsObserved struct {
	Authority string           `json:"authority,omitempty" yaml:"authority,omitempty"`
	Rows      []ingressBinding `json:"rows" yaml:"rows"`
}

type ingressTapEntry struct {
	At                  string   `json:"at" yaml:"at"`
	Method              string   `json:"method" yaml:"method"`
	Path                string   `json:"path" yaml:"path"`
	QueryKeys           []string `json:"query_keys,omitempty" yaml:"query_keys,omitempty"`
	Status              int      `json:"status" yaml:"status"`
	LatencyMS           uint64   `json:"latency_ms" yaml:"latency_ms"`
	RequestNonce        string   `json:"request_nonce,omitempty" yaml:"request_nonce,omitempty"`
	WitnessNonce        string   `json:"witness_nonce,omitempty" yaml:"witness_nonce,omitempty"`
	ObservedIncarnation string   `json:"observed_incarnation,omitempty" yaml:"observed_incarnation,omitempty"`
	Upgrade             bool     `json:"upgrade,omitempty" yaml:"upgrade,omitempty"`
}

type ingressWitness struct {
	EpistemicStatus      string            `json:"epistemic_status" yaml:"epistemic_status"`
	Reason               string            `json:"reason,omitempty" yaml:"reason,omitempty"`
	BindingID            string            `json:"binding_id,omitempty" yaml:"binding_id,omitempty"`
	ConsumerScope        string            `json:"consumer_scope,omitempty" yaml:"consumer_scope,omitempty"`
	TargetEndpoint       string            `json:"target_endpoint,omitempty" yaml:"target_endpoint,omitempty"`
	Mode                 string            `json:"mode,omitempty" yaml:"mode,omitempty"`
	PinnedIncarnation    string            `json:"pinned_incarnation,omitempty" yaml:"pinned_incarnation,omitempty"`
	ObservedIncarnation  string            `json:"observed_incarnation,omitempty" yaml:"observed_incarnation,omitempty"`
	IncarnationMatch     *bool             `json:"incarnation_match,omitempty" yaml:"incarnation_match,omitempty"`
	SharedTarget         bool              `json:"shared_target,omitempty" yaml:"shared_target,omitempty"`
	ConsumerCount        int               `json:"consumer_count,omitempty" yaml:"consumer_count,omitempty"`
	RequestNonce         string            `json:"request_nonce,omitempty" yaml:"request_nonce,omitempty"`
	ProbeStatus          *int              `json:"probe_status,omitempty" yaml:"probe_status,omitempty"`
	RespondingRevision   string            `json:"responding_revision,omitempty" yaml:"responding_revision,omitempty"`
	EchoedNonce          string            `json:"echoed_nonce,omitempty" yaml:"echoed_nonce,omitempty"`
	ExpectedRevision     string            `json:"expected_revision,omitempty" yaml:"expected_revision,omitempty"`
	RevisionMatch        *bool             `json:"revision_match,omitempty" yaml:"revision_match,omitempty"`
	FixtureRef           string            `json:"fixture_ref,omitempty" yaml:"fixture_ref,omitempty"`
	RespondingFixtureRef string            `json:"responding_fixture_ref,omitempty" yaml:"responding_fixture_ref,omitempty"`
	FixtureMatch         *bool             `json:"fixture_match,omitempty" yaml:"fixture_match,omitempty"`
	WiretapSessionID     string            `json:"wiretap_session_id,omitempty" yaml:"wiretap_session_id,omitempty"`
	ObservedAt           string            `json:"observed_at,omitempty" yaml:"observed_at,omitempty"`
	Source               string            `json:"source,omitempty" yaml:"source,omitempty"`
	TapRecent            []ingressTapEntry `json:"tap_recent,omitempty" yaml:"tap_recent,omitempty"`
}

func effectiveIngressFormat(base output.Format, asJSON bool) output.Format {
	if asJSON {
		return output.JSON
	}
	return base
}

func validateBindingMachine(raw string) (string, error) {
	machine := strings.TrimSpace(raw)
	if machine == "" || strings.ContainsFunc(machine, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("invalid machine name %q", raw))
	}
	return machine, nil
}

func parseBindingTTLSeconds(raw string) (uint64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, clierror.New("SW_INGRESS_TTL_INVALID", fmt.Sprintf("invalid --ttl %q: %v", raw, err))
	}
	if d < minBindingTTLSeconds*time.Second || d > maxBindingTTLSeconds*time.Second {
		return 0, clierror.New("SW_INGRESS_TTL_INVALID", fmt.Sprintf("--ttl %s must be between %ds and %ds", d, minBindingTTLSeconds, maxBindingTTLSeconds))
	}
	return uint64(d / time.Second), nil
}

func newIngressBindCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		consumer           string
		consumerGeneration string
		mode               string
		port               int
		listenPort         int
		ttlRaw             string
		tap                bool
		fixtureRef         string
		wiretapSession     string
		asJSON             bool
		key                string
		noWait             bool
	)
	cmd := &cobra.Command{
		Use:   "bind <machine> <service>",
		Short: "Create or update a local ingress binding targeting a machine service",
		Args:  cobra.ExactArgs(2),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			format := effectiveIngressFormat(options.format, asJSON)
			machine, err := validateBindingMachine(args[0])
			if err != nil {
				return printRefusal(cmd, format, err)
			}
			service := strings.TrimSpace(args[1])
			if err := validateServiceLabel(service); err != nil {
				return printRefusal(cmd, format, err)
			}
			normMode := strings.ToLower(strings.TrimSpace(mode))
			if normMode != "pin" && normMode != "follow" {
				return printRefusal(cmd, format, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("invalid --mode %q: must be \"pin\" or \"follow\"", mode)))
			}
			if cmd.Flags().Changed("port") && (port < 1024 || port > 65535) {
				return printRefusal(cmd, format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("port %d must be between 1024 and 65535", port)))
			}
			if cmd.Flags().Changed("listen-port") && listenPort != 0 && (listenPort < 1024 || listenPort > 65535) {
				return printRefusal(cmd, format, clierror.New("SW_INGRESS_PORT_INVALID", fmt.Sprintf("listen-port %d must be between 1024 and 65535", listenPort)))
			}
			ttlSeconds, err := parseBindingTTLSeconds(ttlRaw)
			if err != nil {
				return printRefusal(cmd, format, err)
			}
			arguments := map[string]any{
				"machine": machine,
				"service": service,
				"mode":    normMode,
				"tap":     tap,
			}
			if v := strings.TrimSpace(consumer); v != "" {
				arguments["consumer_scope"] = v
			}
			if v := strings.TrimSpace(consumerGeneration); v != "" {
				arguments["consumer_generation"] = v
			}
			if cmd.Flags().Changed("port") {
				arguments["port"] = port
			}
			if cmd.Flags().Changed("listen-port") {
				arguments["listen_port"] = listenPort
			}
			if ttlSeconds > 0 {
				arguments["ttl_seconds"] = ttlSeconds
			}
			if v := strings.TrimSpace(fixtureRef); v != "" {
				arguments["fixture_ref"] = v
			}
			if v := strings.TrimSpace(wiretapSession); v != "" {
				arguments["wiretap_session_id"] = v
			}

			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capability.IngressBindV1, key, noWait, arguments)
			if err != nil || done {
				return err
			}
			var res ingressBindResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return printRefusal(cmd, format, fmt.Errorf("decode ingress bind result: %w", err))
			}
			if res.Binding == nil || strings.TrimSpace(res.Binding.BindingID) == "" || strings.TrimSpace(res.Binding.ListenURL) == "" {
				return printRefusal(cmd, format, clierror.New("SW_INGRESS_INVALID_RESPONSE", "ingress.bind.v1 returned malformed binding (missing binding_id or listen_url)"))
			}
			if structured(format) {
				return encodeOutput(cmd.OutOrStdout(), format, res)
			}
			return renderIngressBind(cmd.OutOrStdout(), *res.Binding)
		},
	}
	cmd.Flags().StringVar(&consumer, "consumer", "", "Consumer scope label owning this binding")
	cmd.Flags().StringVar(&consumerGeneration, "consumer-generation", "", "Optional consumer Generation fence")
	cmd.Flags().StringVar(&mode, "mode", "follow", "Binding mode: pin or follow")
	cmd.Flags().IntVar(&port, "port", 0, "Optional target service port (1024..=65535)")
	cmd.Flags().IntVar(&listenPort, "listen-port", 0, "Optional local edge listen port (1024..=65535)")
	cmd.Flags().StringVar(&ttlRaw, "ttl", "", "Optional binding lifetime (60s to 24h, e.g. 5m, 1h)")
	cmd.Flags().BoolVar(&tap, "tap", false, "Capture redacted request tap summaries for this binding")
	cmd.Flags().StringVar(&fixtureRef, "fixture-ref", "", "Optional fixture reference associated with this binding")
	cmd.Flags().StringVar(&wiretapSession, "wiretap-session", "", "Optional wiretap session identifier")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit JSON output")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressRebindCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		expectedIncarnation string
		mode                string
		tap                 bool
		ttlSeconds          int
		asJSON              bool
		key                 string
		noWait              bool
	)
	cmd := &cobra.Command{
		Use:   "rebind <binding-id>",
		Short: "Atomically rebind an existing ingress binding in place",
		Args:  cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			format := effectiveIngressFormat(options.format, asJSON)
			bindingID := strings.TrimSpace(args[0])
			if bindingID == "" {
				return printRefusal(cmd, format, clierror.New("SW_INTENT_ARGUMENTS", "binding-id must not be empty"))
			}
			arguments := map[string]any{
				"binding_id": bindingID,
			}
			if v := strings.TrimSpace(expectedIncarnation); v != "" {
				arguments["expected_incarnation"] = v
			}
			if cmd.Flags().Changed("mode") {
				normMode := strings.ToLower(strings.TrimSpace(mode))
				if normMode != "pin" && normMode != "follow" {
					return printRefusal(cmd, format, clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("invalid --mode %q: must be \"pin\" or \"follow\"", mode)))
				}
				arguments["mode"] = normMode
			}
			if cmd.Flags().Changed("tap") {
				arguments["tap"] = tap
			}
			if cmd.Flags().Changed("ttl") {
				if ttlSeconds < minBindingTTLSeconds || ttlSeconds > maxBindingTTLSeconds {
					return printRefusal(cmd, format, clierror.New("SW_INGRESS_TTL_INVALID", fmt.Sprintf("--ttl %d must be between %d and %d seconds", ttlSeconds, minBindingTTLSeconds, maxBindingTTLSeconds)))
				}
				arguments["ttl_seconds"] = ttlSeconds
			}

			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capability.IngressRebindV1, key, noWait, arguments)
			if err != nil || done {
				return err
			}
			var res ingressRebindResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return printRefusal(cmd, format, fmt.Errorf("decode ingress rebind result: %w", err))
			}
			if res.Binding == nil || strings.TrimSpace(res.Binding.BindingID) == "" || strings.TrimSpace(res.Binding.ListenURL) == "" {
				return printRefusal(cmd, format, clierror.New("SW_INGRESS_INVALID_RESPONSE", "ingress.rebind.v1 returned malformed binding (missing binding_id or listen_url)"))
			}
			if structured(format) {
				return encodeOutput(cmd.OutOrStdout(), format, res)
			}
			return renderIngressBind(cmd.OutOrStdout(), *res.Binding)
		},
	}
	cmd.Flags().StringVar(&expectedIncarnation, "expected-incarnation", "", "Require current target incarnation to match before rebinding")
	cmd.Flags().StringVar(&mode, "mode", "", "Optional mode switch: follow or pin")
	cmd.Flags().BoolVar(&tap, "tap", false, "Toggle redacted request tap summaries (--tap=false to disable)")
	cmd.Flags().IntVar(&ttlSeconds, "ttl", 0, "Optional new TTL in seconds (60..86400)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit JSON output")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressUnbindCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		asJSON bool
		key    string
		noWait bool
	)
	cmd := &cobra.Command{
		Use:   "unbind <binding-id>",
		Short: "Remove an active ingress binding",
		Args:  cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			format := effectiveIngressFormat(options.format, asJSON)
			bindingID := strings.TrimSpace(args[0])
			if bindingID == "" {
				return printRefusal(cmd, format, clierror.New("SW_INTENT_ARGUMENTS", "binding-id must not be empty"))
			}
			settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capability.IngressUnbindV1, key, noWait, map[string]any{
				"binding_id": bindingID,
			})
			if err != nil || done {
				return err
			}
			var res ingressUnbindResult
			if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
				return printRefusal(cmd, format, fmt.Errorf("decode ingress unbind result: %w", err))
			}
			if strings.TrimSpace(res.BindingID) == "" {
				return printRefusal(cmd, format, clierror.New("SW_INGRESS_INVALID_RESPONSE", "ingress.unbind.v1 returned malformed result (missing binding_id)"))
			}
			if structured(format) {
				return encodeOutput(cmd.OutOrStdout(), format, res)
			}
			status := "removed"
			if !res.Unbound {
				status = "not found"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "binding %s: %s\n", res.BindingID, status)
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit JSON output")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func newIngressBindingsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		refresh bool
		asJSON  bool
		key     string
		noWait  bool
	)
	cmd := &cobra.Command{
		Use:     "bindings",
		Aliases: []string{"ls-bindings"},
		Short:   "List active ingress bindings from swd's bindings View",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			format := effectiveIngressFormat(options.format, asJSON)
			if refresh {
				settled, client, done, err := submitAndFollowIngress(cmd, options, daemon, capability.IngressBindingsObserveV1, key, noWait, map[string]any{})
				if err != nil || done {
					return err
				}
				var res ingressBindingsObserved
				if err := decodeIngressResult(cmd.Context(), client, settled, &res); err != nil {
					return printRefusal(cmd, format, fmt.Errorf("decode ingress bindings result: %w", err))
				}
				if structured(format) {
					return encodeOutput(cmd.OutOrStdout(), format, res)
				}
				return renderIngressBindingsTable(cmd.OutOrStdout(), res.Rows)
			}
			view, err := observe(cmd, daemon, viewBindings, false)
			if err != nil {
				return printRefusal(cmd, format, err)
			}
			rows, err := values[ingressBinding](view)
			if err != nil {
				return printRefusal(cmd, format, err)
			}
			return printObserved(cmd, format, view, func(w io.Writer) error {
				return renderIngressBindingsTable(w, rows)
			})
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Submit ingress.bindings.observe.v1 to refresh bindings before listing")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit JSON output")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key (used with --refresh)")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent (used with --refresh)")
	return cmd
}

func newIngressWitnessCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		probePath        string
		noProbe          bool
		expectedRevision string
		fixtureRef       string
		wiretapSession   string
		strict           bool
		asJSON           bool
		key              string
		noWait           bool
	)
	cmd := &cobra.Command{
		Use:   "witness <binding-id | machine service>",
		Short: "Verify binding target identity, incarnation, revision, and redacted tap evidence",
		Args:  cobra.RangeArgs(1, 2),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			format := effectiveIngressFormat(options.format, asJSON)
			arguments := map[string]any{}
			if len(args) == 1 {
				bindingID := strings.TrimSpace(args[0])
				if bindingID == "" {
					return printRefusal(cmd, format, clierror.New("SW_INTENT_ARGUMENTS", "binding-id must not be empty"))
				}
				arguments["binding_id"] = bindingID
			} else {
				machine, err := validateBindingMachine(args[0])
				if err != nil {
					return printRefusal(cmd, format, err)
				}
				service := strings.TrimSpace(args[1])
				if err := validateServiceLabel(service); err != nil {
					return printRefusal(cmd, format, err)
				}
				arguments["machine"] = machine
				arguments["service"] = service
			}
			if v := strings.TrimSpace(probePath); v != "" {
				arguments["probe_path"] = v
			}
			if noProbe {
				arguments["probe"] = false
			}
			if v := strings.TrimSpace(expectedRevision); v != "" {
				arguments["expected_revision"] = v
			}
			if v := strings.TrimSpace(fixtureRef); v != "" {
				arguments["fixture_ref"] = v
			}
			if v := strings.TrimSpace(wiretapSession); v != "" {
				arguments["wiretap_session_id"] = v
			}

			settled, client, done, err := submitAndFollowIngressRaw(cmd, options, daemon, capability.IngressWitnessV1, key, noWait, arguments)
			if err != nil {
				if len(args) == 1 {
					var ce *clierror.Error
					if errors.As(err, &ce) && ce.Code == "SW_BINDING_NOT_FOUND" {
						err = ce.WithHint("Run 'sw ingress bindings' to list active bindings, 'sw ingress bind <machine> <service>' to create one, or 'sw ingress witness <machine> <service>' to probe an endpoint directly.")
					}
				}
				return printRefusal(cmd, format, err)
			}
			if done {
				return nil
			}
			var wit ingressWitness
			if err := decodeIngressResult(cmd.Context(), client, settled, &wit); err != nil {
				return printRefusal(cmd, format, fmt.Errorf("decode ingress witness result: %w", err))
			}
			if strings.TrimSpace(wit.EpistemicStatus) == "" {
				return printRefusal(cmd, format, clierror.New("SW_INGRESS_INVALID_RESPONSE", "ingress.witness.v1 returned malformed witness (missing epistemic_status)"))
			}
			if structured(format) {
				if err := encodeOutput(cmd.OutOrStdout(), format, wit); err != nil {
					return err
				}
			} else if err := renderIngressWitness(cmd.OutOrStdout(), wit); err != nil {
				return err
			}
			if strict {
				if err := checkWitnessStrict(wit); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&probePath, "probe-path", "", "HTTP path to probe during witness verification")
	cmd.Flags().BoolVar(&noProbe, "no-probe", false, "Skip live HTTP probing and report stored/observed evidence only")
	cmd.Flags().StringVar(&expectedRevision, "expected-revision", "", "Fail --strict if observed revision does not match this value")
	cmd.Flags().StringVar(&fixtureRef, "fixture-ref", "", "Optional fixture reference to record/compare")
	cmd.Flags().StringVar(&wiretapSession, "wiretap-session", "", "Optional wiretap session identifier")
	cmd.Flags().BoolVar(&strict, "strict", false, "Exit non-zero unless independently_confirmed with matching incarnation, revision, fixture, and 2xx probe status")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit JSON output")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Intent")
	return cmd
}

func checkWitnessStrict(w ingressWitness) error {
	if w.EpistemicStatus != "independently_confirmed" {
		return clierror.New("SW_INGRESS_WITNESS_STRICT_FAILED", fmt.Sprintf("witness epistemic_status=%q (expected \"independently_confirmed\")", w.EpistemicStatus))
	}
	if w.IncarnationMatch != nil && !*w.IncarnationMatch {
		return clierror.New("SW_INGRESS_WITNESS_STRICT_FAILED", "witness incarnation_match is false")
	}
	if w.RevisionMatch != nil && !*w.RevisionMatch {
		return clierror.New("SW_INGRESS_WITNESS_STRICT_FAILED", "witness revision_match is false")
	}
	if w.FixtureMatch != nil && !*w.FixtureMatch {
		return clierror.New("SW_INGRESS_WITNESS_STRICT_FAILED", "witness fixture_match is false")
	}
	if w.ProbeStatus != nil && (*w.ProbeStatus < 200 || *w.ProbeStatus >= 300) {
		return clierror.New("SW_INGRESS_WITNESS_STRICT_FAILED", fmt.Sprintf("witness probe_status=%d is not 2xx", *w.ProbeStatus))
	}
	return nil
}

func renderIngressBind(w io.Writer, b ingressBinding) error {
	shared := "no"
	if b.SharedTarget || b.ConsumerCount > 1 {
		shared = fmt.Sprintf("yes (%d consumers)", b.ConsumerCount)
	}
	_, err := fmt.Fprintf(
		w,
		"Binding:     %s\nURL:         %s\nTarget:      %s/%s\nMode:        %s\nIncarnation: %s\nShared:      %s\nWitness:     sw ingress witness %s\nUnbind:      sw ingress unbind %s\n",
		b.BindingID,
		b.ListenURL,
		b.Machine,
		b.Service,
		b.Mode,
		b.displayIncarnation(),
		shared,
		b.BindingID,
		b.BindingID,
	)
	return err
}

func renderIngressBindingsTable(w io.Writer, rows []ingressBinding) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "No active ingress bindings.")
		return err
	}
	sorted := append([]ingressBinding(nil), rows...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].BindingID < sorted[j].BindingID
	})
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "BINDING\tCONSUMER\tTARGET\tMODE\tINCARNATION\tSHARED\tLISTEN URL\tSTATUS"); err != nil {
		return err
	}
	for _, b := range sorted {
		target := b.Machine + "/" + b.Service
		if b.TargetPort > 0 {
			target = fmt.Sprintf("%s(:%d)", target, b.TargetPort)
		}
		shared := "no"
		if b.SharedTarget || b.ConsumerCount > 1 {
			shared = fmt.Sprintf("yes(%d)", b.ConsumerCount)
		}
		status := cmpOr(b.Status, "active")
		if b.LastError != "" {
			status = fmt.Sprintf("%s (%s)", status, b.LastError)
		}
		if _, err := fmt.Fprintf(
			table,
			"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			b.BindingID,
			cmpOr(b.ConsumerScope, "-"),
			target,
			cmpOr(b.Mode, "-"),
			b.displayIncarnation(),
			shared,
			b.ListenURL,
			status,
		); err != nil {
			return err
		}
	}
	return table.Flush()
}

func formatBoolPtr(v *bool) string {
	if v == nil {
		return "unknown"
	}
	if *v {
		return "match"
	}
	return "MISMATCH"
}

func renderIngressWitness(w io.Writer, wit ingressWitness) error {
	shared := "no"
	if wit.SharedTarget || wit.ConsumerCount > 1 {
		shared = fmt.Sprintf("yes (%d consumers)", wit.ConsumerCount)
	}
	if _, err := fmt.Fprintf(
		w,
		"Status:            %s\nTarget:            %s\nIncarnation match: %s\nRevision match:    %s\nShared target:     %s\nFixture ref:       %s\nWiretap session:   %s\n",
		wit.EpistemicStatus,
		cmpOr(wit.TargetEndpoint, "-"),
		formatBoolPtr(wit.IncarnationMatch),
		formatBoolPtr(wit.RevisionMatch),
		shared,
		cmpOr(wit.FixtureRef, "-"),
		cmpOr(wit.WiretapSessionID, "-"),
	); err != nil {
		return err
	}
	if wit.RespondingFixtureRef != "" {
		if _, err := fmt.Fprintf(w, "Fixture observed:  %s\n", wit.RespondingFixtureRef); err != nil {
			return err
		}
	}
	if wit.FixtureMatch != nil {
		if _, err := fmt.Fprintf(w, "Fixture match:     %s\n", formatBoolPtr(wit.FixtureMatch)); err != nil {
			return err
		}
	}
	if len(wit.TapRecent) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(w, "Recent tap entries:"); err != nil {
		return err
	}
	for _, entry := range wit.TapRecent {
		if _, err := fmt.Fprintf(w, "  %s %s %s -> %d (%dms)\n", cmpOr(entry.At, "-"), cmpOr(entry.Method, "-"), cmpOr(entry.Path, "-"), entry.Status, entry.LatencyMS); err != nil {
			return err
		}
	}
	return nil
}
