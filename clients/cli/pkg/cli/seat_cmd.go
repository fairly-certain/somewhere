package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/qrterm"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

// sw admin seat is Wave 6 zero-trust seat custody on this host's swd: who may view or drive
// this machine's seats, single-use pairing for a phone or laptop (a sw://pair URI and a
// terminal QR code, so an operator on SSH pairs without touching the remote GUI), and the
// one-command lockdown that ends every session and revokes every unattended lease.

const (
	seatListPath     = "/v1/devices/seat/list"
	seatGrantPath    = "/v1/devices/seat/grant"
	seatRevokePath   = "/v1/devices/seat/revoke"
	seatPairPath     = "/v1/devices/seat/pair"
	seatRedeemPath   = "/v1/devices/seat/redeem"
	seatLockdownPath = "/v1/devices/seat/lockdown"

	// seatAgentBinary is the Plugged-In agent arm-unattended runs.
	seatAgentBinary = "plugged-in-agent"
	// seatAgentAppPath is where the macOS app bundle installs the agent.
	seatAgentAppPath = "/Applications/Plugged-In Agent.app/Contents/MacOS/plugged-in-agent"
)

var (
	seatKeyIDPattern = regexp.MustCompile(`^p256:[0-9a-f]{64}$`)
	seatNamePattern  = regexp.MustCompile(`^(host|\*|machine:[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)?)$`)

	// seatCapPresets are the capability sets --caps names (sorted names match
	// SeatCapabilities in sw-client-core).
	seatCapPresets = map[string]map[string]bool{
		"view":        {"view": true, "input": false, "clipboard_read": false, "clipboard_write": false, "diagnostics_stress": false},
		"interactive": {"view": true, "input": true, "clipboard_read": false, "clipboard_write": false, "diagnostics_stress": false},
		"full":        {"view": true, "input": true, "clipboard_read": true, "clipboard_write": true, "diagnostics_stress": false},
	}
	seatPresences = []string{"unattended", "ask-authority", "ephemeral"}
	seatContexts  = []string{"personal", "org"}

	// seatAgentLookPath and seatAgentStat find the agent; tests replace them.
	seatAgentLookPath = exec.LookPath
	seatAgentStat     = os.Stat
)

// seatPolicyFlags are the grant shape grant and pair share.
type seatPolicyFlags struct {
	seat     string
	caps     string
	presence string
	context  string
	ttl      time.Duration
}

func (p *seatPolicyFlags) register(cmd *cobra.Command, defaultTTL time.Duration) {
	cmd.Flags().StringVar(&p.seat, "seat", "host", "Seat to grant: host, * (every seat), machine:<name> or machine:<provider>/<name>")
	cmd.Flags().StringVar(&p.caps, "caps", "interactive", "Capabilities: view, interactive (view+input) or full (adds both clipboard directions)")
	cmd.Flags().StringVar(&p.presence, "presence", "ask-authority", "Host presence: unattended (sliding lease, no host click), ask-authority (the host approves each session) or ephemeral (one session)")
	cmd.Flags().StringVar(&p.context, "seat-context", "personal", "Grant context: personal (90 d unattended window) or org (30 d, org policy may shorten)")
	cmd.Flags().DurationVar(&p.ttl, "ttl", defaultTTL, "How long the grant or pairing code lives (0: the daemon's default)")
}

// body validates the flags and returns the shared request fields.
func (p *seatPolicyFlags) body() (map[string]any, error) {
	seat := strings.TrimSpace(p.seat)
	if !seatNamePattern.MatchString(seat) {
		return nil, clierror.New("SW_SEAT_INVALID", fmt.Sprintf("--seat %q must be host, *, machine:<name> or machine:<provider>/<name>", p.seat))
	}
	preset := strings.ToLower(strings.TrimSpace(p.caps))
	caps, ok := seatCapPresets[preset]
	if !ok {
		return nil, clierror.New("SW_SEAT_INVALID", fmt.Sprintf("--caps %q must be view, interactive or full", p.caps))
	}
	presence := strings.ToLower(strings.TrimSpace(p.presence))
	if !slices.Contains(seatPresences, presence) {
		return nil, clierror.New("SW_SEAT_INVALID", fmt.Sprintf("--presence %q must be one of %s", p.presence, strings.Join(seatPresences, ", ")))
	}
	ctx := strings.ToLower(strings.TrimSpace(p.context))
	if !slices.Contains(seatContexts, ctx) {
		return nil, clierror.New("SW_SEAT_INVALID", fmt.Sprintf("--seat-context %q must be personal or org", p.context))
	}
	if p.ttl < 0 {
		return nil, clierror.New("SW_SEAT_INVALID", "--ttl must not be negative")
	}
	body := map[string]any{
		"seat":        seat,
		"caps":        caps,
		"caps_preset": preset,
		"presence":    presence,
		"context":     ctx,
	}
	if p.ttl > 0 {
		body["ttl_s"] = int64(p.ttl / time.Second)
	}
	return body, nil
}

// newSeatCommand is sw admin seat.
func newSeatCommand(options *globalOptions, daemon daemonPaths, run runner.Runner) *cobra.Command {
	if run == nil {
		run = runner.ExecRunner{}
	}
	cmd := &cobra.Command{
		Use:   "seat",
		Short: "Zero-trust seat custody: grants, single-use pairing, lockdown and unattended arming",
		Long: `Manages who may view or drive this host's seats. Every grant binds a hardware-anchored P-256
controller key (p256:<64-hex>) or a peer daemon to one seat with an explicit capability set and
presence mode; sharing a Tailscale login, account or LAN never authorises a seat on its own.`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(
		newSeatListCommand(options, daemon),
		newSeatGrantCommand(options, daemon),
		newSeatRevokeCommand(options, daemon),
		newSeatPairCommand(options, daemon),
		newSeatRedeemCommand(options, daemon),
		newSeatLockdownCommand(options, daemon),
		newSeatArmUnattendedCommand(options, run),
	)
	return cmd
}

var seatAnnotations = map[string]string{
	skipConfigAnnotation:     "true",
	optionalConfigAnnotation: "true",
}

// seatCall sends one seat custody request and decodes the answer.
func seatCall(cmd *cobra.Command, daemon daemonPaths, method, path string, body map[string]any) (map[string]any, error) {
	client := daemon.clientForCmd(cmd).withErrOut(cmd.ErrOrStderr())
	var raw []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		raw = encoded
	}
	answer := map[string]any{}
	if _, err := client.do(cmd.Context(), method, path, raw, &answer); err != nil {
		return nil, refusedAt(err)
	}
	return answer, nil
}

// writeSeatAnswer prints a structured answer for -o json|yaml|jsonl, else runs human.
func writeSeatAnswer(cmd *cobra.Command, options *globalOptions, answer map[string]any, human func(io.Writer) error) error {
	out := cmd.OutOrStdout()
	switch options.format {
	case output.JSON, output.YAML:
		return encodeOutput(out, options.format, answer)
	case output.JSONL:
		return encodeOutput(out, jsonForStream(options.format), answer)
	case output.Table, output.Quiet:
		return human(out)
	default:
		return human(out)
	}
}

func newSeatListCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:         "list",
		Short:       "List this host's seats, their grants and the lockdown state",
		Example:     "  sw admin seat list\n  sw admin seat list -o json",
		Args:        cobra.NoArgs,
		Annotations: seatAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			answer, err := seatCall(cmd, daemon, http.MethodGet, seatListPath, nil)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return writeSeatAnswer(cmd, options, answer, func(w io.Writer) error {
				return writeSeatList(w, answer, options.format == output.Quiet)
			})
		},
	}
}

func newSeatGrantCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		principal string
		kind      string
		policy    seatPolicyFlags
	)
	cmd := &cobra.Command{
		Use:   "grant",
		Short: "Grant a p256: controller or a peer daemon a seat",
		Long: `Binds a principal to one seat. A device principal is a controller key ID (p256:<64-hex>, the
SHA-256 of its SubjectPublicKeyInfo); a daemon principal is a peer daemon ID. An unattended grant
carries a sliding lease that every verified session renews and that lapses on its own.`,
		Example: `  sw admin seat grant --principal p256:1bec…49d9 --caps interactive --presence unattended
  sw admin seat grant --principal dmn_01JBQ8M7A4C6E8G0J274N6Q8UN --kind daemon --caps view -o json`,
		Args:        cobra.NoArgs,
		Annotations: seatAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			body, err := policy.body()
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			p := strings.TrimSpace(principal)
			k := strings.ToLower(strings.TrimSpace(kind))
			if k == "" {
				k = "daemon"
				if strings.HasPrefix(p, "p256:") {
					k = "device"
				}
			}
			switch {
			case p == "" || strings.ContainsAny(p, " \t\r\n"):
				err = clierror.New("SW_SEAT_INVALID", "--principal must name a p256: key ID or a daemon ID")
			case k != "device" && k != "daemon":
				err = clierror.New("SW_SEAT_INVALID", fmt.Sprintf("--kind %q must be device or daemon", kind))
			case k == "device" && !seatKeyIDPattern.MatchString(p):
				err = clierror.New("SW_SEAT_INVALID", "a device principal is p256: and 64 lowercase hex digits")
			}
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			body["principal"] = p
			body["kind"] = k
			answer, err := seatCall(cmd, daemon, http.MethodPost, seatGrantPath, body)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return writeSeatAnswer(cmd, options, answer, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "Granted %s (%s) seat %s: caps=%s presence=%s context=%s%s\n",
					p, k, body["seat"], body["caps_preset"], body["presence"], body["context"], grantIDSuffix(answer))
				return err
			})
		},
	}
	cmd.Flags().StringVar(&principal, "principal", "", "Controller key ID (p256:<64-hex>) or peer daemon ID")
	cmd.Flags().StringVar(&kind, "kind", "", "Principal kind: device or daemon (default: device for p256: IDs)")
	policy.register(cmd, 0)
	return cmd
}

func grantIDSuffix(answer map[string]any) string {
	if id := seatString(answer, "grant_id", "id"); id != "" {
		return " [" + id + "]"
	}
	if grant, ok := answer["grant"].(map[string]any); ok {
		if id := seatString(grant, "grant_id", "id"); id != "" {
			return " [" + id + "]"
		}
	}
	return ""
}

func newSeatRevokeCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:         "revoke <grant-id-or-principal>",
		Short:       "Revoke a seat grant by its ID, or every grant of a principal",
		Example:     "  sw admin seat revoke grant_01JBQ8M7\n  sw admin seat revoke p256:1bec…49d9 -o json",
		Args:        cobra.ExactArgs(1),
		Annotations: seatAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			target := strings.TrimSpace(args[0])
			if target == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_SEAT_INVALID", "name a grant ID or a principal"))
			}
			body := map[string]any{"grant_id": target}
			if strings.HasPrefix(target, "p256:") || strings.HasPrefix(target, "dmn_") {
				body = map[string]any{"principal": target}
			}
			answer, err := seatCall(cmd, daemon, http.MethodPost, seatRevokePath, body)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return writeSeatAnswer(cmd, options, answer, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "Revoked %s\n", target)
				return err
			})
		},
	}
}

// seatPairURI is a parsed sw://pair URI.
type seatPairURI struct {
	Daemon string   `json:"daemon"`
	Token  string   `json:"-"`
	TLSPin string   `json:"tls_pin,omitempty"`
	Addrs  []string `json:"addrs,omitempty"`
	Iroh   string   `json:"iroh,omitempty"`
	Relays []string `json:"relays,omitempty"`
}

// parseSeatPairURI parses sw://pair?daemon=…&token=…&tls_pin=…&addrs=…&iroh=…&relays=….
func parseSeatPairURI(raw string) (seatPairURI, error) {
	var uri seatPairURI
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "sw") || !strings.EqualFold(u.Host, "pair") {
		return uri, clierror.New("SW_SEAT_PAIR_URI", "a pairing URI starts with sw://pair?")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return uri, clierror.New("SW_SEAT_PAIR_URI", "the pairing URI's query does not parse").WithCause(err)
	}
	csv := func(v string) []string {
		var out []string
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	uri = seatPairURI{
		Daemon: q.Get("daemon"),
		Token:  q.Get("token"),
		TLSPin: strings.ToLower(q.Get("tls_pin")),
		Addrs:  csv(q.Get("addrs")),
		Iroh:   q.Get("iroh"),
		Relays: csv(q.Get("relays")),
	}
	if uri.Daemon == "" || uri.Token == "" {
		return uri, clierror.New("SW_SEAT_PAIR_URI", "the pairing URI needs daemon and token")
	}
	return uri, nil
}

func newSeatPairCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		policy   seatPolicyFlags
		noQR     bool
		qrInvert bool
	)
	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Mint a single-use sw://pair URI and show it as a terminal QR code",
		Long: `Asks swd for a single-use pairing code for one seat and prints its sw://pair URI, the daemon,
routes, TLS pin and expiry, and a UTF-8 half-block QR code. Over SSH from a phone or laptop, scan
the code (or paste the URI) in the Somewhere app: it pins this host's TLS key, signs the redemption
with its own P-256 key, and receives the grant. Nothing is clicked on the host.`,
		Example: `  sw admin seat pair
  sw admin seat pair --caps view --presence ephemeral --ttl 5m
  sw admin seat pair --qr-invert     # light terminal background
  sw admin seat pair -o json`,
		Args:        cobra.NoArgs,
		Annotations: seatAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			body, err := policy.body()
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			answer, err := seatCall(cmd, daemon, http.MethodPost, seatPairPath, body)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			rawURI := seatString(answer, "pair_uri", "uri")
			uri, err := parseSeatPairURI(rawURI)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return writeSeatAnswer(cmd, options, answer, func(w io.Writer) error {
				if options.format == output.Quiet {
					_, err := fmt.Fprintln(w, rawURI)
					return err
				}
				return writeSeatPair(w, rawURI, uri, answer, body, !noQR, qrInvert, time.Now())
			})
		},
	}
	policy.register(cmd, 10*time.Minute)
	cmd.Flags().BoolVar(&noQR, "no-qr", false, "Print the URI and details without the QR code")
	cmd.Flags().BoolVar(&qrInvert, "qr-invert", false, "Draw dark modules as blocks (for a light terminal background)")
	return cmd
}

func seatString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func seatShortHex(s string) string {
	if len(s) > 16 {
		return s[:8] + "…" + s[len(s)-8:]
	}
	return s
}

func writeSeatPair(w io.Writer, rawURI string, uri seatPairURI, answer, req map[string]any, showQR, invert bool, now time.Time) error {
	var sb strings.Builder
	expiry := "single use"
	if exp, ok := answer["expires_at_unix_s"].(float64); ok && exp > 0 {
		at := time.Unix(int64(exp), 0).UTC()
		expiry = fmt.Sprintf("single use, expires %s (in %s)", at.Format("2006-01-02 15:04:05 UTC"), at.Sub(now).Round(time.Second))
	}
	fmt.Fprintf(&sb, "Pairing URI (%s):\n  %s\n\n", expiry, rawURI)
	fmt.Fprintf(&sb, "Daemon:   %s\n", uri.Daemon)
	fmt.Fprintf(&sb, "Seat:     %v  caps=%v presence=%v context=%v\n", req["seat"], req["caps_preset"], req["presence"], req["context"])
	if len(uri.Addrs) > 0 {
		fmt.Fprintf(&sb, "Direct:   %s\n", strings.Join(uri.Addrs, ", "))
	}
	if uri.TLSPin != "" {
		fmt.Fprintf(&sb, "TLS pin:  sha256 %s\n", seatShortHex(uri.TLSPin))
	}
	if uri.Iroh != "" {
		fmt.Fprintf(&sb, "iroh:     %s\n", seatShortHex(uri.Iroh))
	}
	if len(uri.Relays) > 0 {
		fmt.Fprintf(&sb, "Relays:   %s\n", strings.Join(uri.Relays, ", "))
	}
	if showQR {
		code, err := qrterm.Encode(rawURI, qrterm.Medium)
		if err != nil {
			code, err = qrterm.Encode(rawURI, qrterm.Low)
		}
		if err == nil {
			sb.WriteString("\n")
			sb.WriteString(code.HalfBlocks(2, invert))
		}
	}
	sb.WriteString("\nScan the code or paste the URI in the Somewhere app. It works once.\n")
	_, err := io.WriteString(w, sb.String())
	return err
}

func newSeatLockdownCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var clearLockdown bool
	cmd := &cobra.Command{
		Use:   "lockdown",
		Short: "End every seat session and revoke every unattended lease now (--clear to lift)",
		Long: `Emergency seat lockdown: swd tears down every live seat and screen session, revokes every
unattended lease, and refuses new seat sessions until the lockdown is cleared here or a controller
is re-enrolled.`,
		Example:     "  sw admin seat lockdown\n  sw admin seat lockdown --clear",
		Args:        cobra.NoArgs,
		Annotations: seatAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			answer, err := seatCall(cmd, daemon, http.MethodPost, seatLockdownPath, map[string]any{"locked": !clearLockdown})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return writeSeatAnswer(cmd, options, answer, func(w io.Writer) error {
				if clearLockdown {
					_, err := fmt.Fprintln(w, "Seat lockdown cleared")
					return err
				}
				_, err := fmt.Fprintf(w, "Seats locked down: %v sessions closed, %v unattended leases revoked\n",
					seatCount(answer["sessions_closed"]), seatCount(answer["leases_revoked"]))
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&clearLockdown, "clear", false, "Lift the lockdown")
	return cmd
}

func seatCount(v any) string {
	if n, ok := v.(float64); ok {
		return fmt.Sprintf("%d", int64(n))
	}
	return "?"
}

// findSeatAgent returns the plugged-in-agent path: explicit, PATH, then the macOS app bundle.
func findSeatAgent(explicit string) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		return p, nil
	}
	if p, err := seatAgentLookPath(seatAgentBinary); err == nil {
		return p, nil
	}
	if info, err := seatAgentStat(seatAgentAppPath); err == nil && !info.IsDir() {
		return seatAgentAppPath, nil
	}
	return "", clierror.New("SW_SEAT_AGENT_NOT_FOUND",
		"plugged-in-agent is not on PATH or at "+seatAgentAppPath+"; install Plugged-In Agent or pass --agent")
}

func newSeatArmUnattendedCommand(options *globalOptions, run runner.Runner) *cobra.Command {
	var agent string
	cmd := &cobra.Command{
		Use:   "arm-unattended",
		Short: "Pre-authorise screen capture for unattended sessions (run once while seated)",
		Long: `Runs plugged-in-agent --arm-unattended so the OS screen-capture portal or display-capture consent
is granted while someone is at the machine. Later unattended sessions then start with no host click.`,
		Example:     "  sw admin seat arm-unattended\n  sw admin seat arm-unattended --agent ~/bin/plugged-in-agent",
		Args:        cobra.NoArgs,
		Annotations: seatAnnotations,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := findSeatAgent(agent)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			structured := options.format == output.JSON || options.format == output.YAML || options.format == output.JSONL
			command := runner.Command{Name: path, Args: []string{"--arm-unattended"}, Interactive: true}
			if !structured {
				command.Stdin = cmd.InOrStdin()
				command.Stdout = cmd.OutOrStdout()
				command.Stderr = cmd.ErrOrStderr()
			}
			result, runErr := run.Run(cmd.Context(), command)
			if runErr != nil {
				return printRefusal(cmd, options.format, clierror.New("SW_SEAT_ARM_FAILED", "plugged-in-agent --arm-unattended failed").WithCause(runErr))
			}
			report := map[string]any{"agent": path, "armed": result.ExitCode == 0, "exit_code": result.ExitCode}
			return writeSeatAnswer(cmd, options, report, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "Unattended capture armed via %s\n", path)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&agent, "agent", "", "Path to plugged-in-agent (default: PATH, then the macOS app bundle)")
	return cmd
}

// writeSeatList prints the lockdown state, then one line per grant of each seat.
func writeSeatList(w io.Writer, answer map[string]any, quiet bool) error {
	var sb strings.Builder
	if !quiet {
		locked, _ := answer["locked_down"].(bool)
		if l, ok := answer["locked"].(bool); ok {
			locked = locked || l
		}
		fmt.Fprintf(&sb, "Lockdown: %s\n", yesNo(locked))
	}
	type row struct{ seat, id, principal, kind, caps, presence, state, expires string }
	var rows []row
	addGrant := func(seat string, g map[string]any) {
		caps := seatString(g, "caps_preset")
		c, ok := g["capabilities"].(map[string]any)
		if !ok {
			c, ok = g["caps"].(map[string]any)
		}
		if ok && caps == "" {
			var names []string
			for name, on := range c {
				if b, _ := on.(bool); b {
					names = append(names, name)
				}
			}
			sort.Strings(names)
			caps = strings.Join(names, ",")
		}
		expires := "-"
		for _, k := range []string{"lease_expires_at_unix_s", "expires_at_unix_s"} {
			if v, ok := g[k].(float64); ok && v > 0 {
				expires = time.Unix(int64(v), 0).UTC().Format("2006-01-02 15:04Z")
				break
			}
		}
		if s := seatString(g, "target_seat", "seat"); s != "" {
			seat = s
		}
		rows = append(rows, row{seat, orDash(seatString(g, "grant_id", "id")), orDash(seatString(g, "principal_id", "principal")),
			orDash(seatString(g, "principal_kind", "kind")), orDash(caps), orDash(seatPresenceLabel(seatString(g, "presence"))),
			orDash(seatGrantState(g)), expires})
	}
	grantsOf := func(v any) []map[string]any {
		list, _ := v.([]any)
		out := make([]map[string]any, 0, len(list))
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	for _, s := range grantsOf(answer["seats"]) {
		name := orDash(seatString(s, "seat", "name", "id"))
		grants := grantsOf(s["grants"])
		if len(grants) == 0 && !quiet {
			rows = append(rows, row{name, "-", "-", "-", "-", "-", "no grants", "-"})
		}
		for _, g := range grants {
			addGrant(name, g)
		}
	}
	for _, g := range grantsOf(answer["grants"]) {
		addGrant("-", g)
	}
	if quiet {
		for _, r := range rows {
			fmt.Fprintf(&sb, "%s\t%s\t%s\n", r.seat, r.id, r.principal)
		}
	} else {
		fmt.Fprintf(&sb, "%-14s %-14s %-24s %-7s %-12s %-14s %-10s %s\n", "SEAT", "GRANT", "PRINCIPAL", "KIND", "CAPS", "PRESENCE", "STATE", "EXPIRES")
		for _, r := range rows {
			fmt.Fprintf(&sb, "%-14s %-14s %-24s %-7s %-12s %-14s %-10s %s\n", r.seat, r.id, seatShortHex(r.principal), r.kind, r.caps, r.presence, r.state, r.expires)
		}
	}
	_, err := io.WriteString(w, sb.String())
	return err
}

// seatPresenceLabel shows the daemon's presence names as the CLI spells them.
func seatPresenceLabel(p string) string {
	switch p {
	case "standing_unattended":
		return "unattended"
	case "ask_authority":
		return "ask-authority"
	}
	return p
}

// seatGrantState is a grant's state: the daemon's own, else revoked, active or lapsed.
func seatGrantState(g map[string]any) string {
	if s := seatString(g, "state"); s != "" {
		return s
	}
	if v, ok := g["revoked_at_unix_s"].(float64); ok && v > 0 {
		return "revoked"
	}
	if active, ok := g["active"].(bool); ok {
		if active {
			return "active"
		}
		return "lapsed"
	}
	return ""
}
