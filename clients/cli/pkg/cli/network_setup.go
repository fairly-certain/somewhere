package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// Decode only swd's setup projection. The enclosing host status can contain a
// transient login URL. Neither it nor the enrollment payload belongs in a report.
type networkSetup struct {
	Version     int                `json:"version" yaml:"version"`
	LocalNodeID string             `json:"local_node_id" yaml:"local_node_id"`
	State       string             `json:"state" yaml:"state"`
	Message     string             `json:"message" yaml:"message"`
	Candidates  []networkCandidate `json:"candidates" yaml:"candidates"`
}

type networkCandidate struct {
	NodeID     string                `json:"node_id" yaml:"node_id"`
	DNSName    string                `json:"dns_name" yaml:"dns_name"`
	Online     bool                  `json:"online" yaml:"online"`
	State      string                `json:"state" yaml:"state"`
	Message    string                `json:"message" yaml:"message"`
	VerifiedAt string                `json:"verified_at,omitempty" yaml:"verified_at,omitempty"`
	Daemon     string                `json:"daemon,omitempty" yaml:"daemon,omitempty"`
	Enroll     *networkEnrollment    `json:"enroll,omitempty" yaml:"-"`
	Catalogue  *networkEnrollment    `json:"catalogue_enroll,omitempty" yaml:"-"`
	Request    *networkAccessRequest `json:"access_request,omitempty" yaml:"-"`
}

type networkEnrollment struct {
	Key       string         `json:"key"`
	Arguments map[string]any `json:"arguments"`
}

type networkAccessRequest struct {
	Kind              string `json:"kind"`
	ReviewOnly        bool   `json:"review_only"`
	SourceNodeID      string `json:"source_node_id"`
	DestinationNodeID string `json:"destination_node_id"`
	Grant             struct {
		Source      []string `json:"src"`
		Destination []string `json:"dst"`
		IP          []string `json:"ip"`
	} `json:"grant"`
}

const networkTrustNotice = "Either role lets the other device request private previews and tunnels, subject to service checks."

func newNetworkCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	group := &cobra.Command{
		Use: "network", Short: "Connect devices and check network paths", GroupID: groupExtensions,
	}
	var peer string
	var status, request, catalogue bool
	setup := &cobra.Command{
		Use: "setup", Short: "Connect another Somewhere device over Tailscale",
		Long: `Trust a device as a source of fleet information. On the other device, use
--allow-catalogue to approve this viewer. ` + networkTrustNotice + `
This does not grant screen access or change Tailscale policy. Non-interactive
and structured output show status only. Use --request-access with --peer to
export a JSON request for an administrator to review.`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := runNetworkSetup(cmd, options, daemon, peer, status, request, catalogue); err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return nil
		},
	}
	setup.Flags().StringVar(&peer, "peer", "", "Select a device by full Tailscale DNS name or node ID")
	setup.Flags().BoolVar(&status, "status", false, "Show connection status without prompting")
	setup.Flags().BoolVar(&request, "request-access", false, "Export a proposed grant for the selected peer as JSON without applying it")
	setup.Flags().BoolVar(&catalogue, "allow-catalogue", false, "Allow the selected device to read fleet information from this machine instead")
	setup.MarkFlagsMutuallyExclusive("request-access", "status", "allow-catalogue")
	group.AddCommand(setup)
	return group
}

func readNetworkSetup(ctx context.Context, client daemonClient) (networkSetup, error) {
	var host struct {
		Setup networkSetup `json:"network_setup"`
	}
	if _, err := client.do(ctx, http.MethodGet, "/v1/host/tailscale/status", nil, &host); err != nil {
		return networkSetup{}, refusedAt(err)
	}
	if host.Setup.Version != 1 {
		return networkSetup{}, clierror.New("SW_NETWORK_SETUP_UNAVAILABLE", "This daemon does not support device setup.").
			WithHint("Update swd or inspect existing connections with sw daemon peers.")
	}
	return host.Setup, nil
}

func (s networkSetup) selectPeer(name string) (networkCandidate, error) {
	var found networkCandidate
	for _, c := range s.Candidates {
		sameDNS := c.DNSName != "" && strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(c.DNSName, "."))
		if c.NodeID == "" || (name != c.NodeID && !sameDNS) {
			continue
		}
		if found.NodeID != "" {
			return networkCandidate{}, clierror.New("SW_NETWORK_PEER_AMBIGUOUS", "More than one device matches. Select a unique node ID.")
		}
		found = c
	}
	if found.NodeID == "" {
		return networkCandidate{}, clierror.New("SW_NETWORK_PEER_UNKNOWN", "The selected device is unavailable on this tailnet.").
			WithHint("Run sw network setup --status to check the available devices.")
	}
	return found, nil
}

func (c networkCandidate) canEnroll(local, role string) bool {
	if c.State != "available" || !c.Online || c.Enroll == nil || !intentKeyPattern.MatchString(c.Enroll.Key) {
		return false
	}
	args := c.Enroll.Arguments
	roles, _ := args["roles"].([]any)
	selection, _ := args["selection"].(map[string]any)
	return len(args) == 4 && len(selection) == 2 && local != "" && c.NodeID != "" && c.NodeID != local && c.DNSName != "" &&
		args["peer"] == c.DNSName && args["identity"] == "new" && len(roles) == 1 && roles[0] == role &&
		selection["local_node_id"] == local && selection["node_id"] == c.NodeID
}

func runNetworkSetup(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, peer string, status, request, catalogue bool) error {
	if request && strings.TrimSpace(peer) == "" {
		return clierror.New("SW_ARGUMENTS_INVALID", "Select the device with --peer to request access.")
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return err
	}
	s, err := readNetworkSetup(cmd.Context(), access.client)
	if err != nil {
		return err
	}
	if peer != "" {
		c, err := s.selectPeer(peer)
		if err != nil {
			return err
		}
		if request {
			r := c.Request
			if r == nil || !r.ReviewOnly || r.Kind != "tailscale_peer" || s.LocalNodeID == "" ||
				r.SourceNodeID != s.LocalNodeID || r.DestinationNodeID != c.NodeID ||
				len(r.Grant.Source) == 0 || len(r.Grant.Destination) == 0 || len(r.Grant.IP) != 1 {
				return clierror.New("SW_NETWORK_REQUEST_UNAVAILABLE", "No access request is available for this device.")
			}
			return encodeOutput(cmd.OutOrStdout(), output.JSON, r)
		}
		s.Candidates = []networkCandidate{c}
	}
	if options.format != output.Table {
		if options.format == output.Quiet {
			return nil
		}
		for i := range s.Candidates {
			s.Candidates[i].Enroll = nil
			s.Candidates[i].Catalogue = nil
			s.Candidates[i].Request = nil
		}
		return encodeOutput(cmd.OutOrStdout(), jsonForStream(options.format), s)
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintln(out, s.Message)
	if s.State == "sign_in" {
		_, _ = fmt.Fprintln(out, "Sign in with sw host tailscale-reauth --open, then run sw network setup again.")
	}
	role := "authority"
	if catalogue {
		role = "catalogue"
	}
	var choices []networkCandidate
	for _, c := range s.Candidates {
		if catalogue {
			c.Enroll = c.Catalogue
		}
		marker := "  "
		if s.State == "ready" && c.canEnroll(s.LocalNodeID, role) {
			choices = append(choices, c)
			marker = fmt.Sprintf("%d.", len(choices))
		}
		_, _ = fmt.Fprintf(out, "  %s %s (%s)  %s\n", marker, c.DNSName, c.NodeID, c.Message)

		if c.Request != nil && peer != "" {
			_, _ = fmt.Fprintf(out, "     For administrator review: sw network setup --peer %s --request-access\n", c.NodeID)
		}
	}
	if status || len(choices) == 0 || isNonInteractiveCmd(cmd) {
		return nil
	}
	selected, err := chooseNetworkPeer(cmd, choices, catalogue)
	if err != nil || selected == nil {
		return err
	}
	return connectNetworkPeer(cmd, access, s.LocalNodeID, role, *selected)
}

func chooseNetworkPeer(cmd *cobra.Command, choices []networkCandidate, catalogue bool) (*networkCandidate, error) {
	tty, ok := openTerminal()
	if !ok {
		return nil, nil
	}
	defer func() { _ = tty.Close() }()
	prompt := "Choose a device number to trust as a source of fleet information, or press Enter to cancel: "
	if len(choices) == 1 {
		prompt = fmt.Sprintf("Trust %s as a source of fleet information? [y/N] ", choices[0].DNSName)
	}
	if catalogue {
		prompt = "Choose a device number to allow access to local fleet information, or press Enter to cancel: "
		if len(choices) == 1 {
			prompt = fmt.Sprintf("Allow %s to read fleet information from this machine? [y/N] ", choices[0].DNSName)
		}
	}
	_, _ = fmt.Fprintln(cmd.ErrOrStderr(), networkTrustNotice)
	_, _ = fmt.Fprint(cmd.ErrOrStderr(), prompt)
	line, err := readTerminalLineContext(cmd.Context(), tty, bufio.NewReader(tty))
	if err != nil {
		return nil, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	switch {
	case answer == "" || answer == "n" || answer == "no":
		return nil, nil
	case len(choices) == 1 && (answer == "y" || answer == "yes"):
		return &choices[0], nil
	}
	n, err := strconv.Atoi(answer)
	if err != nil || n < 1 || n > len(choices) {
		return nil, clierror.New("SW_ARGUMENTS_INVALID", "Unknown device selection. No changes were made.")
	}
	return &choices[n-1], nil
}

func connectNetworkPeer(cmd *cobra.Command, access daemonAccess, local, role string, c networkCandidate) error {
	ctx := cmd.Context()
	// Device names can move while the prompt is open. Refresh the server-issued
	// attempt key only if the two pinned identities and approved role still match.
	current, err := readNetworkSetup(ctx, access.client)
	if err != nil {
		return err
	}
	selected, err := current.selectPeer(c.NodeID)
	if role == "catalogue" {
		selected.Enroll = selected.Catalogue
	}
	if err != nil || current.State != "ready" || current.LocalNodeID != local || !selected.canEnroll(local, role) ||
		!intentArgumentsMatch(&c.Enroll.Arguments, selected.Enroll.Arguments) {
		return clierror.New("SW_NETWORK_SELECTION_CHANGED", "The selected device or account changed. Run sw network setup again.")
	}
	op, _, authority, err := access.submitRoot(ctx, capabilityEnroll, selected.Enroll.Key, true, selected.Enroll.Arguments)
	if err != nil {
		return err
	}
	if !terminal(op.State) {
		review := fmt.Sprintf("This computer will trust %s for fleet information until you revoke access.", selected.DNSName)
		if role == "catalogue" {
			review = fmt.Sprintf("%s will be able to read this computer's fleet information until you revoke access.", selected.DNSName)
		}
		op, err = followWithTwoStageInterrupt(ctx, cmd, access.client, op.ID, authority, nil,
			func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
				// The follower also surfaces child asks. Only the exact enrollment
				// submitted above may be approved under this device's review.
				if interaction != nil || waiting.ID != op.ID || waiting.Capability != capabilityEnroll ||
					(waiting.Arguments != nil && !intentArgumentsMatch(waiting.Arguments, selected.Enroll.Arguments)) {
					return clierror.New("SW_NETWORK_INTERACTION_UNEXPECTED", "Expected approval for the selected device.").WithOperation(waiting.ID)
				}
				return askInTerminalWithReview(cmd, access.client, waiting, attempt, review)
			})
		if err != nil {
			return networkSetupError(selected.DNSName, refusedAt(err))
		}
	}
	var result struct {
		Peer contract.Peer `json:"peer"`
	}
	if err := settledResult(op, &result); err != nil {
		return networkSetupError(selected.DNSName, err)
	}
	fresh, err := readNetworkSetup(ctx, access.client)
	if err != nil {
		return err
	}
	peer, err := fresh.selectPeer(c.NodeID)
	if err != nil || fresh.State != "ready" || local != fresh.LocalNodeID || peer.NodeID != c.NodeID ||
		peer.Daemon == "" || peer.Daemon != result.Peer.Daemon || (peer.State != "connected" && peer.State != "enrolled") {
		return clierror.New("SW_NETWORK_VERIFICATION_PENDING", "Enrollment completed but the connection could not be verified.").
			WithHint("Check the signed-in account and run sw network setup --status.")
	}
	if role == "authority" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "To approve this viewer on the other device, run sw network setup --allow-catalogue --peer %s there if needed.\n", local)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s  %s\n", peer.DNSName, peer.Message)
	return err
}

// Keep the refusal code and operation for diagnostics. The CLI prints a
// differing cause verbatim, so don't append the internal refusal to the review.
func networkSetupError(device string, err error) error {
	var failure *clierror.Error
	if !errors.As(err, &failure) {
		return err
	}
	out := *failure
	switch out.Code {
	case "SW_DECISION_REJECTED":
		out.Message = fmt.Sprintf("Connection to %s declined.", device)
		out.Hint = ""
	case "SW_PEER_HELLO", "SW_PEER_HELLO_TIMEOUT":
		out.Message = fmt.Sprintf("Could not confirm the connection to %s.", device)
		out.Hint = "Check that Somewhere is running on the other computer and both devices are connected to Tailscale. Then retry sw network setup."
	default:
		return err
	}
	out.Cause = nil
	return &out
}

// A missing setup projection on older daemons should never affect normal Doctor
// readiness. Only suggest onboarding when there are no existing connections.
func doctorNetworkSetup(ctx context.Context, client daemonClient) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	s, err := readNetworkSetup(ctx, client)
	if err != nil {
		return ""
	}
	if s.State == "sign_in" {
		return "Sign in to Tailscale to connect another device with sw network setup."
	}
	if s.State != "ready" {
		return ""
	}
	var offer string
	for _, c := range s.Candidates {
		if c.Daemon != "" || c.State == "connected" || c.State == "enrolled" {
			return ""
		}
		if c.canEnroll(s.LocalNodeID, "authority") {
			offer = "Connect another device over Tailscale with sw network setup."
		}
	}
	return offer
}
