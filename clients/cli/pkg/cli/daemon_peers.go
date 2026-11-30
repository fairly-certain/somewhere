package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// forge daemon enroll, peers and revoke act on forged's enrollment table (daemon/federation):
// an enrollment and a revocation are the person's writes, submitted and followed as any root
// Intent is, and peers prints the peers View with this daemon's own state first.

// newDaemonEnrollCommand is forge daemon enroll.
func newDaemonEnrollCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		peer, name string
		roles      []string
		fresh      bool
	)
	command := &cobra.Command{
		Use:   "enroll --role authority|catalogue [--peer TAILNET-NAME]",
		Short: "Bind this daemon, or the daemon at a tailnet name, to its Tailscale identity with the roles you approve",
		Long: `Submits kernel.daemon.enroll.v1 to swd and follows it until it settles. Without --peer it enrolls this
daemon itself: its ID and epoch are bound to its own tailnet node's identity. With --peer it enrolls the daemon
that answers at that tailnet name: swd asks it for its ID and epoch and binds them to the identity of the
node that answered, which Tailscale's LocalAPI reports; nothing the peer sends is trusted for it. A daemon ID
another identity holds is quarantined, never merged. The daemon's tailnet node must have joined first:
sw readiness daemon shows the step.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			arguments := map[string]any{"roles": roles}
			if peer != "" {
				arguments["peer"] = peer
			}
			if name != "" {
				arguments["display_name"] = name
			}
			if fresh {
				arguments["identity"] = "new"
			}
			return submitPeerWrite(cmd, options, daemon, capabilityEnroll, "enroll", arguments)
		},
	}
	command.Flags().StringVar(&peer, "peer", "", "The peer daemon's tailnet name, such as sw-maybe; empty enrolls this daemon")
	command.Flags().StringArrayVar(&roles, "role", nil, "A role to approve: authority, catalogue; repeat for both")
	command.Flags().StringVar(&name, "name", "", "A display name, a mutable attribute")
	command.Flags().BoolVar(&fresh, "new-identity", false, "Enroll only if the ID presented is held by nobody, as after giving a cloned machine a new ID")
	_ = command.MarkFlagRequired("role")
	return command
}

// newDaemonRevokeCommand is forge daemon revoke.
func newDaemonRevokeCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <daemon-id>",
		Short: "Revoke an enrolled daemon: its sessions are refused and its rows leave the fleet Views",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return submitPeerWrite(cmd, options, daemon, capabilityRevoke, "revoke", map[string]any{"daemon": args[0]})
		},
	}
}

// submitPeerWrite submits an enrollment or a revocation and follows it, asking in the
// terminal when the Decision asks, then prints the peer's row.
func submitPeerWrite(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, capability, verb string, arguments map[string]any) error {
	key, err := newIntentKey()
	if err != nil {
		return err
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return err
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capability, key, false, arguments)
	if err != nil {
		return err
	}
	settled, err := followWrite(cmd, access, op, authority, func(*contract.Interaction) (map[string]any, error) {
		return nil, errors.New(capability + " asks for nothing but a Decision")
	})
	if err != nil {
		return refusedAt(err)
	}
	if structured(options.format) {
		if err := output.Encode(cmd.OutOrStdout(), options.format, settled); err != nil {
			return err
		}
	}
	var result struct {
		Peer contract.Peer `json:"peer"`
	}
	if err := settledResult(settled, &result); err != nil {
		return err
	}
	if structured(options.format) {
		return nil
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s %s: %s\n", pastTense(verb), result.Peer.Daemon, describePeer(result.Peer))
	return err
}

// pastTense is verb as the line after a settled enroll or revoke starts: Enrolled, Revoked.
func pastTense(verb string) string {
	done := verb + "ed"
	if strings.HasSuffix(verb, "e") {
		done = verb + "d"
	}
	return strings.ToUpper(done[:1]) + done[1:]
}

// newDaemonPeersCommand is forge daemon peers.
func newDaemonPeersCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "peers",
		Short: "List the daemons this daemon has enrolled, with their Tailscale identities and roles",
		Long: `Reads the peers View from swd: one row per enrolled daemon with its Tailscale node, login, roles and
when it was enrolled or revoked, and each quarantined claim apart. The first line is this daemon: its ID and
whether it has enrolled itself.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			self, err := access.client.authority(cmd.Context())
			if err != nil {
				return refusedAt(err)
			}
			raw, peers, err := readPeers(cmd.Context(), access.client)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if structured(options.format) || options.format == output.JSONL {
				return encodeRaw(cmd.OutOrStdout(), options.format, raw)
			}
			return writePeers(cmd.OutOrStdout(), self, peers)
		},
	}
}

// readPeers reads the whole peers View.
func readPeers(ctx context.Context, client daemonClient) (json.RawMessage, []contract.Peer, error) {
	query := url.Values{"rows": {"1000"}, "bytes": {"1048576"}}
	var raw json.RawMessage
	if _, err := client.do(ctx, http.MethodGet, "/v1/views/"+viewPeers+"?"+query.Encode(), nil, &raw); err != nil {
		return nil, nil, err
	}
	var view struct {
		Rows []contract.Peer `json:"rows"`
	}
	if err := json.Unmarshal(raw, &view); err != nil {
		return nil, nil, err
	}
	return raw, view.Rows, nil
}

// writePeers prints this daemon's state, then one line per row.
func writePeers(out io.Writer, self string, peers []contract.Peer) error {
	state := "not enrolled: run sw daemon enroll --role authority --role catalogue once its tailnet node has joined"
	for _, p := range peers {
		if p.Daemon == self && p.Self != nil && *p.Self && p.Quarantined == nil {
			state = "enrolled, " + describePeer(p)
		}
	}
	if _, err := fmt.Fprintf(out, "This daemon: %s, %s\n", self, state); err != nil {
		return err
	}
	if len(peers) == 0 {
		_, err := fmt.Fprintln(out, "No daemon is enrolled here.")
		return err
	}
	table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "DAEMON\tNAME\tNODE\tLOGIN\tROLES\tSTATE")
	for _, p := range peers {
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Daemon, orDash(deref(p.DisplayName)), p.Node, orDash(deref(p.Login)), orDash(joinRoles(p.Roles)), peerState(p))
	}
	return table.Flush()
}

func describePeer(p contract.Peer) string {
	if p.Quarantined != nil {
		return "quarantined: " + p.Quarantined.Presented + " claimed it, held by " + p.Quarantined.HeldBy
	}
	return fmt.Sprintf("epoch %d, tailscale:%s, %s", p.Epoch, p.Node, peerState(p))
}

func peerState(p contract.Peer) string {
	switch {
	case p.Quarantined != nil:
		return "quarantined since " + p.Quarantined.Since.Format(time.RFC3339)
	case p.RevokedAt != nil:
		return "revoked " + p.RevokedAt.Format(time.RFC3339)
	case p.Self != nil && *p.Self:
		return "this daemon, enrolled " + p.EnrolledAt.Format(time.RFC3339)
	}
	return "enrolled " + p.EnrolledAt.Format(time.RFC3339)
}

func joinRoles(roles []contract.PeerRoles) string {
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = string(r)
	}
	return strings.Join(names, ",")
}
