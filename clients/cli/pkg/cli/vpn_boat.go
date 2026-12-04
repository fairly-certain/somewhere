package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var boatIDPattern = regexp.MustCompile(`^bx_[a-z0-9]{4,32}$`)

func readTTY(cmd *cobra.Command, prompt string, hidden bool) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("run this command in your own terminal: %w", err)
	}
	defer func() { _ = tty.Close() }()
	_, _ = fmt.Fprint(cmd.ErrOrStderr(), prompt)
	var value []byte
	if hidden {
		value, err = term.ReadPassword(int(tty.Fd()))
		_, _ = fmt.Fprintln(cmd.ErrOrStderr())
	} else {
		var line string
		line, err = bufio.NewReader(tty).ReadString('\n')
		value = []byte(line)
	}
	return strings.TrimSpace(string(value)), err
}

func (v *vpnOptions) submitBoatSecret(cmd *cobra.Command, capName string, args map[string]any, secret string) (string, error) {
	access, err := v.daemon.open(cmd)
	if err != nil {
		return "", err
	}
	key, err := newIntentKey()
	if err != nil {
		return "", err
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capName, key, false, args)
	if err != nil {
		return "", refusedAt(err)
	}
	answered := false
	settled, err := followWrite(cmd, access, op, authority, func(interaction *contract.Interaction) (map[string]any, error) {
		if answered {
			return nil, clierror.New("SW_VPN_BOAT_SECRET", "swd asked again for the Boat secret: "+interaction.Purpose)
		}
		answered = true
		return map[string]any{"code": secret}, nil
	})
	if err != nil {
		return "", err
	}
	var out struct {
		Output string `json:"output"`
	}
	return out.Output, settledResult(settled, &out)
}

func (v *vpnOptions) boatCommand() *cobra.Command {
	command := &cobra.Command{Use: "boat", Short: "Join Boat sandboxes to the tailnet so they reach work through the gateway", Args: cobra.NoArgs}
	sandbox := func(args []string) (string, error) {
		if !boatIDPattern.MatchString(args[0]) {
			return "", errors.New("give a Boat sandbox ID such as bx_example1")
		}
		return args[0], nil
	}
	sandboxArgs := func(id string) map[string]any {
		args := map[string]any{"sandbox": id}
		if v.target != "" && v.target != defaultGatewayTarget {
			args["target"] = v.target
		}
		if v.options != nil && v.options.configPath != "" {
			args["config_path"] = v.options.configPath
		}
		return args
	}
	skip := map[string]string{skipConfigAnnotation: "true"}

	oauth := &cobra.Command{Use: "oauth", Short: "Store the Tailscale OAuth client that creates enrolment keys and deletes Boat devices", Args: cobra.NoArgs, Annotations: skip, RunE: func(cmd *cobra.Command, _ []string) error {
		id, err := readTTY(cmd, "OAuth client ID: ", false)
		if err != nil {
			return err
		}
		secret, err := readTTY(cmd, "OAuth client secret: ", true)
		if err != nil {
			return err
		}
		out, err := v.submitBoatSecret(cmd, capability.VpnBoatOauthV1, map[string]any{"client_id": id}, secret)
		if err != nil {
			return printRefusal(cmd, v.options.format, err)
		}
		if out != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), out)
		}
		return err
	}}

	key := &cobra.Command{Use: "key", Short: "Store a reusable tag:forge-boat auth key, used only when no OAuth client is stored", Args: cobra.NoArgs, Annotations: skip, RunE: func(cmd *cobra.Command, _ []string) error {
		value, err := readTTY(cmd, "tag:forge-boat auth key: ", true)
		if err != nil {
			return err
		}
		out, err := v.submitBoatSecret(cmd, capability.VpnBoatKeyV1, map[string]any{}, value)
		if err != nil {
			return printRefusal(cmd, v.options.format, err)
		}
		if out != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), out)
		}
		return err
	}}

	enrol := &cobra.Command{Use: "enrol SANDBOX", Short: "Install Tailscale, the copied-identity check and the DNS guard, then join as tag:forge-boat", Args: cobra.ExactArgs(1), Annotations: skip, RunE: func(cmd *cobra.Command, args []string) error {
		id, err := sandbox(args)
		if err != nil {
			return err
		}
		result, err := submitSimpleOperation[struct {
			Output string `json:"output"`
		}](cmd, v.daemon, capability.VpnBoatEnrolV1, sandboxArgs(id))
		if err != nil {
			return printRefusal(cmd, v.options.format, err)
		}
		if result.Output != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Output)
		}
		return err
	}}

	status := &cobra.Command{Use: "status SANDBOX", Short: "Show a sandbox's tailnet identity and DNS guard", Args: cobra.ExactArgs(1), Annotations: skip, RunE: func(cmd *cobra.Command, args []string) error {
		id, err := sandbox(args)
		if err != nil {
			return err
		}
		result, err := submitSimpleOperation[struct {
			Output string `json:"output"`
		}](cmd, v.daemon, capability.VpnBoatStatusV1, sandboxArgs(id))
		if err != nil {
			return printRefusal(cmd, v.options.format, err)
		}
		if result.Output != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Output)
		}
		return err
	}}

	remove := &cobra.Command{Use: "remove SANDBOX", Short: "Log a sandbox out of the tailnet and delete its device; the DNS guard stays", Args: cobra.ExactArgs(1), Annotations: skip, RunE: func(cmd *cobra.Command, args []string) error {
		id, err := sandbox(args)
		if err != nil {
			return err
		}
		result, err := submitSimpleOperation[struct {
			Output string `json:"output"`
		}](cmd, v.daemon, capability.VpnBoatRemoveV1, sandboxArgs(id))
		if err != nil {
			return printRefusal(cmd, v.options.format, err)
		}
		if result.Output != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Output)
		}
		return err
	}}

	var dryRun bool
	prune := &cobra.Command{Use: "prune", Short: "Delete Boat devices that are expired, or offline with no matching sandbox", Args: cobra.NoArgs, Annotations: skip, RunE: func(cmd *cobra.Command, _ []string) error {
		req := map[string]any{}
		if dryRun {
			req["dry_run"] = true
		}
		result, err := submitSimpleOperation[struct {
			Output string `json:"output"`
		}](cmd, v.daemon, capability.VpnBoatPruneV1, req)
		if err != nil {
			return printRefusal(cmd, v.options.format, err)
		}
		if result.Output != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Output)
		}
		return err
	}}
	prune.Flags().BoolVar(&dryRun, "dry-run", false, "List the devices without deleting them")
	command.AddCommand(oauth, key, enrol, status, remove, prune)
	return command
}
