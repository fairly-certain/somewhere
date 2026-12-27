package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

const remoteAutoChannelLabel = "auto (resolved on peer)"

var allowedResetChannelSet = []string{updater.ChannelStable, updater.ChannelBeta, updater.ChannelCanary}

type devResetResult struct {
	Peer           string `json:"peer,omitempty" yaml:"peer,omitempty"`
	SSHTarget      string `json:"ssh_target,omitempty" yaml:"ssh_target,omitempty"`
	Scope          string `json:"scope" yaml:"scope"`
	Channel        string `json:"channel" yaml:"channel"`
	Version        string `json:"version,omitempty" yaml:"version,omitempty"`
	WaitForDrain   bool   `json:"wait_for_drain" yaml:"wait_for_drain"`
	ClearedDev     bool   `json:"cleared_dev_override,omitempty" yaml:"cleared_dev_override,omitempty"`
	DryRun         bool   `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
	PlannedCommand string `json:"planned_command,omitempty" yaml:"planned_command,omitempty"`
}

func newDevResetCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner, updateService UpdateService) *cobra.Command {
	var channelFlag, sshTarget string
	var noWaitForDrain, dryRun bool

	cmd := &cobra.Command{
		Use:   "reset [peer]",
		Short: "Return this host or a peer from a dev override to its signed channel release",
		Long: "Clears a local dev override by activating the signed release for --channel (or dev-override.json's " +
			"return_channel, else updates.channel, else stable) with --apply-daemon. When [peer] is given, " +
			"invokes `sw dev reset -o json [--channel <ch>] [--no-wait-for-drain]` on the peer over SSH.",
		Args:        cobra.MaximumNArgs(1),
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			format := output.Table
			if options != nil {
				format = options.format
			}
			channelFlag = strings.TrimSpace(channelFlag)
			if channelFlag != "" && !slices.Contains(allowedResetChannelSet, channelFlag) {
				return clierror.New("SW_UPDATE_CHANNEL_INVALID", fmt.Sprintf("--channel %q must be stable, beta, or canary", channelFlag))
			}
			waitForDrain := !noWaitForDrain

			if len(args) == 0 {
				if strings.TrimSpace(sshTarget) != "" {
					return clierror.New("SW_USAGE", "--ssh-target requires a [peer] argument")
				}
				configuredChannel := ""
				if options != nil {
					configuredChannel = options.config.Updates.Channel
				}
				ch := resolveLocalResetChannel(channelFlag, updateHomeDir(), configuredChannel)
				planned := formatUpdateResetCommand(ch, waitForDrain)
				res := devResetResult{
					Scope:          "local",
					Channel:        ch,
					WaitForDrain:   waitForDrain,
					DryRun:         dryRun,
					PlannedCommand: planned,
				}
				if dryRun {
					return writeDevResetOutput(cmd, format, res)
				}
				withOpts, ok := updateService.(UpdateWithOptionsService)
				if !ok {
					return clierror.New("SW_UPDATE_INTERNAL", "this updater does not support channel reset with options")
				}
				upRes, err := withOpts.InstallWithOptions(cmd.Context(), updater.InstallOptions{
					Channel:      ch,
					WaitForDrain: waitForDrain,
					ApplyDaemon:  true,
				})
				if err != nil {
					return err
				}
				res.Version = upRes.Version
				res.ClearedDev = upRes.ClearedDevOverride
				return writeDevResetOutput(cmd, format, res)
			}

			peer := strings.TrimSpace(args[0])
			target, err := resolvePeerSSHTarget(cmd, daemon, peer, sshTarget)
			if err != nil {
				return err
			}
			displayChannel := channelFlag
			if displayChannel == "" {
				displayChannel = remoteAutoChannelLabel
			}
			remoteCmd := formatRemoteResetCommand(channelFlag, waitForDrain)
			remoteScript := buildRemoteResetScript(channelFlag, waitForDrain)
			planned := "ssh -o BatchMode=yes -- " + target + " " + remoteCmd
			res := devResetResult{
				Peer:           peer,
				SSHTarget:      target,
				Scope:          "remote",
				Channel:        displayChannel,
				WaitForDrain:   waitForDrain,
				DryRun:         dryRun,
				PlannedCommand: planned,
			}
			if dryRun {
				return writeDevResetOutput(cmd, format, res)
			}
			sshRes, err := commandRunner.Run(cmd.Context(), runner.Command{
				Name: "ssh",
				Args: []string{"-o", "BatchMode=yes", "--", target, remoteScript},
			})
			if err != nil {
				return formatSubprocessError("SW_DEV_RESET_FAILED", "remote dev reset failed on "+target, sshRes, err)
			}
			raw := bytes.TrimSpace(sshRes.Stdout)
			if len(raw) == 0 {
				return clierror.New("SW_DEV_RESET_FAILED", "remote dev reset on "+target+" returned empty output")
			}
			var peerRes devResetResult
			if err := json.Unmarshal(raw, &peerRes); err != nil {
				return clierror.New("SW_DEV_RESET_FAILED", "remote dev reset on "+target+" returned invalid JSON").WithCause(err)
			}
			res.Channel = peerRes.Channel
			res.Version = peerRes.Version
			res.ClearedDev = peerRes.ClearedDev
			return writeDevResetOutput(cmd, format, res)
		},
	}

	cmd.Flags().StringVar(&channelFlag, "channel", "", "Target channel: stable, beta, or canary (defaults to dev-override.json return_channel, else updates.channel, else stable)")
	cmd.Flags().StringVar(&sshTarget, "ssh-target", "", "Explicit SSH destination/alias (only with [peer])")
	cmd.Flags().BoolVar(&noWaitForDrain, "no-wait-for-drain", false, "Do not pass --wait-for-drain to sw update")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the planned reset command without modifying state")
	return cmd
}

func resolveLocalResetChannel(explicit, home, configured string) string {
	if explicit != "" {
		return explicit
	}
	if lease, ok, err := updater.ReadDevOverride(home); err == nil && ok && lease.Active {
		switch strings.TrimSpace(lease.ReturnChannel) {
		case updater.ChannelStable, updater.ChannelBeta, updater.ChannelCanary:
			return strings.TrimSpace(lease.ReturnChannel)
		}
	}
	return resolveDevReturnChannel(configured)
}

func formatUpdateResetCommand(channel string, waitForDrain bool) string {
	cmd := "sw update --channel " + channel
	if waitForDrain {
		cmd += " --wait-for-drain"
	}
	return cmd + " --apply-daemon"
}

func formatRemoteResetCommand(explicitChannel string, waitForDrain bool) string {
	cmd := "sw dev reset -o json"
	if explicitChannel != "" {
		cmd += " --channel " + shellQuote(explicitChannel)
	}
	if !waitForDrain {
		cmd += " --no-wait-for-drain"
	}
	return cmd
}

func buildRemoteResetScript(explicitChannel string, waitForDrain bool) string {
	var b strings.Builder
	b.WriteString("set -euo pipefail\n")
	b.WriteString(devPushRemotePath + "\n")
	b.WriteString(formatRemoteResetCommand(explicitChannel, waitForDrain))
	b.WriteByte('\n')
	return b.String()
}

func writeDevResetOutput(cmd *cobra.Command, format output.Format, res devResetResult) error {
	if structured(format) {
		return encodeOutput(cmd.OutOrStdout(), format, res)
	}
	if format == output.Quiet {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), orDefault(res.Version, res.Channel))
		return err
	}
	out := cmd.OutOrStdout()
	if res.DryRun {
		if res.Scope == "remote" {
			_, err := fmt.Fprintf(out, "action=reset scope=remote peer=%s target=%s channel=%s command=%s\n",
				res.Peer, res.SSHTarget, res.Channel, res.PlannedCommand)
			return err
		}
		_, err := fmt.Fprintf(out, "action=reset scope=local channel=%s command=%s\n", res.Channel, res.PlannedCommand)
		return err
	}
	if res.Scope == "remote" {
		_, err := fmt.Fprintf(out, "reset %s (target=%s) to %s (channel=%s, cleared_dev_override=%t)\n",
			res.Peer, res.SSHTarget, orDefault(res.Version, "release"), res.Channel, res.ClearedDev)
		return err
	}
	_, err := fmt.Fprintf(out, "reset local host to %s (channel=%s, cleared_dev_override=%t)\n", res.Version, res.Channel, res.ClearedDev)
	return err
}
