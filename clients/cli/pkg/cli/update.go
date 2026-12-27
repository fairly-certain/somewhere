package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/user"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/spf13/cobra"
)

func newUpdateCommand(options *globalOptions, service UpdateService) *cobra.Command {
	var check, applyDaemon, stageOnly, waitForDrain, ifIdle, allowDowngrade bool
	var requested, from, signers, channel, mirrorURL, staged, expectDigest string
	command := &cobra.Command{
		Use:   "update",
		Short: "Check for or install a verified Somewhere release",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if from != "" && (check || requested != "") {
				return clierror.New("SW_UPDATE_FLAGS_CONFLICT", "--from installs a local build and cannot be combined with --check or --version")
			}
			if from != "" && (channel != "" || mirrorURL != "") {
				return clierror.New("SW_UPDATE_FLAGS_CONFLICT", "--from installs a local build and cannot be combined with --channel or --mirror-url")
			}
			if staged != "" && (from != "" || check || stageOnly || mirrorURL != "") {
				return clierror.New("SW_UPDATE_FLAGS_CONFLICT", "--staged activates a release already committed here, so it cannot be combined with --from, --check, --stage-only or --mirror-url")
			}
			if expectDigest != "" && check {
				return clierror.New("SW_UPDATE_FLAGS_CONFLICT", "--expect-manifest-digest pins a signed release, so it cannot be combined with --check")
			}
			if stageOnly && (waitForDrain || ifIdle) {
				return clierror.New("SW_UPDATE_FLAGS_CONFLICT", "--stage-only never applies a release, so it cannot be combined with --wait-for-drain or --if-idle")
			}
			if check && (stageOnly || waitForDrain || ifIdle || applyDaemon) {
				return clierror.New("SW_UPDATE_FLAGS_CONFLICT", "--check changes nothing, so it cannot be combined with --stage-only, --wait-for-drain, --if-idle or --apply-daemon")
			}
			switch channel {
			case "", updater.ChannelStable, updater.ChannelBeta, updater.ChannelCanary:
			default:
				return clierror.New("SW_UPDATE_CHANNEL_INVALID", fmt.Sprintf("--channel %q is not stable, beta or canary", channel))
			}
			opts := updater.InstallOptions{
				Version: requested, From: from, ApplyDaemon: applyDaemon, SignersPath: signers,
				Channel: channel, MirrorURL: mirrorURL, StageOnly: stageOnly, WaitForDrain: waitForDrain, IfIdle: ifIdle,
				Staged: staged, ExpectManifestDigest: expectDigest, AllowDowngrade: allowDowngrade,
			}
			if len(options.config.Updates.AllowDevSigners) > 0 {
				opts.AllowDevSigners = slices.Clone(options.config.Updates.AllowDevSigners)
			}
			applyConfigToUpdater(service, options.config)
			if from != "" {
				opts.ReturnChannel = resolveDevReturnChannel(options.config.Updates.Channel)
			} else if staged != "" && strings.TrimSpace(options.config.Updates.Channel) != "" {
				opts.ReturnChannel = resolveDevReturnChannel(options.config.Updates.Channel)
			}
			if check {
				var status updater.Status
				var err error
				if withOpts, ok := service.(UpdateCheckWithOptionsService); ok && (channel != "" || mirrorURL != "") {
					status, err = withOpts.CheckWithOptions(cmd.Context(), opts)
				} else {
					status, err = service.Check(cmd.Context(), requested)
				}
				if err != nil {
					return err
				}
				message := "Somewhere is up to date"
				if status.UpdateAvailable {
					message = fmt.Sprintf("Somewhere %s is available (current: %s)", status.Available, status.Current)
				}
				return writeUpdateResult(cmd.OutOrStdout(), options.format, status, status.Available, message)
			}

			var result updater.Result
			var err error
			if withOpts, ok := service.(UpdateWithOptionsService); ok && (from != "" || applyDaemon || signers != "" || channel != "" || mirrorURL != "" || stageOnly || waitForDrain || ifIdle || staged != "" || expectDigest != "" || allowDowngrade) {
				result, err = withOpts.InstallWithOptions(cmd.Context(), opts)
			} else if channel != "" || mirrorURL != "" || stageOnly || waitForDrain || ifIdle || staged != "" || expectDigest != "" || allowDowngrade {
				return clierror.New("SW_UPDATE_INTERNAL", "this updater does not support update channels, mirrors, staging, staged activation, digest pins, draining, idle-aware apply or --allow-downgrade")
			} else if from != "" {
				result, err = service.InstallLocal(cmd.Context(), from)
			} else {
				result, err = service.Install(cmd.Context(), requested)
			}
			if err != nil {
				return err
			}
			if !result.Staged && !result.Deferred {
				maybeRefreshGlobalSkillsAfterUpdate(cmd.Context(), cmd.ErrOrStderr(), result.ActivePath, updateHomeDir())
			}
			return writeUpdateResult(cmd.OutOrStdout(), options.format, result, result.Version, updateResultText(result))
		},
	}
	command.Flags().BoolVar(&check, "check", false, "Check without downloading or changing the installation")
	command.Flags().StringVar(&requested, "version", "", "Install or inspect an exact release version")
	command.Flags().StringVar(&from, "from", "", "Install a local build from a make build-all dist directory (<os>-<arch>/somewhere)")
	command.Flags().BoolVar(&applyDaemon, "apply-daemon", false, "Apply the release's swd daemon and reconcile init-system supervisors with health gate")
	command.Flags().StringVar(&signers, "signers", "", "Path to an OpenSSH allowed_signers trust-roots file for release-manifest verification")
	command.Flags().StringVar(&channel, "channel", "", "Release channel to follow for this run: stable, beta or canary")
	command.Flags().BoolVar(&stageOnly, "stage-only", false, "Verify and commit the release under releases/ without making it current")
	command.Flags().BoolVar(&waitForDrain, "wait-for-drain", false, "When Operations pin the running swd build, wait for them to finish, then resume the update")
	command.Flags().BoolVar(&ifIdle, "if-idle", false, "Stage the release and apply it only when no interactive session or live VPN sign-in is active")
	command.Flags().StringVar(&staged, "staged", "", "Activate the release already committed at this releases/ directory, from its own signed manifest, without downloading")
	command.Flags().StringVar(&expectDigest, "expect-manifest-digest", "", "Refuse, before changing anything, a release whose canonical manifest digest is not this sha256:<hex>")
	command.Flags().StringVar(&mirrorURL, "mirror-url", "", "Read releases from this https:// mirror serving channels/<channel>.json instead of GitHub")
	command.Flags().BoolVar(&allowDowngrade, "allow-downgrade", false, "Allow installing a release older than the recorded per-channel anti-rollback floor")
	command.AddCommand(newUpdateFinalizePrivilegedCommand(options, service))
	return command
}

// resolveDevReturnChannel chooses the channel recorded in dev-override.json:
// explicit stable/beta/canary from updates.channel, canary when local, or stable when unset.
func resolveDevReturnChannel(configured string) string {
	switch strings.TrimSpace(configured) {
	case updater.ChannelStable, updater.ChannelBeta, updater.ChannelCanary:
		return strings.TrimSpace(configured)
	case updater.ChannelLocal:
		return updater.ChannelCanary
	default:
		return updater.ChannelStable
	}
}

// updateResultText is the one line forge update prints for a result in the table format.
func updateResultText(result updater.Result) string {
	text := fmt.Sprintf("Installed Somewhere %s at %s", result.Version, result.ActivePath)
	switch {
	case result.Deferred:
		text = fmt.Sprintf("Staged Somewhere %s at %s; the update is deferred: %s. Run sw update to apply it.", result.Version, result.ReleaseDir, result.DeferReason)
	case result.Staged:
		text = fmt.Sprintf("Staged Somewhere %s at %s. Run sw update to apply it.", result.Version, result.ReleaseDir)
	}
	if result.DevOverride != nil && result.DevOverride.Active {
		ch := resolveDevReturnChannel(result.DevOverride.ReturnChannel)
		text += fmt.Sprintf("\nDev override active (return channel: %s).", ch)
	}
	if result.ClearedDevOverride {
		text += "\nCleared dev override."
	}
	if result.PendingPrivileged {
		text += "\nA root-owned helper changed. Install it with: " + result.PrivilegedHint
	}
	return text
}

func newUpdateFinalizePrivilegedCommand(options *globalOptions, service UpdateService) *cobra.Command {
	return &cobra.Command{
		Use:   "finalize-privileged",
		Short: "Install the root-owned helper a release changed, from the current release",
		Long:  "Run with sudo after sw update reports a privileged helper change. It checks the helper in the current release against its release manifest, installs it atomically, reloads its service and clears the pending record.",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			finalizer, ok := service.(UpdateFinalizeService)
			if !ok {
				return clierror.New("SW_UPDATE_INTERNAL", "this updater cannot finalize privileged helpers")
			}
			result, err := finalizer.FinalizePrivileged(cmd.Context())
			if err != nil {
				return err
			}
			return writeUpdateResult(cmd.OutOrStdout(), options.format, result, result.Version,
				"Installed the privileged helpers of Somewhere "+result.Version)
		},
	}
}

// updateHomeDir is the home of the user whose Forge installation is updated: the invoking
// user when run through sudo, as finalize-privileged is, rather than root's.
func updateHomeDir() string {
	if os.Geteuid() == 0 {
		if name := os.Getenv("SUDO_USER"); name != "" {
			if invoking, err := user.Lookup(name); err == nil && invoking.HomeDir != "" {
				return invoking.HomeDir
			}
		}
	}
	home, _ := os.UserHomeDir()
	return home
}

func newRollbackCommand(options *globalOptions, service UpdateService) *cobra.Command {
	var allowDowngrade bool
	command := &cobra.Command{
		Use:   "rollback",
		Short: "Switch to the previously active installed version",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			var result updater.Result
			var err error
			if withOpts, ok := service.(UpdateRollbackWithOptionsService); ok {
				result, err = withOpts.RollbackWithOptions(updater.RollbackOptions{AllowDowngrade: allowDowngrade})
			} else if allowDowngrade {
				return clierror.New("SW_UPDATE_INTERNAL", "this updater does not support --allow-downgrade on rollback")
			} else {
				result, err = service.Rollback()
			}
			if err != nil {
				return err
			}
			maybeRefreshGlobalSkillsAfterUpdate(cmd.Context(), cmd.ErrOrStderr(), result.ActivePath, updateHomeDir())
			return writeUpdateResult(cmd.OutOrStdout(), options.format, result, result.Version, "Rolled back to Somewhere "+result.Version)
		},
	}
	command.Flags().BoolVar(&allowDowngrade, "allow-downgrade", false, "Allow rolling back below the recorded per-channel anti-rollback floor")
	return command
}

// maybeRefreshGlobalSkillsAfterUpdate keeps ~/.agents/skills/sw-* matched to the newly
// activated binary when the user has already opted into global skills. It is best-effort
// and never fails the update or writes to stdout.
func maybeRefreshGlobalSkillsAfterUpdate(ctx context.Context, stderr io.Writer, activePath, home string) {
	present, _ := isManagedSkillsPresent(home)
	if !present || activePath == "" {
		return
	}
	info, err := os.Stat(activePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		return
	}
	refreshCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, runErr := (runner.ExecRunner{}).Run(refreshCtx, runner.Command{
		Name:          activePath,
		Args:          []string{"skills", "install", "--home", home, "-o", "quiet"},
		DiscardOutput: true,
	})
	if runErr != nil && stderr != nil {
		_, _ = fmt.Fprintln(stderr, "note: global agent skills could not be refreshed automatically; run `sw agent setup`")
	}
}

// writeUpdateResult writes value as JSON or YAML, quiet alone for the quiet
// format (a version, for scripts), or text as a line.
func writeUpdateResult(w io.Writer, format output.Format, value any, quiet, text string) error {
	switch format {
	case output.JSON, output.YAML:
		return encodeOutput(w, format, value)
	case output.Quiet:
		_, err := fmt.Fprintln(w, quiet)
		return err
	default:
		_, err := fmt.Fprintln(w, text)
		return err
	}
}
