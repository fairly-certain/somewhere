package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

const devPushRemotePath = `export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"`

var (
	validSSHTargetPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@:\[\]-]*$`)
	allowedDevComponents  = []string{"core", "bundles"}
)

type devPushResult struct {
	Peer              string   `json:"peer" yaml:"peer"`
	SSHTarget         string   `json:"ssh_target" yaml:"ssh_target"`
	Components        []string `json:"components" yaml:"components"`
	Commit            string   `json:"commit" yaml:"commit"`
	Dirty             bool     `json:"dirty" yaml:"dirty"`
	KeyPath           string   `json:"key_path" yaml:"key_path"`
	SignerFingerprint string   `json:"signer_fingerprint" yaml:"signer_fingerprint"`
	ManifestDigest    string   `json:"manifest_digest,omitempty" yaml:"manifest_digest,omitempty"`
	Version           string   `json:"version,omitempty" yaml:"version,omitempty"`
	WaitForDrain      bool     `json:"wait_for_drain" yaml:"wait_for_drain"`
	DryRun            bool     `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
	Commands          []string `json:"commands,omitempty" yaml:"commands,omitempty"`
}

func defaultDevSigningKeyPath() string {
	home := updateHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "somewhere", "dev-signing-key")
}

func newDevPushCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	var componentsCSV, keyPath, sshTarget string
	var dirty, noWaitForDrain, dryRun bool

	cmd := &cobra.Command{
		Use:   "push <peer>",
		Short: "Build, dev-sign, and push local changes to a peer in an isolated temp directory",
		Long: "Snapshots the current Git HEAD (or working tree with --dirty), builds requested components " +
			"inside an isolated mktemp directory on <peer>, signs release-manifest.json locally with an " +
			"Ed25519 sw-dev-release key, and activates it via `sw update --from ... --expect-manifest-digest ... --apply-daemon`. " +
			"Never modifies ~/Development or any existing checkout on the peer.",
		Args:        cobra.ExactArgs(1),
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) (retErr error) {
			format := output.Table
			if options != nil {
				format = options.format
			}
			peer := strings.TrimSpace(args[0])
			components, err := parseDevPushComponents(componentsCSV)
			if err != nil {
				return err
			}
			target, err := resolvePeerSSHTarget(cmd, daemon, peer, sshTarget)
			if err != nil {
				return err
			}
			resolvedKeyPath := strings.TrimSpace(keyPath)
			if resolvedKeyPath == "" {
				resolvedKeyPath = defaultDevSigningKeyPath()
			}
			if resolvedKeyPath == "" {
				return clierror.New("SW_HOME_UNAVAILABLE", "cannot determine home directory for default dev signing key").
					WithHint("Pass --key <path> explicitly.")
			}

			repoRoot, fullSHA, shortCommit, isDirty, err := inspectDevPushRepo(cmd.Context(), commandRunner, dirty)
			if err != nil {
				return err
			}
			waitForDrain := !noWaitForDrain

			if dryRun {
				fp := "(would generate " + resolvedKeyPath + ")"
				if _, statErr := os.Lstat(resolvedKeyPath); statErr == nil {
					_, loadedFP, loadErr := updater.LoadOrCreateDevSigningKey(resolvedKeyPath)
					if loadErr != nil {
						return loadErr
					}
					fp = loadedFP
				}
				res := devPushResult{
					Peer:              peer,
					SSHTarget:         target,
					Components:        components,
					Commit:            shortCommit,
					Dirty:             isDirty,
					KeyPath:           resolvedKeyPath,
					SignerFingerprint: fp,
					WaitForDrain:      waitForDrain,
					DryRun:            true,
					Commands:          devPushPlannedCommands(target, fullSHA, components, isDirty, waitForDrain),
				}
				return writeDevPushOutput(cmd, format, res)
			}

			signer, fp, err := updater.LoadOrCreateDevSigningKey(resolvedKeyPath)
			if err != nil {
				return err
			}

			archive, err := buildDevPushArchive(cmd.Context(), commandRunner, repoRoot, fullSHA, isDirty)
			if err != nil {
				return err
			}

			// Step 1: Create and validate the isolated remote temp dir BEFORE transferring source.
			remoteTmp, err := createRemoteTempDir(cmd.Context(), commandRunner, target)
			if err != nil {
				return err
			}
			cleanupConfirmed := false
			defer func() {
				if cleanupConfirmed {
					return
				}
				if cleanupErr := cleanupRemoteTempDir(cmd.Context(), commandRunner, target, remoteTmp); cleanupErr != nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: failed to remove remote temp dir %s on %s: %v\n", remoteTmp, target, cleanupErr)
					if retErr != nil {
						retErr = errors.Join(retErr, cleanupErr)
					} else {
						retErr = cleanupErr
					}
				}
			}()

			// Step 2: Upload archive and build/stage inside the isolated remote temp dir.
			buildDate := time.Now().UTC().Format(time.RFC3339)
			buildVer := fmt.Sprintf("dev-%s-%s", time.Now().UTC().Format("20060102T150405Z"), shortCommit)
			remoteBuildScript := buildRemoteStageScript(remoteTmp, components, buildVer, shortCommit, buildDate, isDirty)

			buildRes, err := commandRunner.Run(cmd.Context(), runner.Command{
				Name:  "ssh",
				Args:  []string{"-o", "BatchMode=yes", "--", target, remoteBuildScript},
				Stdin: bytes.NewReader(archive),
			})
			if err != nil {
				return formatSubprocessError("SW_DEV_PUSH_BUILD_FAILED", "remote build and stage failed on "+target, buildRes, err)
			}
			manifestRaw := bytes.TrimSpace(buildRes.Stdout)
			if len(manifestRaw) == 0 {
				return clierror.New("SW_DEV_PUSH_MANIFEST_INVALID", "remote build returned an empty release-manifest.json")
			}

			manifest, canonical, digest, _, err := updater.ParseReleaseManifest(manifestRaw)
			if err != nil {
				return clierror.New("SW_DEV_PUSH_MANIFEST_INVALID", "remote build returned an invalid release-manifest.json").WithCause(err)
			}
			if manifest.Channel != updater.ChannelLocal {
				return clierror.New("SW_DEV_PUSH_MANIFEST_INVALID", fmt.Sprintf("remote release-manifest.json channel %q must be %q", manifest.Channel, updater.ChannelLocal))
			}
			sigPEM, err := updater.SignSSHSig(signer, canonical, updater.DevReleaseNamespace)
			if err != nil {
				return err
			}

			// Step 3: Upload signature and apply with pinned manifest digest.
			applyScript := buildRemoteApplyScript(remoteTmp, digest, waitForDrain)
			applyRes, applyErr := commandRunner.Run(cmd.Context(), runner.Command{
				Name:  "ssh",
				Args:  []string{"-o", "BatchMode=yes", "--", target, applyScript},
				Stdin: bytes.NewReader(sigPEM),
			})
			cleanupConfirmed = hasRemoteCleanupSentinel(applyRes.Stdout)
			if applyErr != nil {
				return formatDevPushApplyError(target, fp, applyRes, applyErr)
			}

			res := devPushResult{
				Peer:              peer,
				SSHTarget:         target,
				Components:        components,
				Commit:            shortCommit,
				Dirty:             isDirty,
				KeyPath:           resolvedKeyPath,
				SignerFingerprint: fp,
				ManifestDigest:    digest,
				Version:           manifest.Version,
				WaitForDrain:      waitForDrain,
			}
			return writeDevPushOutput(cmd, format, res)
		},
	}

	cmd.Flags().StringVar(&componentsCSV, "components", "core", "Comma-separated components to build and push: core or core,bundles (desktop lives in the separate somewhere-desktop repository)")
	cmd.Flags().BoolVar(&dirty, "dirty", false, "Package tracked and untracked non-ignored working tree files instead of clean HEAD")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to the local Ed25519 dev signing key (default: ~/.config/somewhere/dev-signing-key)")
	cmd.Flags().StringVar(&sshTarget, "ssh-target", "", "Explicit SSH destination/alias (overrides peers view lookup)")
	cmd.Flags().BoolVar(&noWaitForDrain, "no-wait-for-drain", false, "Do not pass --wait-for-drain to remote sw update")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the planned push without modifying local or remote state")
	return cmd
}

func parseDevPushComponents(csv string) ([]string, error) {
	raw := strings.TrimSpace(csv)
	if raw == "" {
		return nil, clierror.New("SW_USAGE", "--components cannot be empty (allowed: core, core,bundles)")
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		token := strings.TrimSpace(p)
		if token == "" {
			return nil, clierror.New("SW_USAGE", fmt.Sprintf("--components %q contains an empty entry (allowed: core, core,bundles)", csv))
		}
		if token == "desktop" {
			return nil, clierror.New("SW_DEV_PUSH_UNSUPPORTED_COMPONENT", `component "desktop" is not supported by sw dev push because somewhere-desktop lives in its own repository`).
				WithHint("Build somewhere-desktop from its own repository, or pass --components core or --components core,bundles.")
		}
		if !slices.Contains(allowedDevComponents, token) {
			return nil, clierror.New("SW_USAGE", fmt.Sprintf("unknown component %q in --components (allowed: core, core,bundles)", token))
		}
		if !seen[token] {
			seen[token] = true
			out = append(out, token)
		}
	}
	if seen["bundles"] && !seen["core"] {
		return nil, clierror.New("SW_DEV_PUSH_UNSUPPORTED_COMPONENT", `standalone component "bundles" cannot be activated without "core" because signed local host activation requires somewhere in the release manifest`).
			WithHint("Pass --components core,bundles instead.")
	}
	return out, nil
}

func validateSSHTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", clierror.New("SW_USAGE", "SSH target cannot be empty")
	}
	if strings.HasPrefix(target, "-") {
		return "", clierror.New("SW_USAGE", fmt.Sprintf("refusing SSH target %q starting with '-'", target))
	}
	if !validSSHTargetPattern.MatchString(target) {
		return "", clierror.New("SW_USAGE", fmt.Sprintf("invalid SSH target %q (contains disallowed characters)", target))
	}
	if _, host, hasUser := strings.Cut(target, "@"); hasUser {
		if host == "" || strings.HasPrefix(host, "-") {
			return "", clierror.New("SW_USAGE", fmt.Sprintf("invalid host part in SSH target %q", target))
		}
	}
	return target, nil
}

func resolvePeerSSHTarget(cmd *cobra.Command, daemon daemonPaths, peer, explicitTarget string) (string, error) {
	if strings.TrimSpace(explicitTarget) != "" {
		return validateSSHTarget(explicitTarget)
	}
	if _, err := validateSSHTarget(peer); err != nil {
		return "", err
	}
	// Best-effort lookup in the daemon's peers view.
	if daemon.socket != "" && cmd != nil && cmd.Context() != nil {
		if view, err := observe(cmd, daemon, viewPeers, true); err == nil {
			if resolved := findPeerSSHHost(view.Rows, peer); resolved != "" {
				return validateSSHTarget(resolved)
			}
		}
	}
	return peer, nil
}

func findPeerSSHHost(rows []json.RawMessage, peer string) string {
	for _, raw := range rows {
		var row struct {
			Current contract.Peer `json:"current"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			continue
		}
		p := row.Current
		display := ""
		if p.DisplayName != nil {
			display = strings.TrimSpace(*p.DisplayName)
		}
		addr := ""
		if p.Address != nil {
			addr = strings.TrimSpace(*p.Address)
		}
		if p.Daemon == peer || display == peer || addr == peer {
			if addr != "" {
				return stripPeerAddressToHost(addr)
			}
			if display != "" {
				return display
			}
		}
	}
	return ""
}

func stripPeerAddressToHost(addr string) string {
	s := strings.TrimSpace(addr)
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if host, _, ok := strings.Cut(s, "/"); ok {
		s = host
	}
	if host, _, ok := strings.Cut(s, ":"); ok && !strings.HasPrefix(s, "[") {
		s = host
	}
	return strings.TrimSpace(s)
}

func inspectDevPushRepo(ctx context.Context, r runner.Runner, dirty bool) (repoRoot, fullSHA, shortCommit string, isDirty bool, err error) {
	topRes, err := r.Run(ctx, runner.Command{
		Name: "git",
		Args: []string{"rev-parse", "--show-toplevel"},
	})
	if err != nil {
		return "", "", "", false, formatSubprocessError("SW_DEV_NOT_GIT", "not inside a Git repository", topRes, err)
	}
	repoRoot = strings.TrimSpace(string(topRes.Stdout))
	if repoRoot == "" {
		return "", "", "", false, clierror.New("SW_DEV_NOT_GIT", "git rev-parse --show-toplevel returned an empty path")
	}
	headRes, err := r.Run(ctx, runner.Command{
		Name: "git",
		Dir:  repoRoot,
		Args: []string{"rev-parse", "HEAD"},
	})
	if err != nil {
		return "", "", "", false, formatSubprocessError("SW_DEV_NOT_GIT", "cannot resolve Git HEAD commit", headRes, err)
	}
	fullSHA = strings.TrimSpace(string(headRes.Stdout))
	if fullSHA == "" {
		return "", "", "", false, clierror.New("SW_DEV_NOT_GIT", "git rev-parse HEAD returned an empty commit")
	}
	shortCommit = fullSHA[:min(8, len(fullSHA))]
	statusRes, err := r.Run(ctx, runner.Command{
		Name: "git",
		Dir:  repoRoot,
		Args: []string{"status", "--porcelain", "--untracked-files=all"},
	})
	if err != nil {
		return "", "", "", false, formatSubprocessError("SW_DEV_NOT_GIT", "cannot inspect Git working tree status", statusRes, err)
	}
	isDirty = dirty && strings.TrimSpace(string(statusRes.Stdout)) != ""
	return repoRoot, fullSHA, shortCommit, isDirty, nil
}

func buildDevPushArchive(ctx context.Context, r runner.Runner, repoRoot, fullSHA string, dirty bool) ([]byte, error) {
	if !dirty {
		res, err := r.Run(ctx, runner.Command{
			Name: "git",
			Dir:  repoRoot,
			Args: []string{"archive", "--format=tar", fullSHA},
		})
		if err != nil {
			return nil, formatSubprocessError("SW_DEV_PUSH_ARCHIVE_FAILED", "git archive "+fullSHA+" failed", res, err)
		}
		return res.Stdout, nil
	}
	lsRes, err := r.Run(ctx, runner.Command{
		Name: "git",
		Dir:  repoRoot,
		Args: []string{"ls-files", "-z", "--cached", "--others", "--exclude-standard"},
	})
	if err != nil {
		return nil, formatSubprocessError("SW_DEV_PUSH_ARCHIVE_FAILED", "git ls-files failed", lsRes, err)
	}
	var filtered bytes.Buffer
	seen := make(map[string]bool)
	for entry := range strings.SplitSeq(string(lsRes.Stdout), "\x00") {
		if entry == "" || entry == ".git" || strings.HasPrefix(entry, ".git/") || seen[entry] {
			continue
		}
		full := filepath.Join(repoRoot, filepath.FromSlash(entry))
		if _, statErr := os.Lstat(full); statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			return nil, clierror.New("SW_DEV_PUSH_ARCHIVE_FAILED", fmt.Sprintf("cannot inspect working tree path %s", entry)).WithCause(statErr)
		}
		seen[entry] = true
		filtered.WriteString(entry)
		filtered.WriteByte(0)
	}
	tarRes, err := r.Run(ctx, runner.Command{
		Name:  "tar",
		Dir:   repoRoot,
		Args:  []string{"-cf", "-", "--null", "-T", "-"},
		Env:   map[string]string{"COPYFILE_DISABLE": "1"},
		Stdin: bytes.NewReader(filtered.Bytes()),
	})
	if err != nil {
		return nil, formatSubprocessError("SW_DEV_PUSH_ARCHIVE_FAILED", "tar snapshot failed", tarRes, err)
	}
	return tarRes.Stdout, nil
}

func formatSubprocessError(code, summary string, res runner.Result, cause error) error {
	detail := strings.TrimSpace(string(res.Stderr))
	msg := summary
	if detail != "" {
		msg = summary + ": " + detail
	}
	e := clierror.New(code, msg).WithCause(cause)
	if res.ExitCode > 0 {
		e = e.WithExitCode(res.ExitCode)
	}
	return e
}

func writeDevPushOutput(cmd *cobra.Command, format output.Format, res devPushResult) error {
	if structured(format) {
		return encodeOutput(cmd.OutOrStdout(), format, res)
	}
	if format == output.Quiet {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), orDefault(res.Version, res.ManifestDigest))
		return err
	}
	out := cmd.OutOrStdout()
	if res.DryRun {
		_, _ = fmt.Fprintf(out, "action=push peer=%s target=%s components=%s commit=%s dirty=%t signer=%s\n",
			res.Peer, res.SSHTarget, strings.Join(res.Components, ","), res.Commit, res.Dirty, res.SignerFingerprint)
		for i, c := range res.Commands {
			_, _ = fmt.Fprintf(out, "  %d. %s\n", i+1, c)
		}
		return nil
	}
	_, err := fmt.Fprintf(out, "pushed %s (%s) to %s (target=%s, signer=%s, digest=%s)\n",
		res.Version, strings.Join(res.Components, ","), res.Peer, res.SSHTarget, res.SignerFingerprint, res.ManifestDigest)
	return err
}
