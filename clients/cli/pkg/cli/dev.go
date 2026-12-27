package cli

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/internal/edgeio"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const (
	remoteDevScript      = "remote-dev.sh"
	remoteFanoutScript   = "remote-fanout.sh"
	providerMatrixScript = "provider-matrix.sh"
)

func devCommandAnnotations() map[string]string {
	return map[string]string{
		skipConfigAnnotation:     "true",
		optionalConfigAnnotation: "true",
	}
}

func newDevCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner, updateService UpdateService) *cobra.Command {
	if commandRunner == nil {
		commandRunner = runner.ExecRunner{}
	}
	cmd := &cobra.Command{
		Use:   "dev",
		Short: "Manage persistent remote development sandboxes, fanout checks, and provider matrices",
		Long: "Bind the current Git worktree to a persistent remote development sandbox with fast delta-sync, " +
			"garbage-collect orphaned dev sandboxes, refresh warm snapshots, fan out checks or stress tests " +
			"across parallel sandboxes, or run multi-provider benchmark and conformance matrices.",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
	}
	cmd.AddCommand(
		newDevUpCommand(options, daemon, commandRunner),
		newDevSyncCommand(options, daemon, commandRunner),
		newDevPullBranchCommand(options, daemon, commandRunner),
		newDevRunCommand(options, daemon, commandRunner),
		newDevExecCommand(options, daemon, commandRunner),
		newDevFanoutCommand(commandRunner),
		newDevMatrixCommand(commandRunner),
		newBoundSandboxStatusCommand(options, commandRunner, "Show the current worktree's bound remote sandbox"),
		newBoundSandboxDownCommand(options, daemon, commandRunner, "Destroy the bound remote sandbox and remove its local binding", "remote-dev"),
		newDevGCCommand(options, daemon, commandRunner),
		newDevSnapshotCommand(options, daemon, commandRunner),
		newDevPushCommand(options, daemon, commandRunner),
		newDevResetCommand(options, daemon, commandRunner, updateService),
	)
	return cmd
}

func newDevUpCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	var provider, name, target, repoDir string
	var dryRun bool
	cmd := &cobra.Command{
		Use:         "up",
		Short:       "Create a persistent remote sandbox for this worktree and perform initial sync",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			repoRoot, gitDir, headSHA, err := resolveGitContext(cmd.Context(), commandRunner)
			if err != nil {
				return err
			}
			stateFile := devStatePath(gitDir)
			if strings.TrimSpace(repoDir) == "" {
				repoDir = defaultDevRepoDir(repoRoot)
			}
			resolvedTarget := strings.TrimSpace(target)
			prov := strings.TrimSpace(provider)
			machineName := strings.TrimSpace(name)
			if resolvedTarget == "" {
				if prov == "" {
					prov = resolveDevDefaultProvider(cmd, daemon)
				}
				if machineName == "" {
					machineName = defaultDevMachineName(repoRoot)
				}
				resolvedTarget = prov + "/" + machineName
			} else {
				prov, machineName = splitTargetProvider(resolvedTarget)
			}
			res := devUpResult{
				Target:    resolvedTarget,
				Provider:  prov,
				Name:      machineName,
				RepoDir:   repoDir,
				StateFile: stateFile,
				DryRun:    dryRun,
			}
			if !dryRun {
				createArgs := map[string]any{"machine": resolvedTarget}
				if prov != "" {
					createArgs["instance"] = prov
				}
				if _, err := submitSimpleOperation[map[string]any](cmd, daemon, capability.MachineCreateV1, createArgs); err != nil {
					return err
				}
				cleanupSandbox := func() {
					if delErr := deleteMachineViaDaemon(cmd, daemon, resolvedTarget); delErr != nil {
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: failed to clean up sandbox %s after initial setup failure: %v\n", resolvedTarget, delErr)
					}
				}
				access, err := daemon.open(cmd)
				if err != nil {
					cleanupSandbox()
					return err
				}
				files := collectSyncFiles(cmd.Context(), commandRunner, repoRoot, "")
				if _, err := syncFilesOverDaemon(cmd.Context(), access, localHostName(options.config), resolvedTarget, repoDir, repoRoot, files); err != nil {
					cleanupSandbox()
					return err
				}
				if err := saveDevState(stateFile, devState{
					Target:       resolvedTarget,
					RepoDir:      repoDir,
					BaseSHA:      headSHA,
					WorktreePath: repoRoot,
				}); err != nil {
					cleanupSandbox()
					return err
				}
			}
			if options != nil && structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if res.DryRun {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "action=up target=%s repo_dir=%s state=%s\n", res.Target, res.RepoDir, res.StateFile)
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), res.Target)
			return err
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "Provider instance for the sandbox (default: boat-dev, or cheapest healthy included_pool instance)")
	cmd.Flags().StringVar(&name, "name", "", "Machine name for the sandbox (default: derived from worktree/branch)")
	cmd.Flags().StringVar(&target, "target", "", "Override the bound sandbox target")
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside the sandbox (default: ~/workspace/<repo>)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print planned actions without calling swd")
	return cmd
}

func newDevSyncCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	var target, repoDir string
	var dryRun bool
	cmd := &cobra.Command{
		Use:         "sync",
		Short:       "Delta-sync commits, edits, and untracked files to the bound sandbox",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := performDevSync(cmd, options, daemon, commandRunner, target, repoDir, dryRun)
			if err != nil {
				return err
			}
			if options != nil && structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if res.DryRun {
				base := res.BaseSHA
				if base == "" {
					base = "none"
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "action=sync target=%s base=%s head=%s\n", res.Target, base, res.HeadSHA)
				return err
			}
			shortHead := res.HeadSHA
			if len(shortHead) > 7 {
				shortHead = shortHead[:7]
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "synced %s (%s)\n", res.Target, shortHead)
			return err
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Override the bound sandbox target")
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside the sandbox (default: ~/workspace/<repo>)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print planned actions without calling swd")
	return cmd
}

func performDevSync(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, commandRunner runner.Runner, targetOverride, repoDirOverride string, dryRun bool) (devSyncResult, error) {
	repoRoot, gitDir, headSHA, err := resolveGitContext(cmd.Context(), commandRunner)
	if err != nil {
		return devSyncResult{}, err
	}
	stateFile := devStatePath(gitDir)
	st, bound, err := loadDevState(stateFile)
	if err != nil {
		return devSyncResult{}, err
	}
	resolvedTarget := strings.TrimSpace(targetOverride)
	if resolvedTarget == "" {
		if !bound {
			return devSyncResult{}, clierror.New("SW_DEV_UNBOUND", "no remote sandbox is bound to this worktree").
				WithHint("Run `sw dev up` first or pass `--target <provider>/<machine>`.")
		}
		resolvedTarget = st.Target
	}
	resolvedRepoDir := strings.TrimSpace(repoDirOverride)
	if resolvedRepoDir == "" {
		resolvedRepoDir = st.RepoDir
	}
	if resolvedRepoDir == "" {
		resolvedRepoDir = defaultDevRepoDir(repoRoot)
	}
	res := devSyncResult{
		Target:    resolvedTarget,
		RepoDir:   resolvedRepoDir,
		BaseSHA:   st.BaseSHA,
		HeadSHA:   headSHA,
		DryRun:    dryRun,
		StateFile: stateFile,
	}
	if dryRun {
		return res, nil
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return res, err
	}
	files := collectSyncFiles(cmd.Context(), commandRunner, repoRoot, st.BaseSHA)
	summary, err := syncFilesOverDaemon(cmd.Context(), access, localHostName(options.config), resolvedTarget, resolvedRepoDir, repoRoot, files)
	if err != nil {
		return res, err
	}
	res.Files, res.Bytes, res.SHA256 = summary.Files, summary.Bytes, summary.SHA256
	if bound {
		st.BaseSHA = headSHA
		_ = saveDevState(stateFile, st)
	}
	return res, nil
}

func newDevPullBranchCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	var target, branch, base, repoDir string
	var prepareWorktree, allowDirty, force, dryRun bool
	cmd := &cobra.Command{
		Use:         "pull-branch",
		Short:       "Pull a verified Git branch bundle from a remote dev sandbox into the local repository",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			branch = strings.TrimSpace(branch)
			if branch == "main" || branch == "master" {
				return clierror.New("SW_USAGE", "refusing to pull protected branch "+branch)
			}
			if force && branch == "" {
				return clierror.New("SW_USAGE", "--force requires an explicit --branch")
			}
			if allowDirty && prepareWorktree {
				return clierror.New("SW_USAGE", "--allow-dirty cannot be combined with --prepare-worktree")
			}
			repoRoot, gitDir, _, err := resolveGitContext(cmd.Context(), commandRunner)
			if err != nil {
				return err
			}
			st, bound, err := loadDevState(devStatePath(gitDir))
			if err != nil {
				return err
			}
			resolvedTarget := strings.TrimSpace(target)
			if resolvedTarget == "" {
				if !bound {
					return clierror.New("SW_DEV_UNBOUND", "no remote sandbox is bound to this worktree")
				}
				resolvedTarget = st.Target
			}
			resolvedRepoDir := strings.TrimSpace(repoDir)
			if resolvedRepoDir == "" {
				resolvedRepoDir = st.RepoDir
			}
			if resolvedRepoDir == "" {
				resolvedRepoDir = defaultDevRepoDir(repoRoot)
			}
			resolvedBase := strings.TrimSpace(base)
			if resolvedBase == "" {
				resolvedBase = devDefaultPullBase
			}
			res := devPullBranchResult{
				Target:  resolvedTarget,
				RepoDir: resolvedRepoDir,
				Branch:  branch,
				Base:    resolvedBase,
				DryRun:  dryRun,
			}
			if prepareWorktree && branch != "" {
				if laneName, slug, ok := parseLaneBranch(branch); ok {
					res.Lane = laneName
					res.WorktreePath = filepath.Join(repoRoot, ".claude", "worktrees", laneName+"-"+slug)
				}
			}
			if !dryRun {
				if err := pullBranchOverDaemon(cmd, options, daemon, commandRunner, repoRoot, &res, allowDirty, force); err != nil {
					return err
				}
			}
			if options != nil && structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if res.DryRun {
				branchDisplay := res.Branch
				if branchDisplay == "" {
					branchDisplay = "(remote-head)"
				}
				if res.WorktreePath != "" {
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "action=pull-branch target=%s repo_dir=%s branch=%s base=%s worktree=%s\n",
						res.Target, res.RepoDir, branchDisplay, res.Base, res.WorktreePath)
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "action=pull-branch target=%s repo_dir=%s branch=%s base=%s\n",
					res.Target, res.RepoDir, branchDisplay, res.Base)
				return err
			}
			shortTip := res.TipSHA
			if len(shortTip) > 9 {
				shortTip = shortTip[:9]
			}
			if res.WorktreePath != "" {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "pulled %s (%s, +%d commits) from %s -> worktree %s (lane=%s)\n",
					res.Branch, shortTip, res.Ahead, res.Target, res.WorktreePath, res.Lane)
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "pulled %s (%s, +%d commits) from %s\n",
				res.Branch, shortTip, res.Ahead, res.Target)
			return err
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Remote sandbox target (<provider>/<machine>; optional if worktree is bound)")
	cmd.Flags().StringVar(&branch, "branch", "", "Branch to pull from the remote sandbox")
	cmd.Flags().StringVar(&base, "base", devDefaultPullBase, "Base ref in the remote sandbox for the incremental bundle")
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside the sandbox (default: ~/workspace/<repo>)")
	cmd.Flags().BoolVar(&prepareWorktree, "prepare-worktree", false, "Prepare a clean local lane worktree under .claude/worktrees/<lane>-<name>")
	cmd.Flags().BoolVar(&allowDirty, "allow-dirty", false, "Allow pulling when the remote sandbox has uncommitted changes")
	cmd.Flags().BoolVar(&force, "force", false, "Allow non-fast-forward update of an existing local branch")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print planned actions without calling swd")
	return cmd
}

func parseLaneBranch(branch string) (laneName, slug string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(strings.TrimSpace(branch), "lane/")
	if !hasPrefix {
		return "", "", false
	}
	laneName, slug, ok = strings.Cut(rest, "/")
	if !ok || laneName == "" || slug == "" {
		return "", "", false
	}
	return laneName, strings.ReplaceAll(slug, "/", "-"), true
}

func pullBranchOverDaemon(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, commandRunner runner.Runner, repoRoot string, res *devPullBranchResult, allowDirty, force bool) error {
	access, err := daemon.open(cmd)
	if err != nil {
		return err
	}
	dirtyCheck := ""
	if !allowDirty {
		dirtyCheck = `[ -z "$(git -C "$repo" status --porcelain)" ] || { echo "remote checkout is dirty" >&2; exit 2; }` + "\n"
	}
	ref := res.Branch
	if ref == "" {
		ref = "HEAD"
	}
	script := fmt.Sprintf(`set -euo pipefail
repo=%s
%sbranch=%s
if [ "$branch" = "HEAD" ]; then
  branch="$(git -C "$repo" symbolic-ref --short HEAD)"
fi
tip="$(git -C "$repo" rev-parse "$branch")"
ahead="$(git -C "$repo" rev-list --count %s.."$branch")"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
git -C "$repo" bundle create "$tmp" %s.."$branch" >/dev/null
printf '%%s\t%%s\t%%s\n' "$branch" "$tip" "$ahead"
base64 "$tmp"
`, shellQuoteRemotePath(res.RepoDir), dirtyCheck, shellQuote(ref), shellQuote(res.Base), shellQuote(res.Base))
	out, err := runDaemonExec(cmd.Context(), access, daemonExecRequest{
		Machine:   res.Target,
		LocalHost: localHostName(options.config),
		Argv:      []string{"bash", "-lc", script},
	})
	if err != nil {
		return err
	}
	if out.Status != 0 {
		return clierror.New("SW_DEV_PULL_FAILED", strings.TrimSpace(out.Stderr))
	}
	header, payload, ok := strings.Cut(out.Stdout, "\n")
	if !ok {
		return clierror.New("SW_DEV_PULL_FAILED", "malformed bundle response from sandbox")
	}
	parts := strings.Split(strings.TrimSpace(header), "\t")
	if len(parts) < 3 {
		return clierror.New("SW_DEV_PULL_FAILED", "missing bundle metadata header")
	}
	res.Branch = parts[0]
	res.TipSHA = parts[1]
	res.Ahead, _ = strconv.Atoi(parts[2])
	rawBundle, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload))
	if err != nil {
		return clierror.New("SW_DEV_PULL_FAILED", "decode bundle payload").WithCause(err)
	}
	bundleFile := filepath.Join(os.TempDir(), "forge-pull-"+res.TipSHA+".bundle")
	defer func() { _ = os.Remove(bundleFile) }()
	if _, _, err := edgeio.WriteFileAtomic(bundleFile, strings.NewReader(string(rawBundle)), 0o600); err != nil {
		return err
	}
	refspec := res.Branch + ":refs/heads/" + res.Branch
	if force {
		refspec = "+" + refspec
	}
	if _, err := commandRunner.Run(cmd.Context(), runner.Command{
		Name: "git",
		Dir:  repoRoot,
		Args: []string{"fetch", bundleFile, refspec},
	}); err != nil {
		return clierror.New("SW_DEV_PULL_FAILED", "git fetch from bundle failed").WithCause(err)
	}
	return nil
}

func newDevRunCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	return newDevExecLikeCommand(options, daemon, commandRunner, true)
}

func newDevExecCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	return newDevExecLikeCommand(options, daemon, commandRunner, false)
}

func newDevExecLikeCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner, withSync bool) *cobra.Command {
	var target, repoDir string
	timeoutFlag := newDurationSecondsFlag(0, "")
	var dryRun bool
	use := "exec [flags] -- <command> [args...]"
	short := "Execute a command inside the bound remote sandbox without syncing"
	if withSync {
		use = "run [flags] -- <command> [args...]"
		short = "Delta-sync then execute a command inside the bound remote sandbox"
	}
	cmd := &cobra.Command{
		Use:         use,
		Short:       short,
		Args:        cobra.MinimumNArgs(1),
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			if withSync {
				if _, err := performDevSync(cmd, options, daemon, commandRunner, target, repoDir, dryRun); err != nil {
					return err
				}
			}
			repoRoot, gitDir, _, err := resolveGitContext(cmd.Context(), commandRunner)
			if err != nil {
				return err
			}
			st, bound, err := loadDevState(devStatePath(gitDir))
			if err != nil {
				return err
			}
			resolvedTarget := strings.TrimSpace(target)
			if resolvedTarget == "" {
				if !bound {
					return clierror.New("SW_DEV_UNBOUND", "no remote sandbox is bound to this worktree")
				}
				resolvedTarget = st.Target
			}
			resolvedRepoDir := strings.TrimSpace(repoDir)
			if resolvedRepoDir == "" {
				resolvedRepoDir = st.RepoDir
			}
			if resolvedRepoDir == "" {
				resolvedRepoDir = defaultDevRepoDir(repoRoot)
			}
			if dryRun {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "action=exec target=%s repo_dir=%s command=%s\n", resolvedTarget, resolvedRepoDir, strings.Join(args, " "))
				return err
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			execArgv := args
			execDir := resolvedRepoDir
			switch {
			case resolvedRepoDir == "~" || strings.HasPrefix(resolvedRepoDir, "~/"):
				cdScript := fmt.Sprintf(`cd %s && exec "$@"`, shellQuoteRemotePath(resolvedRepoDir))
				execArgv = append([]string{"/bin/sh", "-c", cdScript, "--"}, args...)
				execDir = ""
			case strings.HasPrefix(resolvedRepoDir, "/"):
				execArgv = append([]string{"/bin/sh", "-c", `cd "$1" && shift && exec "$@"`, "--", resolvedRepoDir}, args...)
				execDir = ""
			}
			res, err := runDaemonExec(cmd.Context(), access, daemonExecRequest{
				Machine:   resolvedTarget,
				LocalHost: localHostName(options.config),
				Argv:      execArgv,
				Dir:       execDir,
			})
			if err != nil {
				return err
			}
			if res.Stdout != "" {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), res.Stdout)
			}
			if res.Stderr != "" {
				_, _ = fmt.Fprint(cmd.ErrOrStderr(), res.Stderr)
			}
			if res.Status != 0 {
				return clierror.New("SW_DEV_FAILED", fmt.Sprintf("remote command exited with status %d", res.Status)).WithExitCode(res.Status)
			}
			return nil
		},
	}
	disableInterspersedFlags(cmd)
	cmd.Flags().StringVar(&target, "target", "", "Override the bound sandbox target")
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside the sandbox (default: ~/workspace/<repo>)")
	cmd.Flags().Var(timeoutFlag, "timeout", "Command timeout in seconds or a Go duration (e.g. 15m; default: 900)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print planned actions without calling swd")
	return cmd
}

func newDevFanoutCommand(commandRunner runner.Runner) *cobra.Command {
	var provider, pool, prefix, repoDir, preset, stressCmd string
	var runs, shards int
	timeoutFlag := newDurationSecondsFlag(0, "")
	var noSync, keep, dryRun bool
	cmd := &cobra.Command{
		Use:         "fanout [flags] [-- <cmd1> <cmd2>...]",
		Short:       "Fan out checks, builds, or stress runs across parallel sandboxes",
		Args:        cobra.ArbitraryArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, args []string) error {
			var scriptArgs []string
			scriptArgs = appendFlag(scriptArgs, "--provider", provider)
			scriptArgs = appendFlag(scriptArgs, "--pool", pool)
			scriptArgs = appendFlag(scriptArgs, "--prefix", prefix)
			scriptArgs = appendFlag(scriptArgs, "--repo-dir", repoDir)
			scriptArgs = appendIntFlag(scriptArgs, "--timeout", timeoutFlag.seconds())
			scriptArgs = appendFlag(scriptArgs, "--preset", preset)
			scriptArgs = appendIntFlag(scriptArgs, "--runs", runs)
			scriptArgs = appendIntFlag(scriptArgs, "--shards", shards)
			scriptArgs = appendFlag(scriptArgs, "--cmd", stressCmd)
			scriptArgs = appendBoolFlag(scriptArgs, "--no-sync", noSync)
			scriptArgs = appendBoolFlag(scriptArgs, "--keep", keep)
			scriptArgs = appendBoolFlag(scriptArgs, "--dry-run", dryRun)
			if len(args) > 0 {
				scriptArgs = append(scriptArgs, "--")
				scriptArgs = append(scriptArgs, args...)
			}
			return runDevScript(cmd, commandRunner, "fanout", remoteFanoutScript, scriptArgs)
		},
	}
	disableInterspersedFlags(cmd)
	cmd.Flags().StringVar(&provider, "provider", "", "Create ephemeral sandboxes on this provider instance (default: boat)")
	cmd.Flags().StringVar(&pool, "pool", "", "Borrow warm sandboxes from a configured Somewhere pool and return on exit")
	cmd.Flags().StringVar(&prefix, "prefix", "", "Machine name prefix for ephemeral mode")
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside each sandbox (default: /workspace/somewhere)")
	cmd.Flags().Var(timeoutFlag, "timeout", "Per-shard sw exec timeout in seconds or a Go duration (e.g. 15m; default: 900)")
	cmd.Flags().StringVar(&preset, "preset", "", "Built-in shard preset: smoke | targeted | stress")
	cmd.Flags().IntVar(&runs, "runs", 0, "Total iterations for --preset stress (default: 200)")
	cmd.Flags().IntVar(&shards, "shards", 0, "Number of parallel sandboxes for --preset stress (default: 10)")
	cmd.Flags().StringVar(&stressCmd, "cmd", "", "Command to repeat for --preset stress")
	cmd.Flags().BoolVar(&noSync, "no-sync", false, "Skip archiving and syncing the local checkout into each sandbox")
	cmd.Flags().BoolVar(&keep, "keep", false, "Keep ephemeral sandboxes running after exit (ignored for --pool)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the shard plan without creating machines or executing commands")
	return cmd
}

func newDevMatrixCommand(commandRunner runner.Runner) *cobra.Command {
	var mode, benchMode, providers string
	var dryRun bool
	cmd := &cobra.Command{
		Use:         "matrix",
		Short:       "Run provider benchmarks or conformance checks across configured providers in parallel",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var scriptArgs []string
			scriptArgs = appendFlag(scriptArgs, "--mode", mode)
			scriptArgs = appendFlag(scriptArgs, "--bench-mode", benchMode)
			scriptArgs = appendFlag(scriptArgs, "--providers", providers)
			scriptArgs = appendBoolFlag(scriptArgs, "--dry-run", dryRun)
			return runDevScript(cmd, commandRunner, "matrix", providerMatrixScript, scriptArgs)
		},
	}
	cmd.Flags().StringVar(&mode, "mode", "", "Action to run per provider: bench | conform (default: bench)")
	cmd.Flags().StringVar(&benchMode, "bench-mode", "", "Benchmark mode passed to sw provider bench (default: generic)")
	cmd.Flags().StringVar(&providers, "providers", "", "Comma-separated list of provider instances (default: auto-discover remote ok instances)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the planned commands without running them")
	return cmd
}
