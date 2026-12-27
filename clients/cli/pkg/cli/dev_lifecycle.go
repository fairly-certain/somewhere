package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func newBoundSandboxStatusCommand(options *globalOptions, commandRunner runner.Runner, short string) *cobra.Command {
	var target, repoDir string
	cmd := &cobra.Command{
		Use:         "status",
		Short:       short,
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var format output.Format
			if options != nil {
				format = options.format
			}
			res, err := readDevStatus(cmd.Context(), commandRunner, target, repoDir)
			if err != nil {
				return printRefusal(cmd, format, err)
			}
			if structured(format) {
				return encodeOutput(cmd.OutOrStdout(), format, res)
			}
			if format == output.Quiet {
				return nil
			}
			if !res.Bound {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "unbound (state file: %s)\n", res.StateFile)
				return err
			}
			base := res.BaseSHA
			if base == "" {
				base = "unknown"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "target=%s repo_dir=%s base=%s state=%s\n", res.Target, res.RepoDir, base, res.StateFile)
			return err
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Override the bound sandbox target")
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside the sandbox (default: ~/workspace/<repo>)")
	return cmd
}

func readDevStatus(ctx context.Context, r runner.Runner, targetOverride, repoDirOverride string) (devStatusResult, error) {
	_, gitDir, _, err := resolveGitContext(ctx, r)
	if err != nil {
		return devStatusResult{}, err
	}
	stateFile := devStatePath(gitDir)
	st, bound, err := loadDevState(stateFile)
	if err != nil {
		return devStatusResult{}, err
	}
	res := devStatusResult{
		Bound:     bound,
		Target:    st.Target,
		RepoDir:   st.RepoDir,
		BaseSHA:   st.BaseSHA,
		StateFile: stateFile,
	}
	if t := strings.TrimSpace(targetOverride); t != "" {
		res.Target = t
		res.Bound = true
	}
	if rd := strings.TrimSpace(repoDirOverride); rd != "" {
		res.RepoDir = rd
	}
	return res, nil
}

func newBoundSandboxDownCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner, short, unboundPrefix string) *cobra.Command {
	var target string
	var dryRun bool
	cmd := &cobra.Command{
		Use:         "down",
		Short:       short,
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var format output.Format
			if options != nil {
				format = options.format
			}
			res, err := performDevDown(cmd, daemon, commandRunner, target, dryRun)
			if err != nil {
				return printRefusal(cmd, format, err)
			}
			if structured(format) {
				return encodeOutput(cmd.OutOrStdout(), format, res)
			}
			if format == output.Quiet {
				return nil
			}
			if !res.Bound {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s: no sandbox bound to this worktree\n", unboundPrefix)
				return nil
			}
			if res.DryRun {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "action=down target=%s state=%s\n", res.Target, res.StateFile)
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "destroyed %s\n", res.Target)
			return err
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Override the bound sandbox target")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print planned actions without calling swd")
	return cmd
}

func performDevDown(cmd *cobra.Command, daemon daemonPaths, r runner.Runner, targetOverride string, dryRun bool) (devDownResult, error) {
	_, gitDir, _, err := resolveGitContext(cmd.Context(), r)
	if err != nil {
		return devDownResult{}, err
	}
	stateFile := devStatePath(gitDir)
	st, bound, err := loadDevState(stateFile)
	if err != nil {
		return devDownResult{}, err
	}
	resolvedTarget := strings.TrimSpace(targetOverride)
	if resolvedTarget != "" {
		bound = true
	} else {
		resolvedTarget = st.Target
	}
	res := devDownResult{Bound: bound, Target: resolvedTarget, StateFile: stateFile, DryRun: dryRun}
	if !bound || dryRun {
		return res, nil
	}
	if err := deleteMachineViaDaemon(cmd, daemon, resolvedTarget); err != nil {
		return res, err
	}
	_ = os.Remove(stateFile)
	_ = os.Remove(devHashManifestPath(gitDir))
	return res, nil
}

func newDevGCCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	var provider string
	var dryRun bool
	cmd := &cobra.Command{
		Use:         "gc",
		Short:       "Destroy orphaned dev sandboxes not bound to any existing local worktree",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := performDevGC(cmd, daemon, commandRunner, provider, dryRun)
			if options != nil && structured(options.format) {
				if encodeErr := encodeOutput(cmd.OutOrStdout(), options.format, res); encodeErr != nil && err == nil {
					return encodeErr
				}
				return err
			}
			if err != nil && len(res.Orphans) == 0 && len(res.Kept) == 0 {
				return err
			}
			out := cmd.OutOrStdout()
			for _, kept := range res.Kept {
				_, _ = fmt.Fprintf(out, "keep %s (worktree: %s)\n", kept.Target, kept.WorktreePath)
			}
			if res.DryRun {
				for _, orphan := range res.Orphans {
					_, _ = fmt.Fprintf(out, "would-destroy %s (%s)\n", orphan.Target, orphan.Reason)
				}
				_, _ = fmt.Fprintf(out, "gc dry-run: kept=%d orphans=%d\n", len(res.Kept), len(res.Orphans))
				return err
			}
			for _, destroyed := range res.Destroyed {
				_, _ = fmt.Fprintf(out, "destroyed %s (%s)\n", destroyed.Target, destroyed.Reason)
			}
			for _, failed := range res.Failed {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "failed %s: %s\n", failed.Target, failed.Error)
			}
			_, _ = fmt.Fprintf(out, "gc: kept=%d destroyed=%d failed=%d\n", len(res.Kept), len(res.Destroyed), len(res.Failed))
			return err
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "Limit garbage collection to a single provider instance")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "List orphaned dev sandboxes without destroying them")
	return cmd
}

func performDevGC(cmd *cobra.Command, daemon daemonPaths, r runner.Runner, providerFilter string, dryRun bool) (devGCResult, error) {
	res := devGCResult{DryRun: dryRun}
	boundTargets := activeWorktreeTargets(cmd.Context(), r)
	view, err := observe(cmd, daemon, "machines", true)
	if err != nil {
		return res, err
	}
	for _, raw := range view.Rows {
		var row struct {
			Current struct {
				Name     string `json:"name"`
				Provider string `json:"provider"`
			} `json:"current"`
			Name     string `json:"name"`
			Provider string `json:"provider"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			continue
		}
		name, prov := row.Name, row.Provider
		if name == "" {
			name, prov = row.Current.Name, row.Current.Provider
		}
		if name == "" {
			continue
		}
		target := name
		if prov != "" && !strings.Contains(name, "/") {
			target = prov + "/" + name
		}
		if providerFilter != "" && prov != providerFilter {
			continue
		}
		if wt, ok := boundTargets[target]; ok {
			res.Kept = append(res.Kept, devGCEntry{Target: target, WorktreePath: wt})
			continue
		}
		if !isDevSandboxName(target) {
			continue
		}
		entry := devGCEntry{Target: target, Reason: "unbound dev sandbox"}
		res.Orphans = append(res.Orphans, entry)
		if dryRun {
			continue
		}
		if delErr := deleteMachineViaDaemon(cmd, daemon, target); delErr != nil {
			entry.Error = delErr.Error()
			res.Failed = append(res.Failed, entry)
		} else {
			res.Destroyed = append(res.Destroyed, entry)
		}
	}
	return res, nil
}

func activeWorktreeTargets(ctx context.Context, r runner.Runner) map[string]string {
	bound := make(map[string]string)
	out, err := r.Run(ctx, runner.Command{Name: "git", Args: []string{"worktree", "list", "--porcelain"}})
	if err != nil {
		return bound
	}
	for line := range strings.SplitSeq(string(out.Stdout), "\n") {
		wt, ok := strings.CutPrefix(strings.TrimSpace(line), "worktree ")
		if !ok || wt == "" {
			continue
		}
		gitOut, err := r.Run(ctx, runner.Command{Name: "git", Dir: wt, Args: []string{"rev-parse", "--git-dir"}})
		if err != nil {
			continue
		}
		gd := strings.TrimSpace(string(gitOut.Stdout))
		if !filepath.IsAbs(gd) {
			gd = filepath.Join(wt, gd)
		}
		if st, ok, err := loadDevState(devStatePath(gd)); err == nil && ok {
			bound[st.Target] = wt
		}
	}
	return bound
}

func newDevSnapshotCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "snapshot",
		Short:       "Manage warm remote development snapshots",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
	}
	cmd.AddCommand(newDevSnapshotRefreshCommand(options, daemon, commandRunner))
	return cmd
}

func newDevSnapshotRefreshCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	var instance, baseInstance, repoDir string
	var dryRun bool
	cmd := &cobra.Command{
		Use:         "refresh",
		Short:       "Rebuild a warm dev snapshot, seed HEAD, warm caches, and update config.toml",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			instance = strings.TrimSpace(instance)
			if instance == "" {
				return clierror.New("SW_USAGE", "--instance is required")
			}
			repoRoot, _, headSHA, err := resolveGitContext(cmd.Context(), commandRunner)
			if err != nil {
				return err
			}
			cfgPath := ""
			if options != nil {
				cfgPath = strings.TrimSpace(options.configPath)
			}
			base, prevSnap := inferSnapshotConfig(cfgPath, instance, baseInstance)
			shortHead := headSHA
			if len(shortHead) > 8 {
				shortHead = shortHead[:8]
			}
			tempTarget := base + "/forge-dev-snap-" + shortHead
			res := devSnapshotRefreshResult{
				Instance:         instance,
				BaseInstance:     base,
				TempTarget:       tempTarget,
				HeadSHA:          headSHA,
				ConfigPath:       cfgPath,
				PreviousSnapshot: prevSnap,
				DryRun:           dryRun,
				Steps: []string{
					fmt.Sprintf("machine.create.v1 %s (instance %s)", tempTarget, base),
					fmt.Sprintf("sync HEAD %s into %s", shortHead, orDefault(repoDir, defaultDevRepoDir(repoRoot))),
					fmt.Sprintf("machine.stop.v1 %s", tempTarget),
					fmt.Sprintf("machine.checkpoint.v1 %s", tempTarget),
					fmt.Sprintf("machine.delete.v1 %s", tempTarget),
				},
			}
			if !dryRun {
				if _, err := submitSimpleOperation[map[string]any](cmd, daemon, capability.MachineCreateV1, map[string]any{
					"machine":  tempTarget,
					"instance": base,
				}); err != nil {
					return err
				}
				_, stopErr := submitSimpleOperation[map[string]any](cmd, daemon, capability.MachineStopV1, map[string]any{
					"machine": tempTarget,
				})
				var cp map[string]any
				var cpErr error
				if stopErr == nil {
					cp, cpErr = submitSimpleOperation[map[string]any](cmd, daemon, capability.MachineCheckpointV1, map[string]any{
						"machine": tempTarget,
					})
				}
				delErr := deleteMachineViaDaemon(cmd, daemon, tempTarget)
				res.TempDestroyed = delErr == nil
				if stopErr != nil {
					return stopErr
				}
				if cpErr != nil {
					return cpErr
				}
				if m, ok := cp["machine"].(map[string]any); ok {
					if capture, ok := m["capture"].(string); ok && strings.TrimSpace(capture) != "" {
						res.NewSnapshot = strings.TrimSpace(capture)
					}
				}
				if res.NewSnapshot == "" {
					if id, ok := cp["checkpoint"].(string); ok {
						res.NewSnapshot = id
					}
				}
				if delErr != nil {
					return delErr
				}
			}
			if options != nil && structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			out := cmd.OutOrStdout()
			if res.DryRun {
				_, _ = fmt.Fprintf(out, "action=snapshot-refresh instance=%s base_instance=%s temp_target=%s head=%s config=%s\n",
					res.Instance, res.BaseInstance, res.TempTarget, res.HeadSHA, res.ConfigPath)
				for i, step := range res.Steps {
					_, _ = fmt.Fprintf(out, "  %d. %s\n", i+1, step)
				}
				return nil
			}
			_, _ = fmt.Fprintf(out, "refreshed %s: from=%s (previous=%s, head=%s, temp_destroyed=%t)\n",
				res.Instance, res.NewSnapshot, res.PreviousSnapshot, res.HeadSHA, res.TempDestroyed)
			return nil
		},
	}
	cmd.Flags().StringVar(&instance, "instance", "", "Target provider instance profile in ~/.config/somewhere/config.toml to update (required)")
	cmd.Flags().StringVar(&baseInstance, "base-instance", "", "Base provider instance for the temporary build VM")
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside the sandbox (default: ~/workspace/<repo>)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the refresh plan without creating VMs or modifying config.toml")
	return cmd
}

func inferSnapshotConfig(cfgPath, instance, explicitBase string) (base, previous string) {
	base = strings.TrimSpace(explicitBase)
	if cfgPath == "" {
		if base == "" {
			base = instance
		}
		return base, ""
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		if base == "" {
			base = instance
		}
		return base, ""
	}
	var doc struct {
		Instances []struct {
			ID            string         `yaml:"id"`
			Kind          string         `yaml:"kind"`
			Configuration map[string]any `yaml:"configuration"`
		} `yaml:"instances"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		if base == "" {
			base = instance
		}
		return base, ""
	}
	var kind string
	for _, inst := range doc.Instances {
		if inst.ID == instance {
			kind = inst.Kind
			if from, ok := inst.Configuration["from"].(string); ok {
				previous = from
			}
		}
	}
	if base == "" && kind != "" {
		for _, inst := range doc.Instances {
			if inst.Kind == kind && inst.ID != instance {
				if _, hasFrom := inst.Configuration["from"]; !hasFrom {
					base = inst.ID
					break
				}
			}
		}
	}
	if base == "" {
		base = instance
	}
	return base, previous
}

func orDefault(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

func appendFlag(args []string, flag, value string) []string {
	if trimmed := strings.TrimSpace(value); trimmed != "" {
		return append(args, flag, trimmed)
	}
	return args
}

func appendIntFlag(args []string, flag string, value int) []string {
	if value > 0 {
		return append(args, flag, strconv.Itoa(value))
	}
	return args
}

func appendBoolFlag(args []string, flag string, value bool) []string {
	if value {
		return append(args, flag)
	}
	return args
}

func runDevScript(cmd *cobra.Command, commandRunner runner.Runner, subcommand, scriptName string, scriptArgs []string) error {
	scriptPath, err := locateDevScript(scriptName)
	if err != nil {
		return err
	}
	env := map[string]string{}
	if os.Getenv("SOMEWHERE_BIN") == "" {
		if self, selfErr := os.Executable(); selfErr == nil && !strings.HasSuffix(self, ".test") {
			env["SOMEWHERE_BIN"] = self
		}
	}
	argv := make([]string, 0, 1+len(scriptArgs))
	argv = append(argv, scriptPath)
	argv = append(argv, scriptArgs...)

	result, err := commandRunner.Run(cmd.Context(), runner.Command{
		Name:        "bash",
		Args:        argv,
		Env:         env,
		Stdin:       cmd.InOrStdin(),
		Stdout:      cmd.OutOrStdout(),
		Stderr:      cmd.ErrOrStderr(),
		Interactive: true,
	})
	if err != nil {
		cliErr := clierror.New("SW_DEV_FAILED", fmt.Sprintf("sw dev %s failed", subcommand)).WithCause(err)
		if result.ExitCode > 0 {
			cliErr = cliErr.WithExitCode(result.ExitCode)
		}
		return cliErr
	}
	return nil
}

func locateDevScript(scriptName string) (string, error) {
	if cwd, err := os.Getwd(); err == nil {
		if path, ok := findDevScriptUpward(cwd, scriptName); ok {
			return path, nil
		}
	}
	if root, err := sdkCheckout(""); err == nil {
		candidate := filepath.Join(root, "tools", "scripts", scriptName)
		if fileExists(candidate) {
			return candidate, nil
		}
	}
	return "", clierror.New(
		"SW_DEV_SCRIPT_NOT_FOUND",
		fmt.Sprintf("could not locate tools/scripts/%s", scriptName),
	).WithHint("Run from a Somewhere checkout or set SOMEWHERE_SDK to the Somewhere repository root.")
}

func findDevScriptUpward(startDir, scriptName string) (string, bool) {
	for dir := startDir; ; dir = filepath.Dir(dir) {
		candidate := filepath.Join(dir, "tools", "scripts", scriptName)
		if fileExists(candidate) {
			return candidate, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
	}
}
