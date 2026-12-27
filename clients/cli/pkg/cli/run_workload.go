package cli

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

type runWorkloadFlags struct {
	where         string
	shards        int
	detach        bool
	allowPayg     bool
	budgetPerHour float64
	instance      string
	keep          bool
	dir           string
	manifestPath  string
	key           string
}

type runWorkloadReceipt struct {
	Mode              string   `json:"mode" yaml:"mode"`
	Workload          string   `json:"workload,omitempty" yaml:"workload,omitempty"`
	Command           []string `json:"command,omitempty" yaml:"command,omitempty"`
	Where             string   `json:"where" yaml:"where"`
	MutationScope     string   `json:"mutation_scope" yaml:"mutation_scope"`
	Stdout            string   `json:"stdout,omitempty" yaml:"stdout,omitempty"`
	Stderr            string   `json:"stderr,omitempty" yaml:"stderr,omitempty"`
	OperationID       string   `json:"operation_id,omitempty" yaml:"operation_id,omitempty"`
	Detached          bool     `json:"detached,omitempty" yaml:"detached,omitempty"`
	Instance          string   `json:"instance,omitempty" yaml:"instance,omitempty"`
	EnsuredServices   []string `json:"ensured_services,omitempty" yaml:"ensured_services,omitempty"`
	VerifiedArtifacts []string `json:"verified_artifacts,omitempty" yaml:"verified_artifacts,omitempty"`
}

func renderLocalRunList(cmd *cobra.Command, options *globalOptions, flags runWorkloadFlags) error {
	workDir := strings.TrimSpace(flags.dir)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	_, workloads, err := lookupDeclaredWorkload(workDir, flags.manifestPath, "")
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	pkgScripts := readPackageJSONScripts(filepath.Join(workDir, "package.json"))
	scriptNames := make([]string, 0, len(pkgScripts))
	for name := range pkgScripts {
		scriptNames = append(scriptNames, name)
	}
	sort.Strings(scriptNames)
	type localRunList struct {
		Dir       string            `json:"dir" yaml:"dir"`
		Workloads []string          `json:"workloads" yaml:"workloads"`
		Scripts   map[string]string `json:"scripts,omitempty" yaml:"scripts,omitempty"`
	}
	doc := localRunList{
		Dir:       workDir,
		Workloads: workloads,
		Scripts:   pkgScripts,
	}
	if doc.Workloads == nil {
		doc.Workloads = []string{}
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, doc)
	}
	if options.format == output.Quiet {
		return nil
	}
	out := cmd.OutOrStdout()
	if len(workloads) == 0 && len(scriptNames) == 0 {
		_, err := fmt.Fprintln(out, "No declared workloads or package.json scripts found.")
		return err
	}
	if len(workloads) > 0 {
		if _, err := fmt.Fprintln(out, "Workloads:"); err != nil {
			return err
		}
		for _, w := range workloads {
			if _, err := fmt.Fprintf(out, "  %s\n", w); err != nil {
				return err
			}
		}
	}
	if len(scriptNames) > 0 {
		if _, err := fmt.Fprintln(out, "package.json scripts:"); err != nil {
			return err
		}
		for _, s := range scriptNames {
			if _, err := fmt.Fprintf(out, "  %s\t%s\n", s, pkgScripts[s]); err != nil {
				return err
			}
		}
	}
	return nil
}

func isLegacyPackageScriptInvocation(cmd *cobra.Command, args []string, installIfNeeded, listScripts, plain bool) bool {
	dash := cmd.ArgsLenAtDash()
	pre := args
	if dash >= 0 {
		pre = args[:dash]
	}
	if len(pre) < 2 {
		return false
	}
	if installIfNeeded || listScripts || plain {
		return true
	}
	manifest, err := loadEmbeddedRepoManifest()
	if err != nil {
		return false
	}
	_, err = manifest.Resolve(pre[1])
	return err == nil
}

func executeStrictRun(
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	execRunner runner.Runner,
	flags runWorkloadFlags,
	args []string,
) error {
	if execRunner == nil {
		execRunner = runner.ExecRunner{}
	}
	dash := cmd.ArgsLenAtDash()
	if dash == 0 {
		return runRawArgvCommand(cmd, options, daemon, execRunner, flags, args)
	}
	if dash > 0 {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_USAGE",
			"cannot combine a workload name with `-- <argv...>`; pass either `run <workload>` or `run -- <argv...>`",
		))
	}
	if len(args) == 0 {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_USAGE",
			"specify a declared workload (`run <workload>`) or a raw command after `--` (`run -- <argv...>`)",
		))
	}
	if len(args) > 1 {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_USAGE",
			fmt.Sprintf("raw commands must follow `--`: run -- %s", strings.Join(args, " ")),
		))
	}
	return runDeclaredWorkload(cmd, options, daemon, execRunner, flags, strings.TrimSpace(args[0]))
}

func runRawArgvCommand(
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	execRunner runner.Runner,
	flags runWorkloadFlags,
	argv []string,
) error {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_USAGE",
			"a command is required after `--` (e.g. `run -- cargo test`)",
		))
	}
	where, err := normalizeRunWhere(flags.where, "local")
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if (flags.shards > 0 || cmd.Flags().Changed("shards")) && (where == "local" || where == "inplace") {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_RUN_SHARDS_INPLACE",
			"--shards cannot be used with in-place execution; pass --where auto or --where remote",
		))
	}
	if where == "local" || where == "inplace" {
		if flags.detach {
			return printRefusal(cmd, options.format, clierror.New(
				"SW_RUN_DETACH_INPLACE",
				"--detach is only supported for durable daemon runs (--where auto|remote or declared workloads)",
			))
		}
		stdoutText, stderrText, runErr := runLocalCommandForFormat(cmd, options.format, execRunner, argv, strings.TrimSpace(flags.dir), nil, "command")
		if runErr != nil {
			return printRefusal(cmd, options.format, runErr)
		}
		return renderRunWorkloadReceipt(cmd, options, runWorkloadReceipt{
			Mode:          "raw",
			Command:       argv,
			Where:         "local",
			MutationScope: "in-place",
			Stdout:        stdoutText,
			Stderr:        stderrText,
		})
	}
	def := &resolvedWorkloadDef{cmd: argv, where: where}
	return dispatchDurableOffloadRun(cmd, options, daemon, execRunner, flags, "", def, where)
}

func runDeclaredWorkload(
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	execRunner runner.Runner,
	flags runWorkloadFlags,
	workloadName string,
) error {
	workDir := strings.TrimSpace(flags.dir)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}

	resolved, declared, err := lookupDeclaredWorkload(workDir, flags.manifestPath, workloadName)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if resolved == nil {
		msg := fmt.Sprintf("workload %q is not declared", workloadName)
		if len(declared) > 0 {
			msg += fmt.Sprintf(" (declared workloads: %s)", strings.Join(declared, ", "))
		} else {
			msg += " (no workloads declared in somewhere.toml or .somewhere/workloads.yaml)"
		}
		return printRefusal(cmd, options.format, clierror.New("SW_RUN_WORKLOAD_UNKNOWN", msg).
			WithHint("Use `run -- <command...>` to execute a raw command in-place."))
	}

	where, err := normalizeRunWhere(flags.where, cmpOr(resolved.where, "auto"))
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	effectiveShards := flags.shards
	if effectiveShards <= 0 && resolved.shards > 0 {
		effectiveShards = resolved.shards
	}
	if (effectiveShards > 1 || (cmd.Flags().Changed("shards") && flags.shards > 0)) && (where == "local" || where == "inplace") {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_RUN_SHARDS_INPLACE",
			"--shards cannot be used with in-place execution; pass --where auto or --where remote",
		))
	}

	if where == "inplace" {
		if flags.detach {
			return printRefusal(cmd, options.format, clierror.New(
				"SW_RUN_DETACH_INPLACE",
				"--detach is only supported for durable daemon runs",
			))
		}
		var ensured []string
		effReq := config.EffectiveRequires(config.ProjectManifest{Workspace: resolved.workspace, Requires: resolved.requires})
		if config.RequiresTrustApproval(effReq, "") || (len(resolved.needs) > 0 && len(resolved.services) > 0) {
			access, openErr := daemon.openAtDir(cmd, workDir)
			if openErr != nil {
				return printRefusal(cmd, options.format, openErr)
			}
			boundMachine := resolveBoundProjectMachine(cmd.Context(), access, options, resolved)
			ensured, err = applyWorkloadTrustAndServicesPlan(cmd, options, access, resolved, workDir, boundMachine)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
		}
		execDir := resolveLocalWorkloadDir(workDir, resolved.projectRoot, resolved.cwd)
		if err := runLocalCommand(cmd, execRunner, resolved.cmd, execDir, resolved.env, fmt.Sprintf("workload %q", workloadName)); err != nil {
			return printRefusal(cmd, options.format, err)
		}
		artifactBase := cmpOr(resolved.projectRoot, workDir)
		verified, artErr := verifyRunArtifacts(contract.Operation{}, resolved.artifacts, artifactBase, true)
		if artErr != nil {
			return printRefusal(cmd, options.format, artErr)
		}
		return renderRunWorkloadReceipt(cmd, options, runWorkloadReceipt{
			Mode:              "workload",
			Workload:          workloadName,
			Command:           resolved.cmd,
			Where:             "inplace",
			MutationScope:     "in-place",
			EnsuredServices:   ensured,
			VerifiedArtifacts: verified,
		})
	}

	return dispatchDurableOffloadRun(cmd, options, daemon, execRunner, flags, workloadName, resolved, where)
}

type resolvedWorkloadDef struct {
	cmd            []string
	cwd            string
	env            map[string]string
	where          string
	needs          []string
	services       map[string]config.ProjectService
	workspace      config.ProjectWorkspace
	requires       config.ProjectRequires
	projectRoot    string
	artifacts      []string
	memoryMiB      uint64
	shards         int
	timeoutSeconds uint32
}

func lookupDeclaredWorkload(workDir, manifestPath, workloadName string) (*resolvedWorkloadDef, []string, error) {
	if strings.TrimSpace(manifestPath) == "" {
		discovered, err := config.DiscoverProjectManifest(workDir)
		if err != nil {
			return nil, nil, err
		}
		if discovered != nil && discovered.Kind == config.ProjectSourceTOML {
			pm, err := config.LoadProjectManifest(discovered.Path)
			if err != nil {
				return nil, nil, err
			}
			var names []string
			for k := range pm.Workloads {
				names = append(names, k)
			}
			sort.Strings(names)
			wl, ok := pm.Workloads[workloadName]
			if !ok {
				return nil, names, nil
			}
			mergedEnv := make(map[string]string, len(pm.Workspace.Env)+len(wl.Env))
			maps.Copy(mergedEnv, pm.Workspace.Env)
			maps.Copy(mergedEnv, wl.Env)
			cwd := strings.TrimSpace(wl.Cwd)
			if cwd == "" {
				cwd = strings.TrimSpace(pm.Workspace.Workdir)
			}
			def := &resolvedWorkloadDef{
				cmd:         append([]string(nil), wl.Cmd...),
				cwd:         cwd,
				env:         mergedEnv,
				where:       wl.Where,
				needs:       append([]string(nil), wl.Needs...),
				services:    pm.Services,
				workspace:   pm.Workspace,
				requires:    pm.Requires,
				projectRoot: discovered.Root,
				artifacts:   append([]string(nil), wl.Artifacts...),
			}
			if wl.MemoryMiB != nil {
				def.memoryMiB = *wl.MemoryMiB
			}
			if wl.Shards != nil {
				def.shards = int(*wl.Shards)
			}
			if wl.TimeoutSeconds != nil {
				def.timeoutSeconds = *wl.TimeoutSeconds
			}
			return def, names, nil
		}
	}

	// Compatibility fallback to .somewhere/workloads.yaml.
	var ym *workloadManifest
	if strings.TrimSpace(manifestPath) != "" {
		var err error
		ym, err = loadWorkloadManifest(manifestPath)
		if err != nil {
			return nil, nil, err
		}
	} else if foundPath, ok, err := discoverWorkloadManifest(workDir); err == nil && ok {
		ym, err = loadWorkloadManifest(foundPath)
		if err != nil {
			return nil, nil, err
		}
	}
	if ym == nil {
		return nil, nil, nil
	}
	var names []string
	for k := range ym.Workloads {
		names = append(names, k)
	}
	sort.Strings(names)
	spec, ok := ym.Workloads[workloadName]
	if !ok {
		return nil, names, nil
	}
	words, err := config.SplitCommandWords(spec.Command)
	if err != nil || len(words) == 0 {
		return nil, nil, clierror.New(
			"SW_CONFIG_VALIDATION_FAILED",
			fmt.Sprintf("workload %q has an invalid command string %q: %v", workloadName, spec.Command, err),
		)
	}
	var mem uint64
	if spec.MemoryMiB > 0 {
		mem = uint64(spec.MemoryMiB)
	}
	def := &resolvedWorkloadDef{
		cmd:       words,
		where:     "auto",
		artifacts: append([]string(nil), spec.Artifacts...),
		memoryMiB: mem,
		shards:    spec.Shards,
	}
	// Never let --manifest bypass an enclosing somewhere.toml's [requires] trust gate
	// or swallow ambiguous/invalid project manifest discovery errors on either directory.
	var enclosingDisc *config.DiscoveredProject
	if strings.TrimSpace(manifestPath) != "" {
		absManifest, absErr := filepath.Abs(manifestPath)
		if absErr != nil {
			return nil, nil, absErr
		}
		disc, discErr := config.DiscoverProjectManifest(filepath.Dir(absManifest))
		if discErr != nil {
			return nil, nil, discErr
		}
		if disc != nil && disc.Kind == config.ProjectSourceTOML {
			enclosingDisc = disc
		}
	}
	workDisc, workDiscErr := config.DiscoverProjectManifest(workDir)
	if workDiscErr != nil {
		return nil, nil, workDiscErr
	}
	if enclosingDisc == nil && workDisc != nil && workDisc.Kind == config.ProjectSourceTOML {
		enclosingDisc = workDisc
	}
	if enclosingDisc != nil {
		pm, pmErr := config.LoadProjectManifest(enclosingDisc.Path)
		if pmErr != nil {
			return nil, nil, pmErr
		}
		def.requires = pm.Requires
		def.projectRoot = enclosingDisc.Root
		def.workspace = pm.Workspace
		def.services = pm.Services
	}
	return def, names, nil
}

func dispatchDurableOffloadRun(
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	execRunner runner.Runner,
	flags runWorkloadFlags,
	workloadName string,
	def *resolvedWorkloadDef,
	where string,
) error {
	workDir := strings.TrimSpace(flags.dir)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}

	access, err := daemon.openAtDir(cmd, workDir)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}

	effectiveShards := flags.shards
	if effectiveShards <= 0 && def.shards > 0 {
		effectiveShards = def.shards
	}

	workspaceMachine := resolveBoundProjectMachine(cmd.Context(), access, options, def)
	if where == "workspace" && workspaceMachine == "" {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_RUN_WORKSPACE_NOT_FOUND",
			"no running project workspace machine found for --where workspace; run `up` first",
		))
	}

	ensured, err := applyWorkloadTrustAndServicesPlan(cmd, options, access, def, workDir, workspaceMachine)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}

	// Only auto-bind the local synced workspace machine for offload.run.v1 when
	// explicitly requested (--where workspace) or when running a single-shard
	// non-remote workload, so explicit multi-shard / remote workloads fan out
	// across ephemeral remote sandboxes as intended.
	offloadMachine := ""
	if workspaceMachine != "" && (where == "workspace" || (where != "remote" && effectiveShards <= 1)) {
		offloadMachine = workspaceMachine
	}

	offloadMode := where
	if offloadMode == "workspace" {
		offloadMode = "remote"
	}
	args := map[string]any{
		"command": def.cmd,
		"keep":    flags.keep,
		"mode":    offloadMode,
	}
	if workloadName != "" {
		args["workload"] = workloadName
	}
	if offloadMachine != "" {
		args["machine"] = offloadMachine
		if checkoutDir := resolveBoundRemoteCheckoutDir(def); checkoutDir != "" {
			args["checkout_dir"] = checkoutDir
		}
		if guestCwd := resolveBoundRemoteWorkloadCwd(def); guestCwd != "" {
			args["cwd"] = guestCwd
		}
	} else if relCwd := resolveEphemeralRemoteWorkloadCwd(def); relCwd != "" {
		args["cwd"] = relCwd
	}
	if len(def.artifacts) > 0 {
		args["artifacts"] = def.artifacts
	}
	if len(def.env) > 0 {
		args["env"] = def.env
	}
	if def.timeoutSeconds > 0 {
		args["timeout_seconds"] = def.timeoutSeconds
	}
	if strings.TrimSpace(flags.instance) != "" {
		args["instance"] = strings.TrimSpace(flags.instance)
	}
	if effectiveShards > 0 {
		args["shards"] = effectiveShards
	}
	if def.memoryMiB > 0 {
		args["memory_mib"] = def.memoryMiB
	}
	if flags.allowPayg {
		args["allow_payg"] = true
	}
	if cmd.Flags().Changed("budget-per-hour") {
		args["budget_per_hour"] = flags.budgetPerHour
	}

	key := strings.TrimSpace(flags.key)
	explicit := key != ""
	if !explicit {
		key, err = newIntentKey()
		if err != nil {
			return err
		}
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capability.OffloadRunV1, key, explicit, args)
	if err != nil {
		return printRefusal(cmd, options.format, refusedAt(err))
	}
	if terminal(op.State) && op.State != contract.OperationStateSucceeded {
		return printRefusal(cmd, options.format, operationFailureErrorWithExitCode(cmd.Context(), access.client, op))
	}

	if flags.detach {
		return renderRunWorkloadReceipt(cmd, options, runWorkloadReceipt{
			Mode:            runModeLabel(workloadName),
			Workload:        workloadName,
			Command:         def.cmd,
			Where:           where,
			MutationScope:   "isolated (detached)",
			OperationID:     op.ID,
			Detached:        true,
			EnsuredServices: ensured,
		})
	}

	settled := op
	if !terminal(op.State) {
		settled, err = followWithTwoStageInterrupt(
			cmd.Context(), cmd, access.client, op.ID, authority, streamEntries(cmd, options.format),
			func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
				if interaction == nil {
					return askInTerminal(cmd, access.client, waiting, attempt)
				}
				return answerInteractionInTerminal(cmd, access.client, waiting, attempt, interaction)
			},
		)
		if err != nil {
			return printRefusal(cmd, options.format, refusedAt(err))
		}
	}
	if settled.State != contract.OperationStateSucceeded {
		return printRefusal(cmd, options.format, operationFailureErrorWithExitCode(cmd.Context(), access.client, settled))
	}

	// A retained run output that lost `decision` inline is read back from its evidence;
	// fail closed if hydration or decoding fails so a reclaimed failure never reports exit 0.
	settled, err = access.client.hydrateOperation(cmd.Context(), settled, "decision")
	if err != nil {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_RUN_OUTPUT_UNAVAILABLE",
			fmt.Sprintf("could not read retained run output: %v", err),
		).WithOperation(settled.ID).WithHint(fmt.Sprintf("Check `sw operation follow %s` or re-run with a fresh `--key`.", settled.ID)).WithCause(err))
	}
	if settled.Result != nil {
		if ref, _ := (*settled.Result)["output_artifact"].(string); ref != "" {
			return printRefusal(cmd, options.format, clierror.New(
				"SW_RUN_OUTPUT_UNAVAILABLE",
				fmt.Sprintf("retained run output %s is empty or unavailable", ref),
			).WithOperation(settled.ID).WithHint(fmt.Sprintf("Check `sw operation follow %s` or re-run with a fresh `--key`.", settled.ID)))
		}
	}

	var out offloadRunResult
	if err := settledFlatResult(cmd.Context(), access.client, settled, &out); err != nil {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_RUN_OUTPUT_UNAVAILABLE",
			fmt.Sprintf("could not decode run output: %v", err),
		).WithOperation(settled.ID).WithCause(err))
	}

	scope := "isolated (only declared artifacts returned)"
	localInplace := false
	if out.Decision == "local" {
		scope = "in-place"
		localInplace = true
		execDir := resolveLocalWorkloadDir(workDir, def.projectRoot, def.cwd)
		label := "command"
		if workloadName != "" {
			label = fmt.Sprintf("workload %q", workloadName)
		}
		if err := runLocalCommand(cmd, execRunner, def.cmd, execDir, def.env, label); err != nil {
			return printRefusal(cmd, options.format, err)
		}
	} else if exitCode, hasNonZero := extractNonZeroExitStatus(out, settled.Result); hasNonZero {
		label := "command"
		if workloadName != "" {
			label = fmt.Sprintf("workload %q", workloadName)
		}
		return printRefusal(cmd, options.format, clierror.New(
			"SW_RUN_FAILED",
			fmt.Sprintf("%s exited with status %d", label, exitCode),
		).WithExitCode(exitCode))
	}

	artifactBase := cmpOr(def.projectRoot, workDir)
	verified, _, err := verifyRunArtifactsWithOptions(cmd.Context(), settled, def.artifacts, artifactBase, localInplace, false, access.client.openOffloadArtifact)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	return renderRunWorkloadReceipt(cmd, options, runWorkloadReceipt{
		Mode:              runModeLabel(workloadName),
		Workload:          workloadName,
		Command:           def.cmd,
		Where:             where,
		MutationScope:     scope,
		OperationID:       settled.ID,
		Instance:          out.Instance,
		EnsuredServices:   ensured,
		VerifiedArtifacts: verified,
	})
}
