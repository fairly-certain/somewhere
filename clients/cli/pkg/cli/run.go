package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/internal/tui/repositorypicker"
	"github.com/fairly-certain/somewhere/clients/cli/internal/tui/scriptpicker"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

type ScriptPicker func(context.Context, scriptpicker.RunOptions) (scriptpicker.Result, error)

// exitCancelled is the status a picker cancel exits with, the shell convention
// for an interrupt (as fzf uses), so scripts can tell it from a failure.
const exitCancelled = 130

const maxPackageJSONSize = 2 << 20

var packageLockfiles = []struct{ manager, name string }{
	{"pnpm", "pnpm-lock.yaml"}, {"yarn", "yarn.lock"}, {"npm", "package-lock.json"}, {"bun", "bun.lock"}, {"bun", "bun.lockb"},
}

type daemonScriptTarget struct {
	cliScriptTarget
	qualified string
	lockfile  string
}

func newRunCommand(options *globalOptions, daemon daemonPaths, picker ScriptPicker, execRunner runner.Runner) *cobra.Command {
	installIfNeeded := false
	listScripts := false
	plain := false
	tailLines := 0
	logFile := ""
	maxBytes := 0
	var wf runWorkloadFlags
	command := &cobra.Command{
		Use:   "run [workload] [-- <argv...>]",
		Short: "Run a declared workload, raw command (-- <argv...>), or package.json script",
		Args:  cobra.ArbitraryArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		ValidArgsFunction: func(cmd *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
			ctx, cancel := completionContext(cmd)
			defer cancel()
			access, err := daemon.open(cmd)
			if err != nil {
				return staticRunCompletion(args), cobra.ShellCompDirectiveNoFileComp
			}
			localHost := localHostName(options.config)
			switch len(args) {
			case 0:
				view, err := access.machines(ctx)
				if err != nil {
					return nil, cobra.ShellCompDirectiveError
				}
				localRows, _ := view.localRows()
				values := make([]string, 0, len(localRows))
				for _, row := range localRows {
					var sum *machineSummaryRow
					if s, ok := view.summaryFor(row); ok {
						sum = &s
					}
					values = append(values, row.Fleet.Name+"\t"+machineCompletionDesc(row, sum))
				}
				return values, cobra.ShellCompDirectiveNoFileComp
			case 1:
				values := []string{"frontend\tfrontends/frontend", "api\tservices/api"}
				// A sleeping machine stays asleep; offer the aliases alone.
				targets, err := daemonOpenTargets(ctx, access, localHost, args[0], false)
				if err != nil {
					return values, cobra.ShellCompDirectiveNoFileComp
				}
				for _, target := range targets {
					values = append(values, target.Repository+"\t"+target.Category)
				}
				return values, cobra.ShellCompDirectiveNoFileComp
			case 2:
				target, err := daemonPackageScripts(ctx, access, localHost, args[0], args[1], false)
				if err != nil {
					return []string{"scripts\tlist available scripts"}, cobra.ShellCompDirectiveNoFileComp
				}
				values := []string{"scripts\tlist available scripts"}
				for _, script := range target.Scripts {
					values = append(values, script.Name+"\t"+script.Command)
				}
				return values, cobra.ShellCompDirectiveNoFileComp
			default:
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isLegacyPackageScriptInvocation(cmd, args, installIfNeeded, listScripts, plain) {
				if listScripts {
					return renderLocalRunList(cmd, options, wf)
				}
				return executeStrictRun(cmd, options, daemon, execRunner, wf, args)
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			localHost := localHostName(options.config)
			target, err := daemonPackageScripts(cmd.Context(), access, localHost, args[0], args[1], true)
			if err != nil {
				return err
			}
			requestedScript := ""
			if len(args) >= 3 {
				requestedScript = args[2]
			}
			if listScripts || (requestedScript == "scripts" && len(args) == 3) {
				return renderPackageScripts(cmd, options.format, target.cliScriptTarget)
			}
			if requestedScript == "" {
				if len(target.Scripts) == 0 {
					return clierror.New("SW_SCRIPT_NONE", fmt.Sprintf("package.json in %q declares no scripts", target.Repository))
				}
				if plain {
					requestedScript, err = selectPackageScript(cmd, target.Scripts)
					if err != nil {
						return err
					}
				} else {
					if !repositorypicker.IsTerminal(cmd.InOrStdin(), cmd.ErrOrStderr()) {
						return clierror.New("SW_SCRIPT_TTY_REQUIRED", "interactive script selection requires a terminal; pass a script, scripts, --list, or --plain")
					}
					if picker == nil {
						return clierror.New("SW_SCRIPT_PICKER_UNAVAILABLE", "package script picker is unavailable")
					}
					selection, pickErr := picker(cmd.Context(), scriptpicker.RunOptions{
						Options: scriptpicker.Options{Machine: target.Machine, Repository: target.Repository, Scripts: target.Scripts, NoColor: options.noColor || os.Getenv("NO_COLOR") != ""},
						Input:   cmd.InOrStdin(), Output: cmd.ErrOrStderr(),
					})
					if pickErr != nil {
						if errors.Is(pickErr, scriptpicker.ErrCancelled) {
							return clierror.New("SW_SCRIPT_CANCELLED", "package script selection cancelled").WithQuiet().WithExitCode(exitCancelled)
						}
						return clierror.New("SW_SCRIPT_PICKER_FAILED", "package script picker failed").WithCause(pickErr)
					}
					requestedScript = selection.Script
				}
			}
			passthrough := []string(nil)
			if len(args) > 3 {
				passthrough = append(passthrough, args[3:]...)
			}
			budget := execOutputBudget{TailLines: tailLines, LogFile: logFile, MaxBytes: maxBytes}
			var bufOut, bufErr bytes.Buffer
			scriptOut := cmd.OutOrStdout()
			scriptErr := cmd.ErrOrStderr()
			if structured(options.format) {
				scriptOut = cmd.ErrOrStderr()
			} else if budget.active() {
				scriptOut = &bufOut
				scriptErr = &bufErr
			}
			if !options.quiet && options.format != output.Quiet {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %s %s %s (%s; dependencies: %s)\n", target.Machine, target.Repository, requestedScript, target.PackageManager, target.DependencyState)
			}
			result, err := runDaemonPackageScript(cmd.Context(), access, localHost, target, requestedScript, passthrough, installIfNeeded, !structured(options.format) && !budget.active(), cmd.InOrStdin(), scriptOut, scriptErr)
			if !structured(options.format) && budget.active() {
				exitCode := 0
				if err != nil {
					exitCode = clierror.ExitCode(err)
				}
				if budgetErr := applyOutputBudget(bufOut.String(), bufErr.String(), "run-"+requestedScript, exitCode, budget, cmd.OutOrStdout(), cmd.ErrOrStderr()); budgetErr != nil && err == nil {
					return budgetErr
				}
			}
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			if shouldPrintStatusBanner(options, cmd.OutOrStdout()) {
				_, err = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %s completed in %s\n", result.Script, result.Repository)
			}
			return err
		},
	}
	command.Flags().StringVar(&wf.where, "where", "", "Execution placement: auto, local, or remote")
	command.Flags().IntVar(&wf.shards, "shards", 0, "Parallel shard count (forbidden on in-place runs)")
	command.Flags().BoolVar(&wf.detach, "detach", false, "Leave offload.run.v1 running and print its OperationId")
	command.Flags().BoolVar(&wf.allowPayg, "allow-payg", false, "Approve pay-as-you-go cloud spend")
	command.Flags().Float64Var(&wf.budgetPerHour, "budget-per-hour", 0, "Maximum hourly spend in provider currency")
	command.Flags().StringVar(&wf.instance, "instance", "", "Explicit provider instance override")
	command.Flags().BoolVar(&wf.keep, "keep", false, "Keep ephemeral sandbox running after workload completes")
	command.Flags().StringVar(&wf.dir, "dir", "", "Working directory (default: current directory)")
	command.Flags().StringVar(&wf.manifestPath, "manifest", "", "Explicit path to .somewhere/workloads.yaml")
	command.Flags().StringVar(&wf.key, "key", "", "Explicit Intent key for offload.run.v1")
	command.Flags().BoolVar(&installIfNeeded, "install-if-needed", false, "Install locked dependencies when missing or stale")
	command.Flags().BoolVar(&listScripts, "list", false, "List declared package scripts without running one")
	command.Flags().BoolVar(&plain, "plain", false, "Use the line-oriented script selector")
	command.Flags().IntVar(&tailLines, "tail", 0, "Emit only the last N lines of script output")
	command.Flags().StringVar(&logFile, "log-file", "", "Write full script output to this host file path")
	command.Flags().IntVar(&maxBytes, "max-bytes", 0, "Spill script output exceeding N bytes to a host log file and emit only the tail")
	return command
}

func staticRunCompletion(args []string) []string {
	switch len(args) {
	case 1:
		manifest, err := loadEmbeddedRepoManifest()
		if err != nil {
			return nil
		}
		entries := manifest.Entries()
		out := make([]string, 0, len(entries))
		for _, entry := range entries {
			out = append(out, path.Base(entry.Path)+"\t"+entry.Path)
		}
		return out
	case 2:
		return []string{"scripts\tlist available scripts"}
	default:
		return nil
	}
}

func daemonPackageScripts(ctx context.Context, access daemonAccess, localHost, machineName, repositoryName string, allowWake bool) (daemonScriptTarget, error) {
	row, err := ensureDaemonMachine(ctx, access, localHost, "", machineName, allowWake)
	if err != nil {
		return daemonScriptTarget{}, err
	}
	manifest, err := loadEmbeddedRepoManifest()
	if err != nil {
		return daemonScriptTarget{}, err
	}
	entry, err := resolveRepoEntry(manifest, repositoryName)
	if err != nil {
		return daemonScriptTarget{}, err
	}
	linuxPath := path.Join("/home/dev/stack", entry.Path)
	manifestPath := path.Join(linuxPath, "package.json")
	statPaths := []string{linuxPath, manifestPath, path.Join(linuxPath, "node_modules")}
	for _, c := range packageLockfiles {
		statPaths = append(statPaths, path.Join(linuxPath, c.name))
	}
	statRes, statErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   row.Machine,
		Argv:      append([]string{"stat", "-c", "%Y %f %n"}, statPaths...),
		LocalHost: localHost,
	})
	if statErr != nil {
		return daemonScriptTarget{}, clierror.New("SW_SCRIPT_DEPENDENCY_CHECK_FAILED", "cannot inspect the repository in the guest").WithCause(statErr)
	}
	if statRes.Status != 0 && statRes.Status != 1 {
		return daemonScriptTarget{}, clierror.New("SW_SCRIPT_DEPENDENCY_CHECK_FAILED", "cannot inspect the repository in the guest")
	}
	type statEntry struct {
		dir, regular bool
		modified     int64
	}
	entries := make(map[string]statEntry, len(statPaths))
	for _, line := range strings.Split(statRes.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, " ", 3)
		if len(fields) != 3 {
			continue
		}
		modified, tErr := strconv.ParseInt(fields[0], 10, 64)
		mode, mErr := strconv.ParseUint(fields[1], 16, 32)
		if tErr != nil || mErr != nil {
			continue
		}
		entries[fields[2]] = statEntry{dir: mode&0o170000 == 0o040000, regular: mode&0o170000 == 0o100000, modified: modified}
	}
	if root, present := entries[linuxPath]; !present || !root.dir {
		return daemonScriptTarget{}, clierror.New("SW_SCRIPT_REPOSITORY_MISSING", fmt.Sprintf("repository %q is not present in %s", entry.Path, row.Fleet.Name))
	}
	pkgRes, pkgErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:   row.Machine,
		Argv:      []string{"head", "-c", strconv.Itoa(maxPackageJSONSize + 1), manifestPath},
		LocalHost: localHost,
	})
	if pkgErr != nil || pkgRes.Status != 0 {
		return daemonScriptTarget{}, clierror.New("SW_SCRIPT_PACKAGE_MISSING", fmt.Sprintf("repository %q has no readable package.json", entry.Path)).WithCause(pkgErr)
	}
	if len(pkgRes.Stdout) > maxPackageJSONSize {
		return daemonScriptTarget{}, clierror.New("SW_SCRIPT_PACKAGE_INVALID", fmt.Sprintf("cannot safely read package.json in %q", entry.Path))
	}
	var pkg struct {
		PackageManager string            `json:"packageManager"`
		Scripts        map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(pkgRes.Stdout), &pkg); err != nil {
		return daemonScriptTarget{}, clierror.New("SW_SCRIPT_PACKAGE_INVALID", fmt.Sprintf("package.json in %q is invalid", entry.Path)).WithCause(err)
	}
	manager := ""
	if pkg.PackageManager != "" {
		manager, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(pkg.PackageManager)), "@")
		if manager != "pnpm" && manager != "npm" && manager != "yarn" && manager != "bun" {
			return daemonScriptTarget{}, clierror.New("SW_SCRIPT_PACKAGE_MANAGER_INVALID", fmt.Sprintf("unsupported package manager %q", pkg.PackageManager))
		}
	}
	lockfile := ""
	for _, candidate := range packageLockfiles {
		p := path.Join(linuxPath, candidate.name)
		if entries[p].regular {
			if manager == "" {
				manager = candidate.manager
			}
			if manager == candidate.manager && lockfile == "" {
				lockfile = p
			}
		}
	}
	if manager == "" {
		manager = "npm"
	}
	depState, depDetails := "ready", ""
	modules, ok := entries[path.Join(linuxPath, "node_modules")]
	if !ok || !modules.dir {
		depState, depDetails = "missing", "node_modules is missing"
	} else {
		for _, file := range []string{manifestPath, lockfile} {
			if e, present := entries[file]; present && file != "" && e.modified > modules.modified {
				depState, depDetails = "stale", path.Base(file)+" is newer than node_modules"
				break
			}
		}
	}
	scripts := make([]scriptpicker.Script, 0, len(pkg.Scripts))
	for name, cmdStr := range pkg.Scripts {
		if !validPackageScriptName(name) {
			return daemonScriptTarget{}, clierror.New("SW_SCRIPT_PACKAGE_INVALID", fmt.Sprintf("package.json in %q contains an unsafe script name", entry.Path))
		}
		scripts = append(scripts, scriptpicker.Script{Name: name, Command: sanitizeScriptDescription(cmdStr)})
	}
	sort.Slice(scripts, func(i, j int) bool { return scripts[i].Name < scripts[j].Name })
	return daemonScriptTarget{
		cliScriptTarget: cliScriptTarget{
			Machine:           row.Fleet.Name,
			Repository:        entry.Path,
			Path:              linuxPath,
			PackageManager:    manager,
			DependencyState:   depState,
			DependencyDetails: depDetails,
			Scripts:           scripts,
		},
		qualified: row.Machine,
		lockfile:  lockfile,
	}, nil
}

func runDaemonPackageScript(ctx context.Context, access daemonAccess, localHost string, target daemonScriptTarget, script string, passthrough []string, installIfNeeded, allowTTY bool, stdin interface{ Read([]byte) (int, error) }, stdout, stderr interface{ Write([]byte) (int, error) }) (cliScriptResult, error) {
	result := cliScriptResult{
		Machine: target.Machine, Repository: target.Repository, Script: script,
		Arguments: append([]string(nil), passthrough...), PackageManager: target.PackageManager, DependencyState: target.DependencyState,
	}
	found := false
	for _, s := range target.Scripts {
		if s.Name == script {
			found = true
			break
		}
	}
	if !found {
		return result, clierror.New("SW_SCRIPT_NOT_FOUND", fmt.Sprintf("package.json in %q has no script %q", target.Repository, script))
	}
	if target.DependencyState != "ready" {
		if !installIfNeeded {
			return result, clierror.New("SW_SCRIPT_DEPENDENCIES_NOT_READY", target.DependencyDetails).
				WithHint("Re-run with --install-if-needed to install locked dependencies")
		}
		if target.lockfile == "" {
			return result, clierror.New("SW_SCRIPT_LOCKFILE_MISSING", fmt.Sprintf("cannot safely install dependencies in %q without a %s lockfile", target.Repository, target.PackageManager))
		}
		installArgs := daemonPackageInstallArgs(target.PackageManager, target.Path)
		res, err := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:      target.qualified,
			Argv:         append([]string{target.PackageManager}, installArgs...),
			Dir:          target.Path,
			LocalHost:    localHost,
			StdoutWriter: stdout,
			StderrWriter: stderr,
		})
		if err != nil || res.Status != 0 {
			return result, clierror.New("SW_SCRIPT_INSTALL_FAILED", fmt.Sprintf("%s dependency installation failed in %q", target.PackageManager, target.Repository)).WithCause(err)
		}
		result.Installed = true
		result.DependencyState = "ready"
	}
	_, _, isTTY := terminalWindow(stdin)
	runArgs := daemonPackageRunArgs(target.PackageManager, target.Path, script, passthrough)
	res, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:      target.qualified,
		Argv:         append([]string{target.PackageManager}, runArgs...),
		Dir:          target.Path,
		Interactive:  allowTTY && isTTY,
		LocalHost:    localHost,
		StdinReader:  stdin,
		StdoutWriter: stdout,
		StderrWriter: stderr,
	})
	if err != nil || res.Status != 0 {
		return result, clierror.New("SW_SCRIPT_RUN_FAILED", fmt.Sprintf("script %q failed in %q", script, target.Repository)).WithCause(err)
	}
	result.Status = "completed"
	return result, nil
}

func daemonPackageInstallArgs(manager, dir string) []string {
	switch manager {
	case "pnpm":
		return []string{"--dir", dir, "install", "--prefer-offline", "--frozen-lockfile"}
	case "yarn", "bun":
		return []string{"--cwd", dir, "install", "--frozen-lockfile"}
	default:
		return []string{"--prefix", dir, "ci"}
	}
}

func daemonPackageRunArgs(manager, dir, script string, arguments []string) []string {
	var prefix []string
	switch manager {
	case "pnpm":
		prefix = []string{"--dir", dir, "run", script}
	case "yarn", "bun":
		prefix = []string{"--cwd", dir, "run", script}
	default:
		prefix = []string{"--prefix", dir, "run", script}
	}
	if len(arguments) > 0 && manager == "npm" {
		prefix = append(prefix, "--")
	}
	return append(prefix, arguments...)
}

func validPackageScriptName(value string) bool {
	if value == "" || len(value) > 200 {
		return false
	}
	for _, ch := range value {
		if ch < 0x20 || ch == 0x7f {
			return false
		}
	}
	return true
}

func sanitizeScriptDescription(value string) string {
	value = strings.Map(func(ch rune) rune {
		if ch < 0x20 || ch == 0x7f {
			return ' '
		}
		return ch
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) > 500 {
		value = string(runes[:497]) + "..."
	}
	return value
}

func renderPackageScripts(cmd *cobra.Command, format output.Format, target cliScriptTarget) error {
	if structured(format) {
		return encodeOutput(cmd.OutOrStdout(), format, target)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s • %s • %s • dependencies: %s\n", target.Machine, target.Repository, target.PackageManager, target.DependencyState)
	if target.DependencyDetails != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "note: %s\n", target.DependencyDetails)
	}
	writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, "SCRIPT\tCOMMAND")
	for _, script := range target.Scripts {
		_, _ = fmt.Fprintf(writer, "%s\t%s\n", script.Name, script.Command)
	}
	return writer.Flush()
}

func selectPackageScript(cmd *cobra.Command, scripts []scriptpicker.Script) (string, error) {
	if isNonInteractiveCmd(cmd) || isNonTTYStdin(cmd.InOrStdin()) {
		return "", clierror.New("SW_SCRIPT_SELECTION_REQUIRED", "script selection requires an interactive terminal; pass a script or --list")
	}
	reader := bufio.NewReader(cmd.InOrStdin())
	filter := ""
	for {
		matches := make([]scriptpicker.Script, 0, len(scripts))
		for _, script := range scripts {
			if filter == "" || strings.Contains(strings.ToLower(script.Name+" "+script.Command), strings.ToLower(filter)) {
				matches = append(matches, script)
			}
		}
		limit := min(len(matches), 30)
		for index, script := range matches[:limit] {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%d) %s — %s\n", index+1, script.Name, script.Command)
		}
		if len(matches) > limit {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "… %d more; enter a filter to narrow the list\n", len(matches)-limit)
		}
		_, _ = fmt.Fprint(cmd.ErrOrStderr(), "Select a number or enter a script filter (q to cancel): ")
		line, readErr := reader.ReadString('\n')
		if readErr != nil && strings.TrimSpace(line) == "" {
			return "", clierror.New("SW_SCRIPT_SELECTION_REQUIRED", "script selection requires input; pass a script or --list")
		}
		choice := strings.TrimSpace(line)
		if strings.EqualFold(choice, "q") {
			return "", clierror.New("SW_SCRIPT_CANCELLED", "package script selection cancelled").WithQuiet().WithExitCode(exitCancelled)
		}
		if number, parseErr := strconv.Atoi(choice); parseErr == nil {
			if number >= 1 && number <= limit {
				return matches[number-1].Name, nil
			}
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "Selection is outside the displayed range.")
			continue
		}
		filter = choice
	}
}
