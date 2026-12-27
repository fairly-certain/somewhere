package cli

import (
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

func newExecCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var repositoryName, cwd, resultFile, key, scriptPath, logFile, stdinMode string
	var interactive, cleanEnv bool
	var tailLines, maxBytes int
	timeoutFlag := newDurationSecondsFlag(0, "")
	command := &cobra.Command{
		Use:   "exec <machine> [-- <command> [arguments...]]",
		Short: "Run a command inside a running machine through swd",
		Long: "Run a command directly inside a running machine through swd's machine.exec.v1 capability without host shell parsing. " +
			"Machine targets accept <name> (when unique) or <instance>/<name> (for example boat/my-vm). " +
			"Use --repo to select a manifest repository, --cwd for a guest path, --script to stream a local script file without quoting or size limits, " +
			"or -t/--tty to attach an interactive terminal over /v1/terminal/{operation}. " +
			"Supports -o json for structured output, --tail/--log-file/--max-bytes for bounded output, and -q/--quiet to suppress the stderr status banner when scripting. " +
			"Piped input is read to its end and passed to the command. A pipe is waited for however slow it is, and sw says so on stderr after 2 seconds without input. A socket that a parent program left open and that sends nothing for 2 seconds counts as none. Run with --stdin none when the command takes no input (also accepted as a no-op with --script, which streams the script file and ignores host stdin). " +
			"When starting a background daemon inside a guest, redirect stdio (</dev/null >/tmp/app.log 2>&1 &) so exec returns immediately. " +
			"Never wakes a stopped machine; start it first with sw machine start (or wake).",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(repositoryName) != "" && strings.TrimSpace(cwd) != "" {
				return printRefusal(cmd, options.format, clierror.New("SW_EXEC_TARGET_INVALID", "--repo and --cwd cannot be used together"))
			}
			if interactive && encodedData(options.format) {
				return printRefusal(cmd, options.format, clierror.New("SW_EXEC_OUTPUT_INVALID", "-t/--tty cannot be combined with structured JSON or YAML output"))
			}
			if err := validateExecStdinMode(stdinMode, interactive, scriptPath); err != nil {
				return printRefusal(cmd, options.format, err)
			}
			rawArgv := append([]string(nil), args[1:]...)
			if scriptPath == "" && len(rawArgv) == 0 {
				return printRefusal(cmd, options.format, clierror.New("SW_EXEC_COMMAND_REQUIRED", "a command is required after -- (or pass --script <local-path>)"))
			}
			if len(rawArgv) > 0 && strings.TrimSpace(rawArgv[0]) == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_EXEC_COMMAND_REQUIRED", "a command is required after --"))
			}

			dir := ""
			resolvedRepo := ""
			resolvedCwd := ""
			if strings.TrimSpace(repositoryName) != "" {
				manifest, err := loadEmbeddedRepoManifest()
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				entry, err := resolveRepoEntry(manifest, repositoryName)
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				resolvedRepo = entry.Path
				dir = path.Join("stack", entry.Path)
				resolvedCwd = dir
			} else if cleanCwd := strings.TrimSpace(cwd); cleanCwd != "" {
				if strings.ContainsRune(cleanCwd, 0) {
					return printRefusal(cmd, options.format, clierror.New("SW_EXEC_CWD_INVALID", "--cwd must not contain NUL bytes"))
				}
				resolvedCwd = cleanCwd
				if !strings.HasPrefix(cleanCwd, "/") {
					dir = cleanCwd
				}
			}

			stdinOpts := execStdinOptions{
				nonInteractive: isNonInteractiveCmd(cmd),
				nextCommand:    execStdinNoneCommand(cmd, args[0], rawArgv),
			}
			prepared, err := prepareExecInputWithOptions(cmd.Context(), rawArgv, dir, scriptPath, cleanEnv, interactive, cmd.InOrStdin(), stdinMode, stdinOpts, func() {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: the command has not started: still waiting for standard input to send something or close, after %s (--stdin none starts it without input)\n", execStdinFirstByteWait)
			})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if prepared.Unclaimed != nil && !options.quiet && options.format != "quiet" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: standard input is a socket that sent nothing for %s; starting the command without input (--stdin wait waits for it, --stdin none skips this wait)\n", execStdinFirstByteWait)
			}
			argv := prepared.Argv
			if strings.HasPrefix(resolvedCwd, "/") {
				// Preserve exact argv without shell expansion while honouring an absolute guest cwd.
				argv = append([]string{"/bin/sh", "-c", `cd "$1" && shift && exec "$@"`, "--", resolvedCwd}, argv...)
			}

			if shouldPrintStatusBanner(options, cmd.OutOrStdout()) {
				target := "home"
				if resolvedRepo != "" {
					target = "repository " + resolvedRepo
				} else if resolvedCwd != "" {
					target = resolvedCwd
				}
				label := argv[0]
				if len(rawArgv) > 0 {
					label = rawArgv[0]
				} else if scriptPath != "" {
					label = scriptPath
				}
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: exec %s in %s (%s)\n", label, args[0], target)
			}

			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}

			budget := execOutputBudget{
				TailLines: tailLines,
				LogFile:   logFile,
				MaxBytes:  maxBytes,
			}
			bufferOutput := encodedData(options.format) || budget.active()
			var stdoutW, stderrW io.Writer
			if !bufferOutput {
				stdoutW = cmd.OutOrStdout()
				stderrW = cmd.ErrOrStderr()
			}

			started := time.Now()
			execReq := daemonExecRequest{
				Machine:        args[0],
				Argv:           argv,
				Dir:            dir,
				Stdin:          prepared.BatchStdin,
				TimeoutSeconds: timeoutFlag.seconds(),
				Interactive:    interactive,
				Stream:         prepared.UseStream,
				Key:            key,
				LocalHost:      localHostName(options.config),
				StdinReader:    prepared.StreamStdin,
				StdoutWriter:   stdoutW,
				StderrWriter:   stderrW,
			}
			res, err := runDaemonExec(cmd.Context(), access, execReq)
			ended := time.Now()

			var exitErr error
			execResult := cliExecResult{
				Machine:    res.Machine,
				Provider:   res.Provider,
				Repository: resolvedRepo,
				Cwd:        resolvedCwd,
				Phases:     cliExecPhases{CommandMS: ended.Sub(started).Milliseconds()},
			}
			if err != nil {
				execResult.FailedPhase = "command"
				exitErr = err
			} else {
				status := res.Status
				execResult.ExitCode = &status
				if status != 0 {
					execResult.FailedPhase = "command"
					opID := strings.TrimSpace(res.OperationID)
					nextCmd := cliBinaryName(cmd) + " exec --help"
					hint := fmt.Sprintf("Command exited with status %d; inspect stdout/stderr above and fix the failing command before retrying.", status)
					if opID != "" {
						ctxFlag := ""
						if ctxName := hintContextFor(cmd, access.client); ctxName != "" {
							ctxFlag = " --context " + shellQuoteArg(ctxName)
						}
						nextCmd = fmt.Sprintf("%s%s operation show %s", cliBinaryName(cmd), ctxFlag, shellQuoteArg(opID))
						hint = fmt.Sprintf("Command exited with status %d; inspect stdout/stderr above or run `%s` for operation details.", status, nextCmd)
					}
					exitErr = clierror.New("SW_EXEC_FAILED", fmt.Sprintf("command exited with status %d", status)).
						WithQuiet().
						WithExitCode(status).
						WithHint(hint).
						WithNextCommand(nextCmd)
				} else if prepared.Unclaimed.arrived() {
					execResult.FailedPhase = "command"
					exitErr = errLateExecStdin()
				}
			}

			if err == nil {
				savedLog := ""
				if encodedData(options.format) {
					if budget.LogFile != "" {
						if logErr := writeOutputLog(budget.LogFile, res.Stdout, res.Stderr); logErr != nil {
							return printRefusal(cmd, options.format, logErr)
						}
						savedLog = budget.LogFile
					}
					outStr := res.Stdout
					errStr := res.Stderr
					if budget.TailLines > 0 {
						outStr, _ = tailString(outStr, budget.TailLines)
						errStr, _ = tailString(errStr, budget.TailLines)
					}
					record := execJSONRecord{
						ExitCode:   res.Status,
						Stdout:     outStr,
						Stderr:     errStr,
						Truncated:  res.Truncated,
						DurationMS: ended.Sub(started).Milliseconds(),
						Machine:    res.Machine,
						Cwd:        resolvedCwd,
						LogFile:    savedLog,
					}
					var payload any = record
					if exitErr != nil {
						errResp := structuredErrorWithFallback(cmd, exitErr)
						opID := errResp.Operation
						if opID == "" {
							opID = res.OperationID
						}
						payload = execJSONErrorRecord{
							ContractVersion: errResp.ContractVersion,
							Operation:       opID,
							Retryable:       errResp.Retryable,
							NextCommand:     errResp.NextCommand,
							Error:           errResp.Error,
							ExitCode:        record.ExitCode,
							Stdout:          record.Stdout,
							Stderr:          record.Stderr,
							Truncated:       record.Truncated,
							DurationMS:      record.DurationMS,
							Machine:         record.Machine,
							Cwd:             record.Cwd,
							LogFile:         record.LogFile,
						}
					}
					if encErr := encodeOutput(cmd.OutOrStdout(), options.format, payload); encErr != nil {
						return encErr
					}
				} else if budget.active() {
					if budgetErr := applyOutputBudget(res.Stdout, res.Stderr, res.OperationID, res.Status, budget, cmd.OutOrStdout(), cmd.ErrOrStderr()); budgetErr != nil {
						return budgetErr
					}
					if res.Truncated {
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: warning: output from %s was truncated (%d bytes stdout, %d bytes stderr; operation %s)\n",
							res.Machine, len(res.Stdout), len(res.Stderr), res.OperationID)
					}
				}
			} else if !encodedData(options.format) && budget.active() && (res.Stdout != "" || res.Stderr != "") {
				_ = applyOutputBudget(res.Stdout, res.Stderr, res.OperationID, res.Status, budget, cmd.OutOrStdout(), cmd.ErrOrStderr())
			}

			if resultFile != "" || os.Getenv(execResultsEnv) != "" {
				execOpts := cliExecOptions{
					Machine: args[0], Repository: repositoryName, Cwd: cwd, Command: append([]string(nil), rawArgv...),
				}
				writeExecResult(resultFile, newExecResultRecord(execOpts, execResult, exitErr, started, ended), func(message string) {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), message)
				})
			}
			if exitErr != nil && !clierror.IsQuiet(exitErr) && err != nil {
				return printRefusal(cmd, options.format, exitErr)
			}
			return exitErr
		},
	}
	command.Flags().StringVar(&repositoryName, "repo", "", "Run from a manifest repository (path, alias, or unique basename)")
	command.Flags().StringVar(&cwd, "cwd", "", "Run from a guest working directory")
	command.Flags().BoolVarP(&interactive, "tty", "t", false, "Allocate an interactive PTY and attach over /v1/terminal/{operation}")
	command.Flags().BoolVar(&cleanEnv, "clean-env", false, "Run with a minimal POSIX PATH instead of guest dev toolchains")
	command.Flags().StringVar(&scriptPath, "script", "", "Stream a local script file into the guest without shell quoting or 4 KiB limits")
	command.Flags().StringVar(&stdinMode, "stdin", execStdinAuto, "Piped input: auto (read to its end, except a socket silent for 2 seconds), wait (read to its end, whatever it is) or none (ignore host stdin; valid as a no-op with --script)")
	command.Flags().IntVar(&tailLines, "tail", 0, "Emit only the last N lines of stdout/stderr")
	command.Flags().StringVar(&logFile, "log-file", "", "Write full stdout/stderr to this host file path")
	command.Flags().IntVar(&maxBytes, "max-bytes", 0, "Spill output exceeding N bytes to a host log file and emit only the tail")
	command.Flags().Var(timeoutFlag, "timeout", "Command timeout in seconds or a Go duration (e.g. 5m; 1..=86400)")
	command.Flags().StringVar(&key, "key", "", "Intent key for machine.exec.v1")
	command.Flags().StringVar(&resultFile, "result-file", "", "Also write a JSON record (exit code, machine, phase timings) to this host file; "+execResultsEnv+"=<dir> appends one per call")
	command.ValidArgsFunction = func(cmd *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 || strings.TrimSpace(repositoryName) != "" || strings.TrimSpace(cwd) != "" {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		ctx, cancel := completionContext(cmd)
		defer cancel()
		access, err := daemon.open(cmd)
		if err != nil {
			return nil, cobra.ShellCompDirectiveError
		}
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
	}
	return command
}

func execStdinNoneCommand(cmd *cobra.Command, machine string, rawArgv []string) string {
	parts := []string{cliBinaryName(cmd)}
	if cmd != nil {
		root := cmd.Root()
		lookupGlobal := func(name string) (string, bool) {
			flag := root.PersistentFlags().Lookup(name)
			if flag == nil && root == cmd {
				flag = cmd.Flags().Lookup(name)
			}
			if flag == nil || !flag.Changed {
				return "", false
			}
			return flag.Value.String(), true
		}
		if ctxVal, ok := lookupGlobal("context"); ok && strings.TrimSpace(ctxVal) != "" {
			parts = append(parts, "--context", shellQuoteArg(strings.TrimSpace(ctxVal)))
		}
		if niVal, ok := lookupGlobal("non-interactive"); ok && niVal == "true" {
			parts = append(parts, "--non-interactive")
		}
		if outFlag := root.PersistentFlags().Lookup("output"); outFlag != nil && outFlag.Changed {
			outVal := strings.TrimSpace(outFlag.Value.String())
			if outVal != "" && outVal != outFlag.DefValue {
				parts = append(parts, "-o", shellQuoteArg(outVal))
			}
		}
	}
	parts = append(parts, "exec", shellQuoteArg(machine))
	if cmd != nil {
		flags := cmd.Flags()
		for _, name := range []string{"repo", "cwd", "clean-env", "timeout", "tail", "max-bytes", "log-file", "result-file", "key"} {
			flag := flags.Lookup(name)
			if flag == nil || !flag.Changed {
				continue
			}
			if name == "clean-env" {
				if flag.Value.String() == "true" {
					parts = append(parts, "--clean-env")
				}
				continue
			}
			if val := flag.Value.String(); val != "" {
				if name == "timeout" {
					if secs, err := strconv.Atoi(val); err == nil && secs > 0 {
						val += "s"
					}
				}
				parts = append(parts, "--"+name, shellQuoteArg(val))
			}
		}
	}
	parts = append(parts, "--stdin", "none")
	if len(rawArgv) > 0 {
		parts = append(parts, "--")
		for _, a := range rawArgv {
			parts = append(parts, shellQuoteArg(a))
		}
	}
	return strings.Join(parts, " ")
}
