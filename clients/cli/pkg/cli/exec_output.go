package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"golang.org/x/term"
)

const (
	// maxInlineIntentPayload leaves safe headroom below forged's 4096-byte Intent
	// entry payload cap once capability, key, machine, and JSON framing are added.
	maxInlineIntentPayload = 2400
	defaultSpillTailLines  = 40
)

type execJSONRecord struct {
	ExitCode   int    `json:"exit_code" yaml:"exit_code"`
	Stdout     string `json:"stdout" yaml:"stdout"`
	Stderr     string `json:"stderr" yaml:"stderr"`
	Truncated  bool   `json:"truncated" yaml:"truncated"`
	DurationMS int64  `json:"duration_ms" yaml:"duration_ms"`
	Machine    string `json:"machine" yaml:"machine"`
	Cwd        string `json:"cwd,omitempty" yaml:"cwd,omitempty"`
	LogFile    string `json:"log_file,omitempty" yaml:"log_file,omitempty"`
}

type execJSONErrorRecord struct {
	ContractVersion contract.ContractVersion `json:"contract_version" yaml:"contract_version"`
	Operation       string                   `json:"operation,omitempty" yaml:"operation,omitempty"`
	Retryable       bool                     `json:"retryable" yaml:"retryable"`
	NextCommand     string                   `json:"next_command,omitempty" yaml:"next_command,omitempty"`
	Error           contract.ErrorDetail     `json:"error" yaml:"error"`
	ExitCode        int                      `json:"exit_code" yaml:"exit_code"`
	Stdout          string                   `json:"stdout" yaml:"stdout"`
	Stderr          string                   `json:"stderr" yaml:"stderr"`
	Truncated       bool                     `json:"truncated" yaml:"truncated"`
	DurationMS      int64                    `json:"duration_ms" yaml:"duration_ms"`
	Machine         string                   `json:"machine" yaml:"machine"`
	Cwd             string                   `json:"cwd,omitempty" yaml:"cwd,omitempty"`
	LogFile         string                   `json:"log_file,omitempty" yaml:"log_file,omitempty"`
}

type execOutputBudget struct {
	TailLines int
	LogFile   string
	MaxBytes  int
}

func (b execOutputBudget) active() bool {
	return b.TailLines > 0 || b.LogFile != "" || b.MaxBytes > 0
}

// isTerminalWriter reports whether w is backed by a live terminal file descriptor.
func isTerminalWriter(w io.Writer) bool {
	if file, ok := w.(*os.File); ok {
		return term.IsTerminal(int(file.Fd()))
	}
	return false
}

// shouldPrintStatusBanner reports whether human-facing `forge:` status lines should be
// written to stderr. Suppressed for -q/--quiet, structured output, or piped non-TTY stdout
// (unless --verbose is explicitly set).
func shouldPrintStatusBanner(options *globalOptions, out io.Writer) bool {
	if options.quiet || options.format == "quiet" || encodedData(options.format) {
		return false
	}
	if options.verbose {
		return true
	}
	return isTerminalWriter(out)
}

type preparedExecInput struct {
	Argv        []string
	BatchStdin  string
	StreamStdin io.Reader
	UseStream   bool
	// Unclaimed is set when the command starts without standard input because a socket sent
	// none in time.
	Unclaimed *unclaimedStdin
}

func defaultScriptInterpreter(scriptPath string, scriptBytes []byte) []string {
	if interp := interpreterFromShebang(scriptBytes); len(interp) > 0 {
		return interp
	}
	switch strings.ToLower(filepath.Ext(scriptPath)) {
	case ".py":
		return []string{"python3", "-"}
	case ".js", ".mjs", ".cjs":
		return []string{"node", "-"}
	case ".bash":
		return []string{"bash", "-s"}
	default:
		return []string{"sh", "-s"}
	}
}

// interpreterFromShebang inspects a leading `#!` line so bash, python, or node scripts
// named `*.sh` run under their declared interpreter instead of POSIX `/bin/sh` (`dash`).
func interpreterFromShebang(scriptBytes []byte) []string {
	if !bytes.HasPrefix(scriptBytes, []byte("#!")) {
		return nil
	}
	firstLine, _, _ := bytes.Cut(scriptBytes[2:], []byte("\n"))
	fields := strings.Fields(strings.TrimSpace(string(firstLine)))
	if len(fields) == 0 {
		return nil
	}
	cmd := filepath.Base(fields[0])
	if cmd == "env" {
		for _, tok := range fields[1:] {
			if strings.HasPrefix(tok, "-") || strings.Contains(tok, "=") {
				continue
			}
			cmd = filepath.Base(tok)
			break
		}
	}
	switch cmd {
	case "bash":
		return []string{"bash", "-s"}
	case "zsh":
		return []string{"zsh", "-s"}
	case "sh", "dash":
		return []string{"sh", "-s"}
	case "python3", "python":
		return []string{cmd, "-"}
	case "node":
		return []string{"node", "-"}
	default:
		return nil
	}
}

func estimateExecIntentSize(argv []string, dir, stdin string) int {
	payload := map[string]any{
		"argv": argv,
		"dir":  dir,
	}
	if stdin != "" {
		payload["stdin"] = stdin
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return maxInlineIntentPayload + 1
	}
	return len(raw) + 256
}

// rewriteOversizedArgv rewrites an inline argv that would exceed forged's 4096-byte Intent
// payload cap into a tiny command that reads the payload over streamed stdin.
func rewriteOversizedArgv(argv []string) ([]string, string) {
	if len(argv) >= 3 {
		prog := filepath.Base(argv[0])
		flag := argv[1]
		code := argv[2]
		rest := argv[3:]
		switch {
		case (prog == "python3" || prog == "python") && flag == "-c":
			return append([]string{argv[0], "-"}, rest...), code
		case prog == "node" && (flag == "-e" || flag == "--eval"):
			return append([]string{argv[0], "-"}, rest...), code
		case (prog == "sh" || prog == "bash" || prog == "dash" || prog == "zsh") && flag == "-c":
			// `sh -c code arg0 arg1...` becomes `sh -s -- arg1...` when positional args are present.
			outArgv := []string{argv[0], "-s"}
			if len(rest) > 1 {
				outArgv = append(outArgv, "--")
				outArgv = append(outArgv, rest[1:]...)
			}
			return outArgv, code
		}
	}
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = runner.ShellQuote(a)
	}
	return []string{"sh", "-s"}, "exec " + strings.Join(quoted, " ") + "\n"
}

// prepareExecInputWithOptions handles --script, --clean-env, stdin piping, and oversized argv/stdin
// transport so callers never hit SW_ENTRY_TOO_LARGE.
func prepareExecInputWithOptions(ctx context.Context, argv []string, dir, scriptPath string, cleanEnv, interactive bool, stdin io.Reader, stdinMode string, stdinOpts execStdinOptions, waiting func()) (preparedExecInput, error) {
	out := preparedExecInput{
		Argv: append([]string(nil), argv...),
	}
	if scriptPath != "" {
		if interactive {
			return out, clierror.New("SW_EXEC_SCRIPT_INTERACTIVE", "--script cannot be combined with -t/--tty")
		}
		scriptBytes, err := os.ReadFile(scriptPath) // #nosec G304 -- user-selected local script path
		if err != nil {
			return out, clierror.New("SW_EXEC_SCRIPT_UNREADABLE", fmt.Sprintf("cannot read --script %q", scriptPath)).WithCause(err)
		}
		if len(out.Argv) == 0 {
			out.Argv = defaultScriptInterpreter(scriptPath, scriptBytes)
		}
		if cleanEnv {
			out.Argv = wrapCleanEnv(out.Argv)
		}
		out.UseStream = true
		out.StreamStdin = bytes.NewReader(scriptBytes)
		return out, nil
	}

	if cleanEnv {
		out.Argv = wrapCleanEnv(out.Argv)
	}
	if interactive {
		out.StreamStdin = stdin
		return out, nil
	}

	stdinBytes, unclaimed, err := readExecStdinWithOptions(ctx, stdin, stdinMode, stdinOpts, waiting)
	if err != nil {
		return out, err
	}
	out.Unclaimed = unclaimed

	if estimateExecIntentSize(out.Argv, dir, "") > maxInlineIntentPayload {
		if len(stdinBytes) == 0 {
			rewritten, script := rewriteOversizedArgv(out.Argv)
			out.Argv = rewritten
			out.UseStream = true
			out.StreamStdin = strings.NewReader(script)
			return out, nil
		}
	}

	if len(stdinBytes) > 0 && estimateExecIntentSize(out.Argv, dir, string(stdinBytes)) > maxInlineIntentPayload {
		out.UseStream = true
		out.StreamStdin = bytes.NewReader(stdinBytes)
		return out, nil
	}
	out.BatchStdin = string(stdinBytes)
	return out, nil
}

func wrapCleanEnv(argv []string) []string {
	return append([]string{"env", "SOMEWHERE_CLEAN_ENV=1", "PATH=/usr/local/bin:/usr/bin:/bin"}, argv...)
}

func tailString(text string, maxLines int) (kept string, omittedLines int) {
	if maxLines <= 0 || text == "" {
		return text, 0
	}
	hasTrailingNewline := strings.HasSuffix(text, "\n")
	trimmed := strings.TrimSuffix(text, "\n")
	lines := strings.Split(trimmed, "\n")
	if len(lines) <= maxLines {
		return text, 0
	}
	omittedLines = len(lines) - maxLines
	kept = strings.Join(lines[omittedLines:], "\n")
	if hasTrailingNewline {
		kept += "\n"
	}
	return kept, omittedLines
}

// writeOutputLog persists full stdout/stderr to targetPath atomically.
func writeOutputLog(targetPath, stdout, stderr string) error {
	var buf bytes.Buffer
	buf.WriteString(stdout)
	if stderr != "" {
		if buf.Len() > 0 && !strings.HasSuffix(stdout, "\n") {
			buf.WriteByte('\n')
		}
		buf.WriteString(stderr)
	}
	if err := atomicfile.Write(targetPath, buf.Bytes(), 0o600, 0o750); err != nil {
		return clierror.New("SW_EXEC_LOG_WRITE_FAILED", fmt.Sprintf("cannot write --log-file %s", targetPath)).
			WithCause(err).
			WithHint("Check that the --log-file parent directory exists and is writable, or choose a different path.")
	}
	return nil
}

// applyOutputBudget writes full logs if configured or auto-spilled, emits tailed output,
// and prints a concise stderr summary pointing to the saved log file when truncated/spilled.
func applyOutputBudget(stdout, stderr, opID string, exitCode int, budget execOutputBudget, outW, errW io.Writer) error {
	logPath := budget.LogFile
	totalBytes := len(stdout) + len(stderr)
	spilled := budget.MaxBytes > 0 && totalBytes > budget.MaxBytes
	if spilled && logPath == "" {
		suffix := opID
		if suffix == "" {
			suffix = "output"
		}
		logPath = filepath.Join(os.TempDir(), fmt.Sprintf("sw-exec-%s.log", suffix))
	}
	if logPath != "" {
		if err := writeOutputLog(logPath, stdout, stderr); err != nil {
			return err
		}
	}

	tailLines := budget.TailLines
	if spilled && tailLines <= 0 {
		tailLines = defaultSpillTailLines
	}
	outToWrite, omittedOut := tailString(stdout, tailLines)
	errToWrite, omittedErr := tailString(stderr, tailLines)

	if outToWrite != "" && outW != nil {
		_, _ = io.WriteString(outW, outToWrite)
	}
	if errToWrite != "" && errW != nil {
		_, _ = io.WriteString(errW, errToWrite)
	}
	if (spilled || omittedOut > 0 || omittedErr > 0) && errW != nil {
		if logPath != "" {
			_, _ = fmt.Fprintf(errW, "sw: output trimmed (%d bytes total, %d lines omitted; exit %d; full log: %s)\n",
				totalBytes, omittedOut+omittedErr, exitCode, logPath)
		} else {
			_, _ = fmt.Fprintf(errW, "sw: output trimmed (%d bytes total, %d lines omitted; exit %d)\n",
				totalBytes, omittedOut+omittedErr, exitCode)
		}
	}
	return nil
}
