// Package runner is Forge's external-process boundary.
package runner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// WaitDelay bounds how long Run waits, after the command exits or is
// cancelled, for descendants that inherited the capture pipes to close them.
// With a controlling terminal cancellation kills only the immediate child,
// so without this bound a shell's background child would keep Run waiting for
// as long as it lives. The descendants are not terminated; the bound only
// stops Forge from hanging on them.
const WaitDelay = 2 * time.Second

// Command describes one executable invocation without implicit shell parsing.
type Command struct {
	Name     string
	Args     []string
	Dir      string
	Env      map[string]string
	UnsetEnv []string
	// CleanEnv starts the process with an empty environment (env -i semantics)
	// before applying Env, never inheriting parent process secrets.
	CleanEnv      bool
	SensitiveArgs map[int]bool
	// PublicEnv names Env keys whose values are known not to be secret. A
	// backend that passes environment entries as argv marks every other entry
	// sensitive, which both redacts it in Display and makes CommandLine refuse
	// the whole command. Declaring a key here keeps that default for everything
	// else while letting a non-secret value render.
	PublicEnv map[string]bool
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	// DiscardOutput sends unwired output to the null device instead of
	// capturing it. Capturing uses pipes, and Run waits until every process
	// holding them has closed them; a command that forks a background process
	// to keep serving (xclip and wl-copy hold the clipboard this way) would make
	// Run wait for that process to exit.
	DiscardOutput bool
	// Interactive marks a command the user drives through the process's own
	// streams: a shell or an in-guest command that inherits stdin. It runs for
	// as long as the user lets it, so no WaitDelay bounds it. Every other
	// command is a background command that Forge waits on, and a deadline on
	// its context is honoured within WaitDelay.
	Interactive bool
	// Started, when set, hears the child's process ID once it starts, so a caller can
	// record which process carries an effect that may outlive it.
	Started func(pid int)
}

// Result captures output not explicitly wired by the caller.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner executes and process-replaces external commands.
type Runner interface {
	Run(context.Context, Command) (Result, error)
	Replace(Command) error
}

// ExecRunner uses os/exec and the current process environment.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, command Command) (Result, error) {
	if strings.TrimSpace(command.Name) == "" {
		return Result{}, fmt.Errorf("runner: executable name is required")
	}
	cmd := exec.CommandContext(ctx, command.Name, command.Args...)
	cmd.Dir = command.Dir
	cmd.Env = buildEnvironment(command.CleanEnv, command.Env, command.UnsetEnv)
	cmd.Stdin = command.Stdin
	var stdout, stderr bytes.Buffer
	// A nil writer is the null device in os/exec, which needs no pipe.
	if command.Stdout != nil {
		cmd.Stdout = command.Stdout
	} else if !command.DiscardOutput {
		cmd.Stdout = &stdout
	}
	if command.Stderr != nil {
		cmd.Stderr = command.Stderr
	} else if !command.DiscardOutput {
		cmd.Stderr = &stderr
	}
	if !hasControllingTerminal() {
		// Cancelling kills the whole process group, not just the immediate
		// child: a shell's descendants (bash -c '... | psql') would otherwise
		// keep running, hold the capture pipes open and make Run outlive its
		// deadline. With a controlling terminal the child stays in Forge's
		// foreground group instead, because sudo, ssh and git prompt through
		// /dev/tty, which stops a background group; Ctrl-C there already
		// reaches every descendant.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	}
	if !command.Interactive {
		cmd.WaitDelay = WaitDelay
	}
	err := cmd.Start()
	if err == nil {
		if command.Started != nil {
			command.Started(cmd.Process.Pid)
		}
		err = cmd.Wait()
	}
	result := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if err == nil {
		return result, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		result.ExitCode = exitErr.ExitCode()
	} else {
		result.ExitCode = -1
	}
	return result, err
}

const defaultMaxReplyBytes = 1 << 20
const maxCapturedStderrBytes = 64 << 10

type boundedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	remaining := b.max - b.buf.Len()
	if remaining <= 0 {
		return origLen, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	_, _ = b.buf.Write(p)
	return origLen, nil
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

// RunRequestReply starts command in its own process group, writes requestLine to stdin
// WITHOUT closing stdin yet, reads the first non-empty reply line from stdout (bounded
// by maxReplyBytes), and only then closes stdin and cleanly terminates/waits for the
// child process group so no orphan lingers. This prevents EOF-triggered disconnects in
// framed JSON-RPC subprocesses (e.g. bundle hello handshakes).
func RunRequestReply(ctx context.Context, command Command, requestLine []byte, maxReplyBytes int) (Result, error) {
	if strings.TrimSpace(command.Name) == "" {
		return Result{}, fmt.Errorf("runner: executable name is required")
	}
	if maxReplyBytes <= 0 {
		maxReplyBytes = defaultMaxReplyBytes
	}
	cmd := exec.CommandContext(ctx, command.Name, command.Args...)
	cmd.Dir = command.Dir
	cmd.Env = buildEnvironment(command.CleanEnv, command.Env, command.UnsetEnv)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = WaitDelay

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return Result{ExitCode: -1}, fmt.Errorf("runner: open stdin pipe: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return Result{ExitCode: -1}, fmt.Errorf("runner: open stdout pipe: %w", err)
	}
	stderr := &boundedBuffer{max: maxCapturedStderrBytes}
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		return Result{ExitCode: -1}, err
	}
	if command.Started != nil {
		command.Started(cmd.Process.Pid)
	}

	writeDone := make(chan error, 1)
	go func() {
		_, wErr := stdinPipe.Write(requestLine)
		writeDone <- wErr
	}()

	reader := bufio.NewReaderSize(io.LimitReader(stdoutPipe, int64(maxReplyBytes)+1), 4096)
	var replyLine []byte
	var readErr error
	var totalRead int
	for {
		line, err := reader.ReadBytes('\n')
		totalRead += len(line)
		if totalRead > maxReplyBytes {
			readErr = fmt.Errorf("runner: reply exceeded %d bytes", maxReplyBytes)
			break
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			replyLine = bytes.Clone(trimmed)
			break
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				readErr = err
			}
			break
		}
	}

	// Only after reading the reply line (or hitting EOF/error/size limit) do we close stdin.
	_ = stdinPipe.Close()

	var graceKilled atomic.Bool
	pid := cmd.Process.Pid
	killGroup := func() {
		graceKilled.Store(true)
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	var timer *time.Timer
	if readErr != nil || ctx.Err() != nil {
		killGroup()
	} else {
		timer = time.AfterFunc(WaitDelay, killGroup)
	}
	waitErr := cmd.Wait()
	if timer != nil {
		timer.Stop()
	}
	writeErr := <-writeDone

	result := Result{Stderr: stderr.Bytes()}
	if len(replyLine) > 0 {
		out := make([]byte, len(replyLine)+1)
		copy(out, replyLine)
		out[len(replyLine)] = '\n'
		result.Stdout = out
	}

	if readErr != nil {
		result.ExitCode = exitCodeFromErr(waitErr)
		return result, readErr
	}
	if ctx.Err() != nil {
		result.ExitCode = exitCodeFromErr(waitErr)
		return result, ctx.Err()
	}
	if waitErr != nil && (!graceKilled.Load() || len(replyLine) == 0) {
		result.ExitCode = exitCodeFromErr(waitErr)
		return result, waitErr
	}
	if len(replyLine) == 0 && writeErr != nil {
		return result, fmt.Errorf("runner: write request: %w", writeErr)
	}
	return result, nil
}

func exitCodeFromErr(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// hasControllingTerminal reports whether Forge can reach a terminal its
// children might prompt on. Agents, CI and systemd units have none.
var hasControllingTerminal = sync.OnceValue(func() bool {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false
	}
	_ = tty.Close()
	return true
})

func (ExecRunner) Replace(command Command) error {
	path, err := exec.LookPath(command.Name)
	if err != nil {
		return err
	}
	argv := append([]string{command.Name}, command.Args...)
	if command.Dir != "" {
		if err := os.Chdir(command.Dir); err != nil {
			return err
		}
	}
	return syscall.Exec(path, argv, buildEnvironment(command.CleanEnv, command.Env, command.UnsetEnv))
}

// Display returns a diagnostic command line with selected arguments redacted.
// Environment values are never included.
func Display(command Command) string {
	parts := []string{strconv.Quote(command.Name)}
	for i, arg := range command.Args {
		if command.SensitiveArgs[i] {
			arg = "<redacted>"
		}
		parts = append(parts, strconv.Quote(arg))
	}
	if len(command.Env) > 0 {
		parts = append(parts, "[env:"+strings.Join(slices.Sorted(maps.Keys(command.Env)), ",")+"]")
	}
	return strings.Join(parts, " ")
}

func buildEnvironment(clean bool, add map[string]string, remove []string) []string {
	values := make(map[string]string)
	if !clean {
		for _, pair := range os.Environ() {
			key, value, ok := strings.Cut(pair, "=")
			if ok {
				values[key] = value
			}
		}
	}
	for _, key := range remove {
		delete(values, key)
	}
	for key, value := range add {
		values[key] = value
	}
	result := make([]string, 0, len(values))
	for _, key := range slices.Sorted(maps.Keys(values)) {
		result = append(result, key+"="+values[key])
	}
	return result
}
