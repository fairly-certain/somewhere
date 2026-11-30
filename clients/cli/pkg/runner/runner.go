// Package runner is Forge's external-process boundary.
package runner

import (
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
	Name          string
	Args          []string
	Dir           string
	Env           map[string]string
	UnsetEnv      []string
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
	cmd.Env = environment(command.Env, command.UnsetEnv)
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
	return syscall.Exec(path, argv, environment(command.Env, command.UnsetEnv))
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

func environment(add map[string]string, remove []string) []string {
	values := make(map[string]string)
	for _, pair := range os.Environ() {
		key, value, ok := strings.Cut(pair, "=")
		if ok {
			values[key] = value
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
