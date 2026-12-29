// Package runner is the runtime sidecar's external-process boundary.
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
	"strings"
	"sync"
	"syscall"
	"time"
)

// WaitDelay bounds how long Run waits, after the command exits or is
// cancelled, for descendants that inherited the capture pipes to close them.
const WaitDelay = 2 * time.Second

// Command describes one executable invocation without implicit shell parsing.
type Command struct {
	Name          string
	Args          []string
	Dir           string
	Env           map[string]string
	UnsetEnv      []string
	CleanEnv      bool
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
	DiscardOutput bool
	Interactive   bool
	Started       func(pid int)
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
	cmd := exec.CommandContext(ctx, command.Name, command.Args...) //nolint:forbidigo // home(process): runner is the runtime home of child processes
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

// hasControllingTerminal reports whether this process can reach a terminal its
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
