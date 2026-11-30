package gitmirror

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// limited keeps at most limit bytes: the head for output Forge parses, the
// tail for an error message.
type limited struct {
	bytes.Buffer
	limit int
	tail  bool
	over  bool
}

func (l *limited) Write(data []byte) (int, error) {
	if l.Len()+len(data) <= l.limit {
		return l.Buffer.Write(data)
	}
	l.over = true
	if !l.tail {
		return 0, errors.New("git output exceeds its limit")
	}
	kept := append(l.Bytes(), data...)
	if len(kept) > l.limit {
		kept = kept[len(kept)-l.limit:]
	}
	l.Reset()
	_, _ = l.Buffer.Write(kept)
	return len(data), nil
}

// GitError names the Git operation that failed and the last line it wrote.
type GitError struct {
	Operation string
	Status    int
	Detail    string
}

func (e *GitError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("git %s failed with status %d", e.Operation, e.Status)
	}
	return fmt.Sprintf("git %s failed with status %d: %s", e.Operation, e.Status, e.Detail)
}

// git runs Git with the caller's Git configuration, hooks and replace refs
// set aside, as base input capture does. The host's SSH configuration still
// applies, so GitLab is reached the way the host reaches it today.
func git(ctx context.Context, timeout time.Duration, directory string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	unset := []string{}
	for _, value := range os.Environ() {
		name, _, _ := strings.Cut(value, "=")
		if strings.HasPrefix(name, "GIT_") {
			unset = append(unset, name)
		}
	}
	arguments := []string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.sshCommand=ssh -o BatchMode=yes",
		"-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=always", "-c", "fetch.fsckObjects=true", "-c", "transfer.fsckObjects=true"}
	arguments = append(arguments, args...)
	stdout := &limited{limit: 16 << 20}
	stderr := &limited{limit: 4 << 10, tail: true}
	result, err := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: "git", Args: arguments, Dir: directory, UnsetEnv: unset,
		Env: map[string]string{"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_CONFIG_GLOBAL": "/dev/null",
			"GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"},
		Stdout: stdout, Stderr: stderr})
	if err != nil {
		return "", errors.Join(&GitError{Operation: args[0], Status: result.ExitCode, Detail: lastLine(stderr.String())}, ctx.Err())
	}
	return strings.TrimSpace(stdout.String()), nil
}

// lastLine keeps the line that names the failure: the first "fatal:", "error:"
// or "remote:" line Git wrote, since Git's last line is often a generic hint
// such as "and the repository exists." that hides the server's own reason.
func lastLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		body := strings.TrimSpace(strings.TrimPrefix(line, "remote:"))
		if body == "" || strings.HasPrefix(body, "===") {
			continue
		}
		if strings.HasPrefix(line, "fatal:") || strings.HasPrefix(line, "error:") || strings.HasPrefix(line, "remote:") {
			return line
		}
	}
	return strings.TrimSpace(lines[len(lines)-1])
}
