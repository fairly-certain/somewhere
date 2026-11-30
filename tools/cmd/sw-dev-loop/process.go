package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// The command's child processes live here, apart from the counter's own files, which must
// hold no mark (TestTheCountersOwnFilesCountNoMark).

func gitOutput(ctx context.Context, args ...string) (string, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:forbidigo // debt(process): reads git output for the measures
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// smokeRunner times make smoke BASE=HEAD in root, its output passed to log. make runs
// in a process group of its own, and a cancelled context ends the whole group, cargo and
// clippy with it, so none runs on after the family file is restored.
func smokeRunner(ctx context.Context, root string, log io.Writer) func() (time.Duration, error) {
	return func() (time.Duration, error) {
		cmd := exec.CommandContext(ctx, "make", "-C", root, "smoke", "BASE=HEAD") //nolint:forbidigo // debt(process): times make smoke for the measures
		cmd.Stdout, cmd.Stderr = log, log
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
		cmd.WaitDelay = 10 * time.Second
		began := time.Now()
		err := cmd.Run()
		took := time.Since(began)
		if ctx.Err() != nil && cmd.Process != nil {
			// What the group's SIGTERM left running ends here, before the restore.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return took, err
	}
}
