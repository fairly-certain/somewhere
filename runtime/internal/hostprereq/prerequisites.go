// Package hostprereq owns the embedded missing-package preparation boundary.
package hostprereq

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type Result struct {
	Ready  bool
	Detail string
}

// Run reviews by default. Apply requests only the script's checked new-package
// transaction; it never installs a runtime service or changes a VM provider.
func Run(ctx context.Context, r runner.Runner, apply, check bool, in io.Reader, out, stderr io.Writer) error {
	if apply && check {
		return errors.New("prerequisite check and apply are mutually exclusive")
	}
	directory, err := os.MkdirTemp("", "forge-host-prerequisites-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	script := filepath.Join(directory, "prerequisites-linux.sh")
	if err = os.WriteFile(script, assets.HostPrerequisites, 0o600); err != nil { //nolint:forbidigo // ok(files): stages the host prerequisites script to run
		return err
	}
	args := []string{script}
	if apply {
		args = append(args, "--apply")
	}
	if check {
		args = append(args, "--check")
	}
	_, err = r.Run(ctx, runner.Command{Name: "bash", Args: args, Stdin: in, Stdout: out, Stderr: stderr, Env: map[string]string{"LC_ALL": "C"}})
	return err
}

// Check performs no APT simulation or installation. Failed checks preserve the
// actual diagnostic and remain unverified instead of pretending to be ready.
func Check(ctx context.Context, r runner.Runner) Result {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var output bytes.Buffer
	err := Run(ctx, r, false, true, nil, &output, &output)
	detail := strings.TrimSpace(output.String())
	if err != nil && detail == "" {
		detail = err.Error()
	}
	ready := err == nil && strings.Contains(detail, "Package prerequisites ready.")
	return Result{Ready: ready, Detail: detail}
}
