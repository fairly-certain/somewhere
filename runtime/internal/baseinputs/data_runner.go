package baseinputs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Data children stay in the admitted guest command's process group. They also
// inherit its lease, so a surviving QA child cannot release writer exclusion
// merely because the parent died. No ambient credential environment is copied.
type dataRunner struct {
	home, user string
	lease      *os.File
	workLease  *os.File
}

func (r dataRunner) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	paths := map[string]string{"sudo": "/usr/bin/sudo", "psql": "/usr/bin/psql", "pg_dump": "/usr/bin/pg_dump", "bash": "/bin/bash"}
	program, ok := paths[command.Name]
	if !ok {
		return runner.Result{}, errors.New("unsupported data preparation executable")
	}
	args := command.Args
	if r.workLease != nil {
		if r.lease == nil {
			return runner.Result{}, errors.New("public data requires both inherited work leases")
		}
		if command.Name == "sudo" {
			args = append([]string{"-C", "5"}, args...)
		}
	}
	child := exec.CommandContext(ctx, program, args...) //nolint:forbidigo // debt(process): runs public data commands with the lease fd and a fixed env
	child.Dir, child.Stdin = r.home, command.Stdin
	child.Env = []string{"HOME=" + r.home, "USER=" + r.user, "LOGNAME=" + r.user, "LANG=C.UTF-8", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PGPASSFILE=/dev/null", "PGSERVICEFILE=/dev/null", "PGCONNECT_TIMEOUT=15"}
	for name, value := range command.Env {
		child.Env = append(child.Env, name+"="+value)
	}
	if r.lease != nil {
		child.ExtraFiles = []*os.File{r.lease}
	}
	if r.workLease != nil {
		child.ExtraFiles = append(child.ExtraFiles, r.workLease)
	}
	child.WaitDelay = runner.WaitDelay
	var output, diagnostic bytes.Buffer
	child.Stdout, child.Stderr = &output, &diagnostic
	err := child.Run()
	result := runner.Result{Stdout: output.Bytes(), Stderr: diagnostic.Bytes()}
	if err != nil {
		result.ExitCode = -1
		var exited *exec.ExitError
		if errors.As(err, &exited) {
			result.ExitCode = exited.ExitCode()
		}
	}
	return result, err
}

func (dataRunner) Replace(runner.Command) error {
	return errors.New("interactive process replacement is unavailable during data preparation")
}
