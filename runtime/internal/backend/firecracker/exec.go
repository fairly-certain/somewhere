package firecracker

import (
	"context"
	"os"
	"sort"
	"strconv"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
)

func (b Backend) ExecCommand(instance backend.Instance, q runner.Command) runner.Command {
	return b.execCommand(instance, q, false)
}
func (b Backend) CredentialCommand(instance backend.Instance, q runner.Command) runner.Command {
	return b.execCommand(instance, q, true)
}
func (b Backend) execCommand(instance backend.Instance, q runner.Command, credentials bool) runner.Command {
	args := []string{"host", "runtime", "exec", "--runtime-socket", b.options.Socket}
	if credentials {
		args = append(args, "--credential-target")
	}
	if q.Dir != "" {
		args = append(args, "--dir", q.Dir)
	}
	if q.Interactive {
		args = append(args, "--tty")
	}
	sensitive := map[int]bool{}
	keys := make([]string, 0, len(q.Env))
	for k := range q.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--env", k+"="+q.Env[k])
		if q.PublicEnv[k] {
			args = append(args, "--public-env", k)
		} else {
			sensitive[len(args)-1] = true
		}
	}
	for _, k := range q.UnsetEnv {
		args = append(args, "--unset-env", k)
	}
	indices := make([]int, 0, len(q.SensitiveArgs))
	for i, enabled := range q.SensitiveArgs {
		if enabled {
			indices = append(indices, i)
		}
	}
	sort.Ints(indices)
	for _, i := range indices {
		args = append(args, "--sensitive-arg", strconv.Itoa(i+1))
	}
	args = append(args, "--", instance.ID, q.Name)
	offset := len(args)
	args = append(args, q.Args...)
	for _, i := range indices {
		sensitive[offset+i] = true
	}
	if len(sensitive) == 0 {
		sensitive = nil
	}
	return runner.Command{Name: b.options.Binary, Args: args, SensitiveArgs: sensitive, Stdin: q.Stdin, Stdout: q.Stdout, Stderr: q.Stderr, Interactive: q.Interactive, DiscardOutput: q.DiscardOutput}
}
func (b Backend) ShellCommand(instance backend.Instance, dir string, env map[string]string) runner.Command {
	return b.ExecCommand(instance, runner.Command{Name: "bash", Args: []string{"-l"}, Dir: dir, Env: env, PublicEnv: runner.PublicEnv(env), Interactive: true})
}
func (b Backend) PushFile(ctx context.Context, r runner.Runner, instance backend.Instance, local, remote string, mode os.FileMode) error {
	if err := validateTarget(instance); err != nil {
		return err
	}
	if err := backend.ValidateGuestPath(instance, remote); err != nil {
		return err
	}
	_, err := r.Run(ctx, b.command("push-file", instance.ID, local, remote, "--mode", strconv.FormatUint(uint64(mode.Perm()), 8)))
	return err
}
func (b Backend) PushDirectory(ctx context.Context, r runner.Runner, instance backend.Instance, local, remote string) error {
	if err := validateTarget(instance); err != nil {
		return err
	}
	if err := backend.ValidateGuestPath(instance, remote); err != nil {
		return err
	}
	_, err := r.Run(ctx, b.command("push-directory", instance.ID, local, remote))
	return err
}

func (b Backend) PushCredentialFile(ctx context.Context, r runner.Runner, instance backend.Instance, local, remote string) error {
	if err := validateTarget(instance); err != nil {
		return err
	}
	if err := backend.ValidateGuestPath(instance, remote); err != nil {
		return err
	}
	_, err := r.Run(ctx, b.command("push-credential", instance.ID, local, remote))
	return err
}

func (b Backend) PullFile(ctx context.Context, r runner.Runner, instance backend.Instance, remote, local string) error {
	if err := validateTarget(instance); err != nil {
		return err
	}
	if err := backend.ValidateGuestPath(instance, remote); err != nil {
		return err
	}
	_, err := r.Run(ctx, b.command("pull-file", instance.ID, remote, local))
	return err
}

func (b Backend) PullDirectory(ctx context.Context, r runner.Runner, instance backend.Instance, remote, local string) error {
	if err := validateTarget(instance); err != nil {
		return err
	}
	if err := backend.ValidateGuestPath(instance, remote); err != nil {
		return err
	}
	_, err := r.Run(ctx, b.command("pull-directory", instance.ID, remote, local))
	return err
}
