//go:build linux

package baseinputs

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
)

// The approved companion already owns the complete input and installed Git
// policy. Run that exact open executable as the guest account, never as root.
// Its command inherits the parent's lease and process group through inspection.
func verifySealingRepositories(ctx context.Context, home *os.Root, directory string, build PreparedBuild, lease *os.File) error {
	file, err := openSealingCompanion(home, build)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	target := filepath.Join(directory, "stack")
	inputs := filepath.Join(directory, ".cache", "somewhere", "base-builds", build.SHA256, "inputs")
	command := exec.CommandContext(ctx, "/proc/self/fd/3", "internal", "verify-materialized-base-inputs", inputs, "--sha256", build.Plan.InputsSHA256, "--target", target) //nolint:forbidigo // debt(process): re-executes forge from fd 3 to verify base inputs
	command.ExtraFiles = []*os.File{file, lease}
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
	command.Dir = directory
	command.Env = []string{"HOME=" + directory, "USER=" + build.Plan.Spec.Target.GuestUser, "LOGNAME=" + build.Plan.Spec.Target.GuestUser, "SOMEWHERE_ROLE=guest", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	command.WaitDelay = runner.WaitDelay
	var output boundedOutput
	command.Stdout = &output
	if err := command.Run(); err != nil {
		return errors.Join(errors.New("current repositories differ from the sealing approval"), ctx.Err())
	}
	var result Materialized
	if decode(output.Bytes(), &result) != nil || result.ManifestSHA256 != build.Plan.InputsSHA256 || result.Target != target || result.ProvisionDirectory != filepath.Join(target, materializedMetadata, "provision") || len(result.Repositories) == 0 {
		return errors.New("installed repository inspection returned an invalid input binding")
	}
	return nil
}

func openSealingCompanion(home *os.Root, build PreparedBuild) (*os.File, error) {
	file, err := strictfile.Open(home, ".local/bin/forge", os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*os.File, error) { _ = file.Close(); return nil, err }
	info, err := file.Stat()
	if err != nil {
		return fail(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode() != 0o755 || stat.Uid != 1000 || stat.Nlink != 1 || info.Size() > 128<<20 {
		return fail(errors.New("installed build companion has unsafe ownership or modes"))
	}
	data, err := io.ReadAll(io.LimitReader(file, (128<<20)+1))
	if err != nil || sum(data) != build.Plan.Spec.CompanionSHA256 {
		return fail(errors.New("installed build companion differs from the sealing approval"))
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	return file, nil
}
