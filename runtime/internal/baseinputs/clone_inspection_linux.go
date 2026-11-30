//go:build linux

package baseinputs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcredentials"
	"github.com/fairly-certain/somewhere/runtime/internal/sealingstate"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
)

func loadCloneInspection(id string) (*os.Root, baseverify.Envelope, SealingPlan, error) {
	var e baseverify.Envelope
	if os.Geteuid() != 0 {
		return nil, e, SealingPlan{}, baseverify.ErrInspection
	}
	state, err := sealingstate.OpenInspection(id)
	if err != nil {
		return nil, e, SealingPlan{}, err
	}
	fail := func(err error) (*os.Root, baseverify.Envelope, SealingPlan, error) {
		_ = state.Close()
		return nil, e, SealingPlan{}, err
	}
	raw, err := readOwnedSealingFile(state, "inspection.json", 0o400, 0, 2<<20)
	if err != nil || decode(raw, &e) != nil || e.Validate() != nil || e.Binding.StepID != id {
		return fail(baseverify.ErrInspection)
	}
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil || sum(self) != e.Binding.Current.VerifierSHA256 {
		return fail(baseverify.ErrInspection)
	}
	reviewed, err := ReviewCloneInputs(e.Inputs, e.Binding.Current.VerifierSHA256)
	if err != nil || reviewed != e.Recipe || e.Recipe.Data.Platform != runtime.GOOS+"-"+runtime.GOARCH {
		return fail(baseverify.ErrInspection)
	}
	plan, err := decodeSealingInputs(e.Inputs)
	if err != nil {
		return fail(err)
	}
	role, err := os.ReadFile("/etc/somewhere/role")
	if err != nil || strings.TrimSpace(string(role)) != "guest" {
		return fail(baseverify.ErrInspection)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != e.Binding.Current.GuestBootID {
		return fail(baseverify.ErrInspection)
	}
	kernel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil || strings.TrimSpace(string(kernel)) != e.Recipe.Data.KernelRelease {
		return fail(baseverify.ErrInspection)
	}
	account, err := user.LookupId("1000")
	if err != nil || account.Username != e.Binding.Current.GuestUser || account.Gid != "1000" || account.HomeDir != "/home/"+account.Username {
		return fail(baseverify.ErrInspection)
	}
	return state, e, plan, nil
}

// RunCloneInspection owns only initial clone inspection. Its receipt is not a
// successful isolation/persistence campaign or permission to publish a base.
func RunCloneInspection(ctx context.Context, id string) (baseverify.Receipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Minute)
	defer cancel()
	workspace, err := openCloneWorkspace(ctx, id)
	if err != nil {
		return baseverify.Receipt{}, err
	}
	defer workspace.close()
	state, e := workspace.state, workspace.envelope
	// Recover an interrupted link before requiring the ordinary single-link file.
	if err := clearPending(state, "receipt.json"); err != nil {
		return baseverify.Receipt{}, err
	}
	if raw, err := readOwnedSealingFile(state, "receipt.json", 0o400, 0, 16384); err == nil {
		var receipt baseverify.Receipt
		if decode(raw, &receipt) != nil || receipt.Validate(e) != nil {
			return receipt, baseverify.ErrInspection
		}
		file, err := strictfile.Open(state, "receipt.json", os.O_RDONLY, 0)
		if err != nil {
			return receipt, err
		}
		err = errors.Join(file.Sync(), file.Close(), syncRoot(state))
		return receipt, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return baseverify.Receipt{}, err
	}
	receipt, err := inspectCloneState(ctx, id, workspace, nil)
	if err != nil {
		return receipt, err
	}
	if err := saveJSON(state, "receipt.json", receipt); err != nil {
		return receipt, err
	}
	return receipt, nil
}

// Tools run in a separate selected-binary process which permanently drops its
// root identity before executing any user-owned tool. All children retain the
// workspace lease and admitted guest process group.
func InspectCloneTools(ctx context.Context, id string, leaseFD int) (string, error) {
	if leaseFD < 3 || leaseFD > 64 {
		return "", baseverify.ErrInspection
	}
	state, e, plan, err := loadCloneInspection(id)
	if err != nil {
		return "", err
	}
	defer func() { _ = state.Close() }()
	homeDirectory := "/home/" + e.Binding.Current.GuestUser
	metadata, err := sealingWorkspace(homeDirectory)
	if err != nil {
		return "", err
	}
	defer func() { _ = metadata.Close() }()
	lease := os.NewFile(uintptr(leaseFD), "inspection-workspace-lease")
	if lease == nil {
		return "", baseverify.ErrInspection
	}
	defer func() { _ = lease.Close() }()
	if err := checkSealingLease(metadata, lease); err != nil {
		return "", err
	}
	raw, err := readOwnedSealingFile(metadata, "build-result.json", 0o400, 1000, 1<<20)
	if err != nil || sum(raw) != plan.Data.Plan.BuildResultSHA256 {
		return "", baseverify.ErrInspection
	}
	var prior BuildResult
	if decode(raw, &prior) != nil {
		return "", baseverify.ErrInspection
	}
	cfg, err := buildConfiguration(plan.Data.Plan.Build.Plan)
	if err != nil {
		return "", err
	}
	if err := checkRecordedBuildVersions(cfg, prior.Versions); err != nil {
		return "", err
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		return "", err
	}
	if err := syscall.Setgid(1000); err != nil {
		return "", err
	}
	if err := syscall.Setuid(1000); err != nil {
		return "", err
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 || os.Geteuid() != 1000 || os.Getegid() != 1000 {
		return "", baseverify.ErrInspection
	}
	inputs := filepath.Join(homeDirectory, ".cache", "somewhere", "base-builds", plan.Data.Plan.Build.SHA256, "inputs")
	env := buildEnvironment(cfg, homeDirectory, e.Binding.Current.GuestUser, inputs, filepath.Join(homeDirectory, ".local", "bin", "forge"), plan.Data.Plan.Build.Plan)
	versions, err := probeBuildToolchainUsing(ctx, cfg, homeDirectory, env, func(ctx context.Context, c runner.Command) (runner.Result, error) {
		return inspectionCommand(ctx, c, lease)
	})
	if err != nil || !reflect.DeepEqual(versions, prior.Versions) {
		return "", errors.New("installed clone tools differ from the original completed build")
	}
	if err := checkSealingLease(metadata, lease); err != nil {
		return "", err
	}
	raw, err = canonicalPlan(versions)
	if err != nil {
		return "", err
	}
	return sum(raw), nil
}
func inspectCloneToolChild(ctx context.Context, id string, lease *os.File) (string, error) {
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer func() { _ = self.Close() }()
	command := exec.CommandContext(ctx, "/proc/self/fd/3", "internal", "inspect-clone-tools", id, "--lease-fd", "4") //nolint:forbidigo // debt(process): re-executes forge with the lease on fd 4; runner has no ExtraFiles
	command.ExtraFiles = []*os.File{self, lease}
	command.Env = []string{"HOME=/root", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	command.WaitDelay = runner.WaitDelay
	var out boundedOutput
	command.Stdout = &out
	if err := command.Run(); err != nil {
		return "", errors.Join(baseverify.ErrInspection, ctx.Err())
	}
	var digest string
	if decode(out.Bytes(), &digest) != nil || !digestPattern.MatchString(digest) {
		return "", baseverify.ErrInspection
	}
	return digest, nil
}
func inspectionCommand(ctx context.Context, c runner.Command, lease *os.File) (runner.Result, error) {
	child := exec.CommandContext(ctx, c.Name, c.Args...) //nolint:forbidigo // debt(process): runs an inspection command holding the lease fd
	child.Dir = c.Dir
	child.Stdin = c.Stdin
	child.ExtraFiles = []*os.File{lease}
	child.WaitDelay = runner.WaitDelay
	child.Env = []string{"HOME=/root", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	if len(c.Env) > 0 {
		child.Env = nil
		keys := make([]string, 0, len(c.Env))
		for k := range c.Env {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			child.Env = append(child.Env, k+"="+c.Env[k])
		}
	}
	var out, diagnostic boundedOutput
	child.Stdout = &out
	child.Stderr = &diagnostic
	err := child.Run()
	code := 0
	if err != nil {
		code = -1
		var exited *exec.ExitError
		if errors.As(err, &exited) {
			code = exited.ExitCode()
		}
	}
	if err != nil {
		// Name the command and its last stderr lines, so a refused probe says
		// which program refused and why, not just "exit status 1".
		lines := strings.Split(strings.TrimSpace(diagnostic.String()), "\n")
		if len(lines) > 3 {
			lines = lines[len(lines)-3:]
		}
		err = fmt.Errorf("%s %s: %w: %s", c.Name, strings.Join(c.Args[:min(len(c.Args), 2)], " "), err, strings.Join(lines, "; "))
	}
	return runner.Result{Stdout: out.Bytes(), Stderr: diagnostic.Bytes(), ExitCode: code}, err
}
func checkCloneIdentity(ctx context.Context, b baseverify.Binding, lease *os.File) error {
	raw, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return err
	}
	actual := map[string]string{}
	for _, token := range strings.Fields(string(raw)) {
		if !strings.HasPrefix(token, "sw.") {
			continue
		}
		k, v, ok := strings.Cut(token, "=")
		if _, duplicate := actual[k]; !ok || duplicate {
			return baseverify.ErrInspection
		}
		actual[k] = v
	}
	expected := map[string]string{"sw.identity": "1", "sw.machine": b.Current.MachineID, "sw.root": b.Current.RootID, "sw.guid": b.Current.RootGUID, "sw.name": b.Name}
	if !reflect.DeepEqual(actual, expected) {
		return baseverify.ErrInspection
	}
	etc, err := sealingDirectory([]string{"etc"}, 0, false)
	if err != nil {
		return err
	}
	defer func() { _ = etc.Close() }()
	identity, err := readOwnedSealingFile(etc, "machine-id", 0, 0, 128)
	if err != nil || strings.TrimSpace(string(identity)) != b.GuestMachineID {
		return baseverify.ErrInspection
	}
	name, err := readOwnedSealingFile(etc, "hostname", 0o644, 0, 128)
	if err != nil || string(name) != b.Name+"\n" {
		return baseverify.ErrInspection
	}
	hostname, err := os.Hostname()
	if err != nil || hostname != b.Name {
		return baseverify.ErrInspection
	}
	for _, kind := range []string{"rsa", "ecdsa", "ed25519"} {
		path := "ssh/ssh_host_" + kind + "_key"
		if _, err := readOwnedSealingFile(etc, path, 0o600, 0, 32768); err != nil {
			return err
		}
		public, err := readOwnedSealingFile(etc, path+".pub", 0o644, 0, 32768)
		if err != nil {
			return err
		}
		derived, err := inspectionCommand(ctx, runner.Command{Name: "/usr/bin/ssh-keygen", Args: []string{"-y", "-f", "/etc/" + path}}, lease)
		if err != nil {
			return baseverify.ErrInspection
		}
		if !matchingClonePublicKey(public, derived.Stdout, b.PublicKeys[kind]) {
			return baseverify.ErrInspection
		}
	}
	return nil
}

func matchingClonePublicKey(public, derived []byte, expected string) bool {
	parts := strings.Fields(string(public))
	key := strings.Fields(string(derived))
	if len(parts) < 2 || sum([]byte(strings.Join(parts[:2], " "))) != expected {
		return false
	}
	return len(key) >= 2 && slices.Equal(key[:2], parts[:2])
}

func inspectCloneState(ctx context.Context, id string, w *cloneWorkspace, repositories func() error) (baseverify.Receipt, error) {
	e, plan, metadata, lease := w.envelope, w.plan, w.metadata, w.lease
	homeDirectory := "/home/" + e.Binding.Current.GuestUser
	if repositories == nil {
		repositories = func() error {
			home, err := os.OpenRoot(homeDirectory)
			if err != nil {
				return err
			}
			defer func() { _ = home.Close() }()
			return verifySealingRepositories(ctx, home, homeDirectory, plan.Data.Plan.Build, lease)
		}
	}
	checkCredentials := func() error { return checkCloneCredentials(ctx, e.Binding.Current.GuestUser, lease) }
	if err := checkCredentials(); err != nil {
		return baseverify.Receipt{}, err
	}
	if _, err := inspectionCommand(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"start", "postgresql.service"}}, lease); err != nil {
		return baseverify.Receipt{}, fmt.Errorf("cannot start the clone's local PostgreSQL service: %w", err)
	}
	home, err := os.OpenRoot(homeDirectory)
	if err != nil {
		return baseverify.Receipt{}, err
	}
	defer func() { _ = home.Close() }()
	version, err := inspectPreparedLocalDataUsing(ctx, plan, homeDirectory, e.Binding.Current.GuestUser, home, metadata, lease, repositories)
	if err != nil {
		return baseverify.Receipt{}, err
	}
	tools, err := inspectCloneToolChild(ctx, id, lease)
	if err != nil {
		return baseverify.Receipt{}, err
	}
	if err := checkCredentials(); err != nil {
		return baseverify.Receipt{}, err
	}
	if err := checkCloneStorage(ctx, e.Binding.Storage, lease); err != nil {
		return baseverify.Receipt{}, err
	}
	if err := checkCloneIdentity(ctx, e.Binding, lease); err != nil {
		return baseverify.Receipt{}, err
	}
	if err := noGuestLoginProcesses(); err != nil {
		return baseverify.Receipt{}, err
	}
	if err := checkSealingLease(metadata, lease); err != nil {
		return baseverify.Receipt{}, err
	}
	receipt := baseverify.Receipt{Schema: 1, Binding: e.Binding, InputsSHA256: e.Recipe.InputsSHA256, DataPlanSHA256: plan.Data.SHA256, DataResultSHA256: plan.ResultSHA256, LocalVersion: version, ToolsSHA256: tools, CheckedAt: time.Now().UTC()}
	if receipt.Validate(e) != nil {
		return receipt, baseverify.ErrInspection
	}
	return receipt, nil
}
func checkCloneCredentials(ctx context.Context, user string, lease *os.File) error {
	for _, check := range guestcredentials.BaseChecks(user) {
		if _, err := inspectionCommand(ctx, check, lease); err != nil {
			return errors.New("private credentials remain in a verification clone") //nolint:gocritic // ok(cause): the check's output may hold the credentials it found
		}
	}
	return nil
}
