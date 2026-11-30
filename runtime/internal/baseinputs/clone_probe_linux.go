//go:build linux

package baseinputs

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"github.com/fairly-certain/somewhere/runtime/internal/sealingstate"
)

func readRepositoryProbe(state *os.Root, e baseverify.Envelope) (baseverify.ProbeSpec, error) {
	raw, err := readOwnedSealingFile(state, "probe.json", 0o400, 0, 16384)
	var spec baseverify.ProbeSpec
	if err != nil || decode(raw, &spec) != nil || spec.Validate(e) != nil {
		return spec, baseverify.ErrInspection
	}
	return spec, nil
}

// RunCloneRepositoryProbe executes only the fixed Git part of a campaign. SQL,
// host acknowledgement and campaign completion remain separate obligations.
func RunCloneRepositoryProbe(ctx context.Context, id string) (baseverify.RepositoryProbeReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Minute)
	defer cancel()
	w, err := openCloneWorkspace(ctx, id)
	if err != nil {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	defer w.close()
	e := w.envelope
	spec, err := readRepositoryProbe(w.state, e)
	if err != nil {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	if err := checkCloneCompanion(w); err != nil {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	previous := ""
	if spec.Phase == "persist" {
		previous, err = checkRepositoryProbePredecessor(e, spec)
		if err != nil {
			return baseverify.RepositoryProbeReceipt{}, err
		}
	}
	if err := clearPending(w.state, "repository-receipt.json"); err != nil {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	if raw, err := readOwnedSealingFile(w.state, "repository-receipt.json", 0o400, 0, 16384); err == nil {
		var receipt baseverify.RepositoryProbeReceipt
		if decode(raw, &receipt) != nil || receipt.Validate(e, spec) != nil {
			return receipt, baseverify.ErrInspection
		}
		return receipt, syncCloneReceipt(w.state, "repository-receipt.json")
	} else if !errors.Is(err, os.ErrNotExist) {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	proof, err := cloneRepositoryChild(ctx, id, w.lease)
	if err != nil {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	if previous != "" && proof != previous {
		return baseverify.RepositoryProbeReceipt{}, baseverify.ErrInspection
	}
	if err := checkCloneStorage(ctx, e.Binding.Storage, w.lease); err != nil {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	if err := checkCloneIdentity(ctx, e.Binding, w.lease); err != nil {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	if err := noGuestLoginProcesses(); err != nil {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	if err := checkSealingLease(w.metadata, w.lease); err != nil {
		return baseverify.RepositoryProbeReceipt{}, err
	}
	receipt := baseverify.RepositoryProbeReceipt{Schema: 1, Binding: e.Binding, SpecSHA256: spec.SHA256(), RepositoriesSHA256: proof, CheckedAt: time.Now().UTC()}
	if err := receipt.Validate(e, spec); err != nil {
		return receipt, err
	}
	if err := saveJSON(w.state, "repository-receipt.json", receipt); err != nil {
		return receipt, err
	}
	return receipt, nil
}

func checkRepositoryProbePredecessor(e baseverify.Envelope, spec baseverify.ProbeSpec) (string, error) {
	state, prior, write, err := openProbePredecessor(e, spec)
	if err != nil {
		return "", err
	}
	defer func() { _ = state.Close() }()
	var raw []byte
	raw, err = readOwnedSealingFile(state, "repository-receipt.json", 0o400, 0, 16384)
	var receipt baseverify.RepositoryProbeReceipt
	if err != nil || decode(raw, &receipt) != nil || receipt.Validate(prior, write) != nil {
		return "", baseverify.ErrInspection
	}
	return receipt.RepositoriesSHA256, nil
}

// ProbeCloneRepositories loads the root-owned binding before dropping root
// permanently. Every mutating Git child keeps the inherited workspace lease.
func ProbeCloneRepositories(ctx context.Context, id string, leaseFD int) (string, error) {
	if leaseFD < 3 || leaseFD > 64 {
		return "", baseverify.ErrInspection
	}
	state, e, plan, err := loadCloneInspection(id)
	if err != nil {
		return "", err
	}
	defer func() { _ = state.Close() }()
	spec, err := readRepositoryProbe(state, e)
	if err != nil {
		return "", err
	}
	metadata, err := sealingWorkspace("/home/" + e.Binding.Current.GuestUser)
	if err != nil {
		return "", err
	}
	defer func() { _ = metadata.Close() }()
	lease := os.NewFile(uintptr(leaseFD), "repository-probe-lease")
	if lease == nil {
		return "", baseverify.ErrInspection
	}
	defer func() { _ = lease.Close() }()
	if err := checkSealingLease(metadata, lease); err != nil {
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
	home := "/home/" + e.Binding.Current.GuestUser
	inputs := filepath.Join(home, ".cache", "somewhere", "base-builds", plan.Data.Plan.Build.SHA256, "inputs")
	proof, err := probeMaterialized(ctx, inputs, plan.Data.Plan.Build.Plan.InputsSHA256, filepath.Join(home, "stack"), spec.Challenge, e.Binding.Current.MachineID, spec.Phase == "write", func(ctx context.Context, c runner.Command) (runner.Result, error) {
		return inspectionCommand(ctx, c, lease)
	})
	if err != nil {
		return "", err
	}
	if err := checkSealingLease(metadata, lease); err != nil {
		return "", err
	}
	return proof, nil
}
func cloneRepositoryChild(ctx context.Context, id string, lease *os.File) (string, error) {
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer func() { _ = self.Close() }()
	command := exec.CommandContext(ctx, "/proc/self/fd/3", "internal", "probe-clone-repositories", id, "--lease-fd", "4") //nolint:forbidigo // debt(process): re-executes forge with the lease on fd 4; runner has no ExtraFiles
	command.ExtraFiles = []*os.File{self, lease}
	command.Env = []string{"HOME=/root", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	command.WaitDelay = runner.WaitDelay
	var output boundedOutput
	command.Stdout = &output
	if err := command.Run(); err != nil {
		return "", errors.Join(baseverify.ErrInspection, ctx.Err())
	}
	var digest string
	if decode(output.Bytes(), &digest) != nil || !digestPattern.MatchString(digest) {
		return "", baseverify.ErrInspection
	}
	return digest, nil
}

func openProbePredecessor(e baseverify.Envelope, spec baseverify.ProbeSpec) (*os.Root, baseverify.Envelope, baseverify.ProbeSpec, error) {
	state, err := sealingstate.OpenInspection(spec.WriteStepID)
	if err != nil {
		return nil, baseverify.Envelope{}, baseverify.ProbeSpec{}, err
	}
	fail := func() (*os.Root, baseverify.Envelope, baseverify.ProbeSpec, error) {
		_ = state.Close()
		return nil, baseverify.Envelope{}, baseverify.ProbeSpec{}, baseverify.ErrInspection
	}
	raw, err := readOwnedSealingFile(state, "inspection.json", 0o400, 0, 2<<20)
	var prior baseverify.Envelope
	if err != nil || decode(raw, &prior) != nil || prior.Validate() != nil {
		return fail()
	}
	write, err := readRepositoryProbe(state, prior)
	if err != nil || write.Phase != "write" || write.VolumePolicy != spec.VolumePolicy || write.WriteStepID != spec.WriteStepID || !reflect.DeepEqual(write.Challenge, spec.Challenge) {
		return fail()
	}
	a, b := prior.Binding, e.Binding
	if a.Current.MachineID != b.Current.MachineID || a.Current.RootID != b.Current.RootID || a.Current.RootGUID != b.Current.RootGUID || a.GuestMachineID != b.GuestMachineID || a.Name != b.Name || !reflect.DeepEqual(a.PublicKeys, b.PublicKeys) || a.Current.GuestBootID == b.Current.GuestBootID {
		return fail()
	}
	return state, prior, write, nil
}
