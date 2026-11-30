//go:build linux

package baseinputs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/sealingstate"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
	"golang.org/x/sys/unix"
)

// SealingDataVerifier verifies pack-specific local database state against a
// SealingPlan and returns the observed local database version.
type SealingDataVerifier func(ctx context.Context, plan SealingPlan, homeDirectory, guestUser string, lease *os.File) (string, error)

var (
	sealingDataVerifierMu sync.RWMutex
	sealingDataVerifier   SealingDataVerifier
)

// RegisterSealingDataVerifier registers a workload pack's local database sealing
// verifier. Passing nil restores the default fail-closed refusal.
func RegisterSealingDataVerifier(fn SealingDataVerifier) {
	sealingDataVerifierMu.Lock()
	sealingDataVerifier = fn
	sealingDataVerifierMu.Unlock()
}

// VerifySealingData is the root preparation recipe's fixed local-only child.
// It keeps the inherited open-file-description lock: never explicitly unlock
// it, since the parent must retain exclusion through PostgreSQL shutdown.
func VerifySealingData(ctx context.Context, reservation string, leaseFD int) (baseseal.Receipt, error) {
	return inspectSealingData(ctx, reservation, leaseFD, false)
}

// PrepareSealingData additionally retains only the approved public npm routing
// file. The fixed preparation parent must already have stopped guest writers.
// Clean PostgreSQL shutdown and immutable capture remain the parent's work.
func PrepareSealingData(ctx context.Context, reservation string, leaseFD int) (baseseal.Receipt, error) {
	return inspectSealingData(ctx, reservation, leaseFD, true)
}

func inspectSealingData(ctx context.Context, reservation string, leaseFD int, prepare bool) (baseseal.Receipt, error) {
	if os.Geteuid() != 0 || leaseFD < 3 || leaseFD > 64 {
		return baseseal.Receipt{}, errors.New("application sealing verification requires its root preparation parent and inherited lease")
	}
	role, err := os.ReadFile("/etc/somewhere/role")
	if err != nil || strings.TrimSpace(string(role)) != "guest" {
		return baseseal.Receipt{}, errors.New("application sealing verification requires a Linux guest")
	}
	state, err := sealingstate.Open(reservation)
	if err != nil {
		return baseseal.Receipt{}, err
	}
	defer func() { _ = state.Close() }()
	encoded, err := readOwnedSealingFile(state, "data-binding.json", 0o400, 0, 1<<20)
	if err != nil {
		return baseseal.Receipt{}, err
	}
	var binding baseseal.Binding
	if decode(encoded, &binding) != nil || binding.Validate() != nil || binding.ReservationID != reservation {
		return baseseal.Receipt{}, errors.New("invalid retained application sealing binding")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != binding.GuestBootID {
		return baseseal.Receipt{}, errors.New("application sealing belongs to another guest boot")
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return baseseal.Receipt{}, err
	}
	digest := sha256.New()
	_, hashErr := io.Copy(digest, self)
	_ = self.Close()
	if hashErr != nil || hex.EncodeToString(digest.Sum(nil)) != binding.VerifierSHA256 {
		return baseseal.Receipt{}, errors.New("application sealing verifier differs from its retained identity")
	}
	payload, err := readOwnedSealingFile(state, sealingPlanName, 0o400, 0, 1<<20)
	if err != nil {
		return baseseal.Receipt{}, err
	}
	if sum(payload) != binding.SealingSHA256 {
		return baseseal.Receipt{}, errors.New("sealing inputs differ from the root reservation")
	}
	plan, err := decodeSealingInputs(baseseal.Inputs{SHA256: binding.SealingSHA256, Payload: payload})
	if err != nil {
		return baseseal.Receipt{}, err
	}
	target := plan.Data.Plan.Build.Plan.Spec.Target
	if target.MachineID != binding.MachineID || target.RootID != binding.RootID || target.RootGUID != binding.RootGUID || target.GuestUser != binding.GuestUser {
		return baseseal.Receipt{}, errors.New("sealing inputs belong to another reserved root")
	}
	account, err := user.LookupId("1000")
	if err != nil || account.Username != binding.GuestUser || account.HomeDir != "/home/"+binding.GuestUser {
		return baseseal.Receipt{}, errors.New("sealing inputs belong to another guest account")
	}
	identity, err := os.ReadFile("/etc/machine-id")
	if err != nil || strings.TrimSpace(string(identity)) != target.GuestMachineID {
		return baseseal.Receipt{}, errors.New("sealing inputs belong to another guest identity")
	}
	kernel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil || strings.TrimSpace(string(kernel)) != target.KernelRelease {
		return baseseal.Receipt{}, errors.New("sealing inputs belong to another guest kernel")
	}
	metadata, err := sealingWorkspace(account.HomeDir)
	if err != nil {
		return baseseal.Receipt{}, err
	}
	defer func() { _ = metadata.Close() }()
	lease := os.NewFile(uintptr(leaseFD), "inherited-workspace-lease")
	if lease == nil {
		return baseseal.Receipt{}, errors.New("missing inherited workspace lease")
	}
	defer func() { _ = lease.Close() }()
	if err := checkSealingLease(metadata, lease); err != nil {
		return baseseal.Receipt{}, err
	}
	home, err := os.OpenRoot(account.HomeDir)
	if err != nil {
		return baseseal.Receipt{}, err
	}
	defer func() { _ = home.Close() }()
	version, err := inspectPreparedLocalData(ctx, plan, account.HomeDir, account.Username, home, metadata, lease)
	if err != nil {
		return baseseal.Receipt{}, err
	}
	receipt := baseseal.Receipt{Schema: 1, Binding: binding, DataPlanSHA256: plan.Data.SHA256, DataResultSHA256: plan.ResultSHA256, LocalVersion: version, CheckedAt: time.Now().UTC()}
	if prepare {
		if err := noGuestLoginProcesses(); err != nil {
			return baseseal.Receipt{}, err
		}
		expected, err := sealingNPMRouting(plan)
		if err != nil {
			return baseseal.Receipt{}, err
		}
		if err := preserveSealingRouting(ctx, home, state, binding, expected); err != nil {
			return baseseal.Receipt{}, err
		}
		receipt.RoutingSHA256 = sum(expected)
	}
	return receipt, nil
}

// Inspect the unchanged source receipts against files and SQL in the current root.
func inspectPreparedLocalData(ctx context.Context, plan SealingPlan, homeDirectory, guestUser string, home, metadata *os.Root, lease *os.File) (string, error) {
	return inspectPreparedLocalDataUsing(ctx, plan, homeDirectory, guestUser, home, metadata, lease, func() error { return verifySealingRepositories(ctx, home, homeDirectory, plan.Data.Plan.Build, lease) })
}
func inspectPreparedLocalDataUsing(ctx context.Context, plan SealingPlan, homeDirectory, guestUser string, home, metadata *os.Root, lease *os.File, repositories func() error) (string, error) {
	expectedIntent, err := canonicalPlan(plan.Data)
	if err != nil {
		return "", err
	}
	for _, expected := range []struct{ name, digest string }{{"data-intent.json", sum(expectedIntent)}, {"data-result.json", plan.ResultSHA256}, {"build-result.json", plan.Data.Plan.BuildResultSHA256}, {buildPlanName, plan.Data.Plan.Build.SHA256}} {
		value, err := readOwnedSealingFile(metadata, expected.name, 0o400, 1000, 1<<20)
		if err != nil || sum(value) != expected.digest {
			return "", errors.New("retained guest metadata differs from the sealing approval: " + expected.name)
		}
	}
	cfg, err := buildConfiguration(plan.Data.Plan.Build.Plan)
	if err != nil {
		return "", err
	}
	public, err := readOwnedSealingFile(home, strings.TrimPrefix(config.GlobalPath(homeDirectory), homeDirectory+"/"), 0, 1000, 1<<20)
	if err != nil || !bytes.Equal(public, cfg.Guest().Document()) {
		return "", errors.New("installed public configuration differs from the sealing approval")
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return "", fmt.Errorf("cannot disable verifier core dumps: %w", err)
	}
	if err := repositories(); err != nil {
		return "", err
	}
	var version string
	if plan.Data.Plan.Build.Plan.Spec.Pack != nil {
		version, err = verifyPackData(ctx, plan, cfg, homeDirectory, guestUser, metadata, lease)
	} else {
		sealingDataVerifierMu.RLock()
		verifyData := sealingDataVerifier
		sealingDataVerifierMu.RUnlock()
		if verifyData == nil {
			return "", ErrDataPackUnavailable
		}
		version, err = verifyData(ctx, plan, homeDirectory, guestUser, lease)
	}
	if err != nil {
		return "", fmt.Errorf("current local data differs from the completed sealing receipt: %w", err)
	}
	if version != plan.Result.LocalVersion {
		return "", errors.New("current local PostgreSQL version differs from the completed sealing receipt")
	}
	if err := checkSealingLease(metadata, lease); err != nil {
		return "", err
	}
	return version, nil
}

func sealingWorkspace(home string) (*os.Root, error) {
	if filepath.Clean(home) != home || !strings.HasPrefix(home, "/home/") || strings.Contains(strings.TrimPrefix(home, "/home/"), "/") {
		return nil, errors.New("invalid sealing home")
	}
	return sealingDirectory([]string{"home", filepath.Base(home), "stack", materializedMetadata}, 1000, true)
}

func sealingDirectory(parts []string, owner uint32, private bool) (*os.Root, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	fail := func() (*os.Root, error) {
		_ = root.Close()
		return nil, errors.New("sealing directory ownership or permissions differ")
	}
	for index, part := range parts {
		info, err := root.Lstat(part)
		if err != nil {
			return fail()
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		want := uint32(0)
		if owner != 0 && index > 0 {
			want = owner
		}
		if !info.IsDir() || !ok || stat.Uid != want || info.Mode().Perm()&0o022 != 0 {
			return fail()
		}
		if private && index == len(parts)-1 && info.Mode().Perm() != 0o700 {
			return fail()
		}
		next, err := root.OpenRoot(part)
		if err != nil {
			return fail()
		}
		opened, err := next.Stat(".")
		if err != nil || !os.SameFile(info, opened) {
			_ = next.Close()
			return fail()
		}
		_ = root.Close()
		root = next
	}
	return root, nil
}

func readOwnedSealingFile(root *os.Root, name string, mode os.FileMode, owner uint32, limit int64) ([]byte, error) {
	file, err := strictfile.Open(root, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || stat.Uid != owner || stat.Nlink != 1 || info.Size() > limit || info.Mode().Perm()&0o022 != 0 || mode != 0 && info.Mode().Perm() != mode {
		return nil, errors.New("sealing input must be a bounded owned regular file")
	}
	value, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(value)) > limit {
		return nil, errors.New("sealing input exceeds its byte limit")
	}
	return value, nil
}

func checkSealingLease(metadata *os.Root, lease *os.File) error {
	info, err := lease.Stat()
	if err != nil {
		return fmt.Errorf("cannot inspect the inherited workspace lease: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() != 0 || !ok || stat.Uid != 1000 || stat.Nlink != 1 {
		return errors.New("invalid inherited workspace lease")
	}
	file, err := strictfile.Open(metadata, "build.lock", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		return errors.New("inherited lease belongs to another workspace")
	}
	// An independent descriptor must already be excluded. Do not silently
	// turn an unlocked descriptor into an approved inherited lease.
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		_ = unix.Flock(int(file.Fd()), unix.LOCK_UN)
		return errors.New("workspace lease was not held by the preparation parent")
	} else if !errors.Is(err, unix.EWOULDBLOCK) {
		return fmt.Errorf("cannot inspect workspace lease exclusion: %w", err)
	}
	if err := unix.Flock(int(lease.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("sealing workspace lease is not exclusive: %w", err)
	}
	var filesystem unix.Stat_t
	if err := unix.Stat("/", &filesystem); err != nil || stat.Dev != filesystem.Dev {
		return errors.New("sealing lease is not on the captured root filesystem")
	}
	return nil
}
