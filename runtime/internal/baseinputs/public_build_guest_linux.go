package baseinputs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/sealingstate"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
	"github.com/fairly-certain/somewhere/runtime/internal/temporaryaccess"
	"golang.org/x/sys/unix"
)

// RunPublicBuildGuest retains the root-owned executable and work lock while
// running the selected recipe as the ordinary guest account in the same group.
func RunPublicBuildGuest(ctx context.Context, id, expectedBoot string, output, diagnostic io.Writer) error {
	return runPublicGuest(ctx, id, expectedBoot, nil, output, diagnostic, false)
}

func RunPublicDataGuest(ctx context.Context, id, expectedBoot string, input io.Reader, output, diagnostic io.Writer) error {
	return runPublicGuest(ctx, id, expectedBoot, input, output, diagnostic, true)
}

func runPublicGuest(ctx context.Context, id, expectedBoot string, input io.Reader, output, diagnostic io.Writer, data bool) error {
	role, err := os.ReadFile("/etc/somewhere/role")
	if os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(role)) != "guest" {
		return basework.Refused("os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(role)) != \"guest\"")
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || !slices.Contains(strings.Fields(string(cmdline)), "sw.builder_profile="+basework.BuilderProfile) {
		return basework.Refused("err != nil || !slices.Contains(strings.Fields(string(cmdline)), \"sw.builder_profile=\"+basework.BuilderProfile)")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != expectedBoot {
		return basework.Refused("err != nil || strings.TrimSpace(string(boot)) != expectedBoot")
	}
	state, err := sealingstate.OpenPublicBuild(id)
	if err != nil {
		return err
	}
	defer func() { _ = state.Close() }()
	lock, err := strictfile.Open(state, "lock", os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	lockInfo, err := lock.Stat()
	if err != nil {
		return err
	}
	lockStat, ok := lockInfo.Sys().(*syscall.Stat_t)
	if !ok || lockInfo.Mode() != 0o600 || lockStat.Uid != 0 || lockStat.Nlink != 1 || lockInfo.Size() != 0 {
		return basework.Refused("!ok || lockInfo.Mode() != 0o600 || lockStat.Uid != 0 || lockStat.Nlink != 1 || lockInfo.Size() != 0")
	}
	// An earlier command for this build that is still alive holds the lock,
	// even when the host abandoned it. Refuse at once and name it.
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return errors.Join(basework.ErrWork, fmt.Errorf("an earlier command for build %s is still running in this guest: %s", id, lockHolder(lock)))
		}
		return basework.Refused("err != nil")
	}
	raw, err := readOwnedSealingFile(state, "envelope.json", 0o400, 0, 2*basework.MaxMetadataBytes)
	if err != nil {
		return err
	}
	var envelope basework.Envelope
	if decode(raw, &envelope) != nil || envelope.Validate() != nil || envelope.BuildID != id {
		return basework.Refused("decode(raw, &envelope) != nil || envelope.Validate() != nil || envelope.BuildID != id")
	}
	target := envelope.Review.Target
	account, err := user.LookupId("1000")
	if err != nil || account.Username != target.GuestUser || account.HomeDir != "/home/"+account.Username {
		return basework.Refused("err != nil || account.Username != target.GuestUser || account.HomeDir != \"/home/\"+account.Username")
	}
	identity, err := os.ReadFile("/etc/machine-id")
	if err != nil || strings.TrimSpace(string(identity)) != target.GuestMachineID {
		return basework.Refused("err != nil || strings.TrimSpace(string(identity)) != target.GuestMachineID")
	}
	kernel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil || strings.TrimSpace(string(kernel)) != target.KernelRelease {
		return basework.Refused("err != nil || strings.TrimSpace(string(kernel)) != target.KernelRelease")
	}
	self, err := strictfile.Open(state, "forge", os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = self.Close() }()
	info, err := self.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode() != 0o555 || stat.Uid != 0 || stat.Nlink != 1 || info.Size() > 128<<20 {
		return basework.Refused("!ok || info.Mode() != 0o555 || stat.Uid != 0 || stat.Nlink != 1 || info.Size() > 128<<20")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, self); err != nil || hex.EncodeToString(hash.Sum(nil)) != envelope.Review.CompanionSHA256 {
		return basework.Refused("err != nil || hex.EncodeToString(hash.Sum(nil)) != envelope.Review.CompanionSHA256")
	}
	if _, err := self.Seek(0, io.SeekStart); err != nil {
		return err
	}
	inputs, err := json.Marshal(envelope.Inputs)
	if err != nil {
		return err
	}
	cache := filepath.Join(account.HomeDir, ".cache", "somewhere", "base-builds", envelope.Review.BuildSHA256)
	args := []string{"internal", "provision-public-base-build", filepath.Join(cache, "inputs"), filepath.Join(cache, "plan"), "--work-lease-fd", "4"}
	stdin := io.Reader(bytes.NewReader(inputs))
	if data {
		if err := checkGuestDataLeasePolicy(account.Username); err != nil {
			return err
		}
		if err := protectGuestDataDumps(); err != nil {
			return err
		}
		incoming, err := basework.ReadDataEnvelope(input)
		if err != nil || !reflect.DeepEqual(incoming.Approval.Build, envelope) {
			return basework.Refused("err != nil || !reflect.DeepEqual(incoming.Approval.Build, envelope)")
		}
		_, review, err := inspectPublicData(incoming.Approval, envelope.Review.CompanionSHA256)
		if err != nil || review != incoming.Review {
			return basework.Refused("err != nil || review != incoming.Review")
		}
		var prefix bytes.Buffer
		if err := basework.WriteDataEnvelope(&prefix, incoming); err != nil {
			return err
		}
		stdin = io.MultiReader(&prefix, input)
		args = []string{"internal", "provision-public-base-data", "--work-lease-fd", "4", "--expected-boot-id", expectedBoot}
	}
	command := exec.CommandContext(ctx, "/proc/self/fd/3", args...) //nolint:forbidigo // debt(process): re-executes forge from fd 3 for the public build
	command.ExtraFiles = []*os.File{self, lock}
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000, Groups: []uint32{}}}
	command.Dir = account.HomeDir
	command.Env = []string{"HOME=" + account.HomeDir, "USER=" + account.Username, "LOGNAME=" + account.Username, "SHELL=/bin/bash", "SOMEWHERE_ROLE=guest", "LANG=C.UTF-8", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	// The child's stdin is an OS pipe this process feeds. With a plain reader,
	// exec.Cmd.Wait would wait for the copy goroutine, which ends only when
	// this process's own stdin ends; the host keeps that open until the child
	// asks for its credential, so a child that exited early hung its parent
	// and the host forever (F75 in the base rethink, 9 November 2026).
	stdinReader, stdinWriter, err := os.Pipe()
	if err != nil {
		return err
	}
	command.Stdin = stdinReader
	feed := make(chan error, 1)
	go func() {
		_, err := io.Copy(stdinWriter, stdin)
		_ = stdinWriter.Close()
		feed <- err
	}()
	// On cancellation the ordinary-account worker gets SIGTERM, so it can
	// record its incomplete attempt and release build.lock, and SIGKILL only
	// after publicWorkerGrace. The guest agent stops the group at its own grace.
	command.Cancel = func() error { return command.Process.Signal(syscall.SIGTERM) }
	var result boundedOutput
	command.Stdout, command.Stderr, command.WaitDelay = &result, diagnostic, publicWorkerGrace
	if data {
		command.Stdout = output
	}
	runErr := command.Run()
	_ = stdinReader.Close()
	if runErr != nil {
		return errors.Join(basework.ErrWork, fmt.Errorf("guest base program exited: %w", runErr), ctx.Err())
	}
	if data {
		return nil
	}
	var receipt basework.Result
	if decode(result.Bytes(), &receipt) != nil || receipt.Validate(envelope.Review) != nil {
		return basework.Refused("decode(result.Bytes(), &receipt) != nil || receipt.Validate(envelope.Review) != nil")
	}
	_, err = output.Write(result.Bytes())
	return err
}

// publicWorkerGrace stays below the guest agent's ten-second cancellation grace.
const publicWorkerGrace = 8 * time.Second

// Exec resets dumpability. The isolated builder also needs a guest-wide discard
// handler so PostgreSQL children cannot persist a piped core dump. The caller
// has already verified root, guest role and the protected builder profile.
func protectGuestDataDumps() error {
	if err := temporaryaccess.ProtectProcess(); err != nil {
		return err
	}
	info, err := os.Stat("/usr/bin/false")
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o111 == 0 {
		return basework.Refused("!ok || !info.Mode().IsRegular() || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o111 == 0")
	}
	const setting = "|/usr/bin/false"
	if err := os.WriteFile("/proc/sys/kernel/core_pattern", []byte(setting), 0o600); err != nil { //nolint:forbidigo // ok(files): sets the kernel core_pattern in /proc, not a file
		return err
	}
	actual, err := os.ReadFile("/proc/sys/kernel/core_pattern")
	if err != nil || strings.TrimSpace(string(actual)) != setting {
		return basework.Refused("err != nil || strings.TrimSpace(string(actual)) != setting")
	}
	return nil
}

func checkGuestDataLeasePolicy(user string) error {
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	actual, err := readOwnedSealingFile(root, "etc/sudoers.d/90-forge-guest", 0o440, 0, 4096)
	expected := user + " ALL=(ALL) NOPASSWD:ALL\nDefaults:" + user + " closefrom_override\n"
	if err != nil || !bytes.Equal(actual, []byte(expected)) {
		return basework.Refused("err != nil || !bytes.Equal(actual, []byte(expected))")
	}
	return nil
}
