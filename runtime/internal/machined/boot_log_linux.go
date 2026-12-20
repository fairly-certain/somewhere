package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const supervisorDirectory = "/usr/local/lib/somewhere/runtime"

// This private, immutable invocation crosses the one-shot activation boundary.
// It contains no caller command, environment, disk path or mutable network plan.
type launchInvocation struct {
	ResumeGenerationID string `json:"resume_generation_id,omitempty"`
	AttemptID          string `json:"attempt_id"`
	MachineID          string `json:"machine_id"`
	HostBootID         string `json:"host_boot_id"`
	VMM                string `json:"vmm"`
	UID                uint32 `json:"uid"`
	GID                uint32 `json:"gid"`
}

func invocationFor(a LaunchAttempt) launchInvocation {
	return launchInvocation{ResumeGenerationID: a.ResumeGenerationID, AttemptID: a.ID, MachineID: a.MachineID, HostBootID: a.HostBootID, VMM: a.Plan.VMM.ManifestSHA256, UID: a.Plan.Identity.UID, GID: a.Plan.Identity.GID}
}

func (i launchInvocation) unit() string {
	return "forge-vm-" + i.MachineID + "-" + i.AttemptID + ".service"
}

func (i launchInvocation) command(directory string) (string, []string, error) {
	if !importIDPattern.MatchString(i.AttemptID) || !importIDPattern.MatchString(i.MachineID) || !bootIDPattern.MatchString(i.HostBootID) || !artifactDigestPattern.MatchString(i.VMM) || i.UID == 0 || i.GID == 0 {
		return "", nil, ErrLaunchConflict
	}
	vmm := filepath.Join(directory, "artifacts", "objects", "vmm", i.VMM)
	args := []string{"--id", i.AttemptID, "--exec-file", filepath.Join(vmm, "firecracker"), "--uid", strconv.FormatUint(uint64(i.UID), 10), "--gid", strconv.FormatUint(uint64(i.GID), 10), "--cgroup-version", "2", "--parent-cgroup", "system.slice/" + i.unit(), "--chroot-base-dir", filepath.Join(directory, "j"), "--new-pid-ns", "--", "--api-sock", "/a.sock", "--config-file", "/boot.json"}
	if i.ResumeGenerationID != "" {
		if !importIDPattern.MatchString(i.ResumeGenerationID) {
			return "", nil, ErrResume
		}
		args = args[:len(args)-2]
	}
	return filepath.Join(vmm, "jailer"), args, nil
}

func (n nativeLauncher) Supervisor(ctx context.Context) (string, error) {
	name, err := os.Executable()
	if err != nil {
		return "", err
	}
	return name, verifySupervisor(ctx, name)
}

var supervisorVerifyCache = newVerifiedSnapshotCache()

func verifySupervisor(ctx context.Context, name string) error {
	parent := filepath.Dir(name)
	base := filepath.Base(name)
	wantDigest := filepath.Base(parent)
	if filepath.Dir(parent) != supervisorDirectory || (base != "somewhere" && base != "sw-machined") || !artifactDigestPattern.MatchString(wantDigest) {
		return errors.New("install the pinned Forge management service before launching machines")
	}
	for current := parent; current != "/"; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		var observed unix.Stat_t
		if err := unix.Lstat(current, &observed); err != nil {
			return err
		}
		if !info.IsDir() || observed.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return errors.New("unsafe runtime executable directory")
		}
	}
	file, err := openBootFilePath(name, 0o755)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	var before unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &before); err != nil {
		return err
	}
	if supervisorVerifyCache.lookup(name, before, wantDigest) {
		return nil
	}
	hash := sha256.New()
	if _, err = io.CopyBuffer(hash, launchReader{ctx, file}, make([]byte, snapshotCopyBufferSize)); err != nil {
		return err
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return err
	}
	if !snapshotStatUnchanged(before, after) {
		return errors.New("runtime supervisor changed during verification")
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if sum != wantDigest {
		return errors.New("runtime supervisor checksum differs from its pin")
	}
	supervisorVerifyCache.record(name, after, sum)
	return nil
}

// Only service-owned, private directories outside the guest-writable jail.
func openBootDirectory(directory, id string) (*os.Root, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || !launchPathPattern.MatchString(directory) || !importIDPattern.MatchString(id) {
		return nil, ErrLaunchConflict
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	for _, part := range []string{".", "j", "j/firecracker", "j/firecracker/" + id} {
		info, err := root.Lstat(part)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			return nil, errors.New("unsafe boot diagnostic directory")
		}
		if err := checkStateOwner(filepath.Join(directory, part)); err != nil {
			return nil, err
		}
	}
	return root.OpenRoot("j/firecracker/" + id)
}

func checkBootFile(file *os.File, mode uint32) error {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o7777 != mode || int64(stat.Uid) != int64(os.Geteuid()) || stat.Nlink != 1 {
		return errors.New("unsafe boot diagnostic file")
	}
	return nil
}

func openBootFilePath(name string, mode uint32) (*os.File, error) {
	file, err := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := checkBootFile(file, mode); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func openBootFile(root *os.Root, name string, mode uint32) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := checkBootFile(file, mode); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func prepareBootInvocation(directory string, a LaunchAttempt) error {
	root, err := openBootDirectory(directory, a.ID)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	data, err := json.Marshal(invocationFor(a))
	if err != nil {
		return err
	}
	info, err := root.Stat(".")
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot inspect launch directory ownership")
	}
	return installLaunchFile(context.Background(), root, "launch.json", bytes.NewReader(data), bytesLaunchFile(data), owner.Uid, owner.Gid, 0o400)
}

func (n nativeLauncher) verifyBootSupervisor(ctx context.Context, a LaunchAttempt) error {
	if !strings.Contains(a.Plan.Unit, " internal vmm-launch --state-dir ") {
		return nil
	}
	root, err := openBootDirectory(n.directory, a.ID)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	invocation, err := loadBootInvocation(root, a.ID)
	if err != nil {
		return err
	}
	if invocation != invocationFor(a) {
		return ErrLaunchConflict
	}
	for line := range strings.SplitSeq(a.Plan.Unit, "\n") {
		if command, ok := strings.CutPrefix(line, "ExecStart="); ok {
			args := strings.Fields(command)
			if len(args) != 6 || args[1] != "internal" || args[2] != "vmm-launch" || args[3] != "--state-dir" || args[4] != n.directory || args[5] != a.ID {
				return ErrLaunchConflict
			}
			return verifySupervisor(ctx, args[0])
		}
	}
	return ErrLaunchConflict
}

func loadBootInvocation(root *os.Root, id string) (launchInvocation, error) {
	var invocation launchInvocation
	file, err := openBootFile(root, "launch.json", 0o400)
	if err != nil {
		return invocation, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return invocation, err
	}
	if info.Size() > 4096 {
		return invocation, ErrLaunchConflict
	}
	decoder := json.NewDecoder(io.LimitReader(file, 4097))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&invocation); err != nil {
		return invocation, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) || invocation.AttemptID != id {
		return invocation, ErrLaunchConflict
	}
	return invocation, nil
}

// RunVMM is invoked only by the retained systemd unit. The collector remains in
// that same cgroup after the jailer forks. PIDFile still identifies Firecracker.
func RunVMM(directory, id string) error {
	if os.Geteuid() != 0 {
		return errors.New("VMM activation requires the system runtime")
	}
	root, err := openBootDirectory(directory, id)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	invocation, err := loadBootInvocation(root, id)
	if err != nil {
		return err
	}
	name, args, err := invocation.command(directory)
	if err != nil {
		return err
	}
	boot, err := currentHostBootID()
	if err != nil || boot != invocation.HostBootID {
		return ErrLaunchConflict
	}
	cgroup, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || string(cgroup) != "0::/system.slice/"+invocation.unit()+"\n" {
		return errors.New("VMM launcher is outside its retained unit")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if err := verifySupervisor(context.Background(), executable); err != nil {
		return err
	}
	return launchCaptured(root, executable, name, args)
}

func launchCaptured(root *os.Root, executable, name string, args []string) error {
	log, err := root.OpenFile("console.log", os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()
	status, err := root.OpenFile("console.status", os.O_CREATE|os.O_EXCL|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = status.Close() }()
	if _, err := status.Write([]byte{0}); err != nil {
		return err
	}
	if err := status.Sync(); err != nil {
		return err
	}
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	err = directory.Sync()
	_ = directory.Close()
	if err != nil {
		return err
	}
	read, write, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() { _ = read.Close(); _ = write.Close() }()
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		return err
	}
	defer func() { _ = readyRead.Close(); _ = readyWrite.Close() }()
	collector := exec.CommandContext(context.Background(), executable, "internal", "vmm-console") //nolint:forbidigo // ok(process): starts the VMM console collector that outlives the call
	collector.Stdin = read
	collector.ExtraFiles = []*os.File{log, status, readyWrite}
	collector.Env = []string{"LANG=C", "LC_ALL=C", "GOMAXPROCS=1"}
	if err := collector.Start(); err != nil {
		return err
	}
	// Release our process handle, not the child. Systemd owns both processes.
	defer func() { _ = collector.Process.Release() }()
	_ = read.Close()
	_ = readyWrite.Close()
	var ready [1]byte
	if _, err := io.ReadFull(readyRead, ready[:]); err != nil || ready[0] != 1 {
		return errors.New("boot collector did not acknowledge its inherited files")
	}
	_ = readyRead.Close()
	command := exec.CommandContext(context.Background(), name, args...) //nolint:forbidigo // ok(process): starts the jailed VMM that outlives the call
	command.Env = []string{"LANG=C", "LC_ALL=C"}
	command.Stdout = write
	command.Stderr = write
	return command.Run()
}

// CaptureBootOutput takes only inherited descriptors, never a peer-supplied path.
func CaptureBootOutput() error {
	if os.Geteuid() != 0 {
		return errors.New("boot capture requires the system runtime")
	}
	log, status := os.NewFile(3, "console.log"), os.NewFile(4, "console.status")
	defer func() { _ = log.Close(); _ = status.Close() }()
	if err := checkBootFile(log, 0o600); err != nil {
		return err
	}
	if err := checkBootFile(status, 0o600); err != nil {
		return err
	}
	logInfo, err := log.Stat()
	if err != nil {
		return err
	}
	statusInfo, err := status.Stat()
	if err != nil {
		return err
	}
	if logInfo.Size() != 0 || statusInfo.Size() != 1 || os.SameFile(logInfo, statusInfo) {
		return errors.New("invalid inherited boot capture files")
	}
	ready := os.NewFile(5, "console.ready")
	if _, err := ready.Write([]byte{1}); err != nil {
		_ = ready.Close()
		return err
	}
	_ = ready.Close()
	return captureBootOutput(os.Stdin, log, status)
}

func captureBootOutput(input io.Reader, log, status *os.File) error {
	_, writeErr := io.CopyN(log, input, bootLogLimit+1)
	if errors.Is(writeErr, io.EOF) {
		writeErr = nil
	}
	if err := log.Sync(); err != nil {
		writeErr = errors.Join(writeErr, err)
	}
	// A full prefix or failed disk write must not close the VMM's output pipe.
	_, readErr := io.Copy(io.Discard, input)
	state := byte(1)
	if writeErr != nil || readErr != nil {
		state = 2
	}
	_, err := status.WriteAt([]byte{state}, 0)
	return errors.Join(writeErr, readErr, err, status.Sync())
}

func (n nativeLauncher) BootLog(ctx context.Context, a LaunchAttempt) (BootLog, error) {
	result := BootLog{AttemptID: a.ID, MachineID: a.MachineID, LimitBytes: bootLogLimit, CaptureState: "unavailable"}
	if !strings.Contains(a.Plan.Unit, " internal vmm-launch --state-dir ") {
		return result, nil
	}
	if err := n.validate(a); err != nil {
		return result, err
	}
	root, err := openBootDirectory(n.directory, a.ID)
	if errors.Is(err, os.ErrNotExist) && (a.Stage == "preparing" || a.Stage == "planned") {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	defer func() { _ = root.Close() }()
	invocation, err := loadBootInvocation(root, a.ID)
	if err != nil {
		return result, err
	}
	if invocation != invocationFor(a) {
		return result, ErrLaunchConflict
	}
	file, err := openBootFile(root, "console.log", 0o600)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	defer func() { _ = file.Close() }()
	// Read completion first. A later EOF must not label an earlier partial
	// prefix complete if the producer finishes while this request reads it.
	state, err := readBootCaptureState(root)
	if err != nil {
		return result, err
	}
	data, err := io.ReadAll(io.LimitReader(launchReader{ctx, file}, bootLogLimit+2))
	if err != nil {
		return result, err
	}
	if len(data) > bootLogLimit+1 {
		return result, errors.New("boot diagnostic file exceeds its bound")
	}
	result.Available = true
	result.Truncated = len(data) > bootLogLimit
	result.Data = data[:min(len(data), bootLogLimit)]
	result.CaptureState = state
	return result, nil
}

func readBootCaptureState(root *os.Root) (string, error) {
	status, err := openBootFile(root, "console.status", 0o600)
	if errors.Is(err, os.ErrNotExist) {
		return "open-or-interrupted", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = status.Close() }()
	value, err := io.ReadAll(io.LimitReader(status, 2))
	if err != nil {
		return "", err
	}
	if len(value) != 1 || value[0] > 2 {
		return "", errors.New("invalid boot capture status")
	}
	if value[0] == 1 {
		return "finished", nil
	}
	if value[0] == 2 {
		return "io-error", nil
	}
	return "open-or-interrupted", nil
}
