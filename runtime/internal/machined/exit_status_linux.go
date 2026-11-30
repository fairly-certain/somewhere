package machined

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// RecordVMMExit runs as ExecStopPost in the original VM unit, independently of
// the management process. systemd supplies only outcome and invocation metadata.
func RecordVMMExit(directory, id string) error {
	if os.Geteuid() != 0 {
		return errors.New("VM exit capture requires the system runtime")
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
	if _, _, err := invocation.command(directory); err != nil {
		return err
	}
	boot, err := currentHostBootID()
	if err != nil || boot != invocation.HostBootID {
		return ErrLaunchConflict
	}
	cgroup, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || string(cgroup) != "0::/system.slice/"+invocation.unit()+"\n" {
		return errors.New("exit capture is outside its retained unit")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if err := verifySupervisor(context.Background(), executable); err != nil {
		return err
	}
	item := ExitStatus{AttemptID: id, MachineID: invocation.MachineID, HostBootID: invocation.HostBootID, Available: true,
		InvocationID: os.Getenv("INVOCATION_ID"), Result: os.Getenv("SERVICE_RESULT"), Code: os.Getenv("EXIT_CODE"), Status: os.Getenv("EXIT_STATUS")}
	return publishExitStatus(root, item)
}

func publishExitStatus(root *os.Root, item ExitStatus) error {
	if err := validateExitStatus(item); err != nil {
		return err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	id, err := newResourceID()
	if err != nil {
		return err
	}
	name := ".exit-" + id
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close(); _ = root.Remove(name) }()
	var owner unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &owner); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := errors.Join(file.Chmod(0o400), file.Sync()); err != nil {
		return err
	}
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	fd := int(directory.Fd())
	if err := unix.Renameat2(fd, name, fd, "exit.json", unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return errors.Join(verifyLaunchFile(context.Background(), root, "exit.json", bytesLaunchFile(data), owner.Uid, owner.Gid, 0o400), directory.Sync())
		}
		return err
	}
	return directory.Sync()
}

func (n nativeLauncher) ExitStatus(_ context.Context, attempt LaunchAttempt) (ExitStatus, error) {
	result := ExitStatus{AttemptID: attempt.ID, MachineID: attempt.MachineID}
	var supervisor string
	for line := range strings.SplitSeq(attempt.Plan.Unit, "\n") {
		if start, ok := strings.CutPrefix(line, "ExecStart="); ok {
			args := strings.Fields(start)
			if len(args) == 6 && args[1] == "internal" && args[2] == "vmm-launch" && args[3] == "--state-dir" && args[4] == n.directory && args[5] == attempt.ID {
				supervisor = args[0]
			}
		}
	}
	if supervisor == "" || !strings.Contains(attempt.Plan.Unit, "\nExecStopPost="+exitCaptureCommand(n.directory, supervisor, attempt.ID)+"\n") {
		return result, nil // Legacy generations have no retained exit evidence.
	}
	root, err := openBootDirectory(n.directory, attempt.ID)
	if err != nil {
		return result, err
	}
	defer func() { _ = root.Close() }()
	invocation, err := loadBootInvocation(root, attempt.ID)
	if err != nil || invocation != invocationFor(attempt) {
		return result, ErrLaunchConflict
	}
	file, err := openBootFile(root, "exit.json", 0o400)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || info.Size() > 4096 {
		return result, ErrLaunchConflict
	}
	decoder := json.NewDecoder(io.LimitReader(file, 4097))
	decoder.DisallowUnknownFields()
	var retained ExitStatus
	if err := decoder.Decode(&retained); err != nil {
		return result, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return result, ErrLaunchConflict
	}
	if err := validateExitStatus(retained); err != nil {
		return result, err
	}
	if retained.AttemptID != attempt.ID || retained.MachineID != attempt.MachineID || retained.HostBootID != attempt.HostBootID || attempt.Process.InvocationID != "" && retained.InvocationID != attempt.Process.InvocationID {
		return result, ErrLaunchConflict
	}
	return retained, nil
}
