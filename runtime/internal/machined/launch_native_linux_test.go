package machined

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"golang.org/x/sys/unix"
)

func TestLaunchFilePublication(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	data := bytes.Repeat([]byte("checked kernel data"), 10000)
	expected := bytesLaunchFile(data)
	if err := installLaunchFile(t.Context(), root, "kernel", bytes.NewReader(data[:100]), expected, uid, gid, 0o400); err == nil {
		t.Fatal("published a truncated source")
	}
	if _, err := os.Stat(filepath.Join(directory, "kernel")); !os.IsNotExist(err) {
		t.Fatalf("partial file became final: %v", err)
	}
	if err := installLaunchFile(t.Context(), root, "kernel", bytes.NewReader(data), expected, uid, gid, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := installLaunchFile(t.Context(), root, "kernel", bytes.NewReader(nil), expected, uid, gid, 0o400); err != nil {
		t.Fatalf("retry rewrote an already checked file: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(directory, "kernel"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("published bytes differ: %v", err)
	}
	if err := os.Chmod(filepath.Join(directory, "kernel"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyLaunchFile(t.Context(), root, "kernel", expected, uid, gid, 0o400); err == nil {
		t.Fatal("accepted writable boot input")
	}
	corrupt := bytes.Clone(data)
	corrupt[100] ^= 1
	if err := os.WriteFile(filepath.Join(directory, "kernel"), corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(directory, "kernel"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := installLaunchFile(t.Context(), root, "kernel", bytes.NewReader(data), expected, uid, gid, 0o400); err == nil {
		t.Fatal("silently replaced changed final input")
	}
	outside := filepath.Join(t.TempDir(), "preserve")
	if err := os.WriteFile(outside, []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"symlink", "hardlink"} {
		name := kind + ".kernel"
		if kind == "symlink" {
			err = os.Symlink(outside, filepath.Join(directory, name))
		} else {
			err = os.Link(outside, filepath.Join(directory, name))
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := installLaunchFile(t.Context(), root, name, bytes.NewReader(data), expected, uid, gid, 0o400); err == nil {
			t.Fatalf("accepted %s boot input", kind)
		}
	}
	preserved, err := os.ReadFile(outside)
	if err != nil || string(preserved) != "unrelated" {
		t.Fatalf("changed unrelated file: %s %v", preserved, err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := installLaunchFile(cancelled, root, "cancelled", bytes.NewReader(data), expected, uid, gid, 0o400); err == nil {
		t.Fatal("ignored copy cancellation")
	}
	if _, err := os.Stat(filepath.Join(directory, "cancelled")); !os.IsNotExist(err) {
		t.Fatalf("published cancelled copy: %v", err)
	}
}

func TestSupervisedVMMPeers(t *testing.T) {
	t.Parallel()
	directory := artifactRuntimeDirectory(t)
	socket := filepath.Join(directory, "v.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }), ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() { _ = server.Close(); _ = <-done }()
	cgroupData, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	cgroup := strings.TrimSuffix(strings.TrimPrefix(string(cgroupData), "0::"), "\n")
	unit := unitObservation{pid: uint32(os.Getpid()), cgroup: cgroup}
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	connection, err := dialSupervised(t.Context(), socket, uint32(os.Getuid()), unit, fd)
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	for _, change := range []string{"uid", "pid", "cgroup"} {
		changed, uid := unit, uint32(os.Getuid())
		switch change {
		case "uid":
			uid++
		case "pid":
			changed.pid++
		case "cgroup":
			changed.cgroup = "/foreign"
		}
		connection, err := dialSupervised(t.Context(), socket, uid, changed, fd)
		if err == nil {
			_ = connection.Close()
			t.Fatalf("accepted mismatched %s peer", change)
		}
	}
	child := exec.CommandContext(t.Context(), "/bin/sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	deadFD, err := unix.PidfdOpen(child.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(deadFD) }()
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	if _, err := dialSupervised(t.Context(), socket, uint32(os.Getuid()), unit, deadFD); err == nil {
		t.Fatal("accepted an exited process handle")
	}
}

func TestSupervisedVMMAPI(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"valid", "wrong-id", "wrong-version", "paused", "extra-json", "oversized"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			directory := artifactRuntimeDirectory(t)
			socket := filepath.Join(directory, "a.sock")
			id := strings.Repeat("a", 32)
			response := fmt.Sprintf(`{"app_name":"Firecracker","id":%q,"state":"Running","vmm_version":"1.17.0"}`, id)
			switch change {
			case "wrong-id":
				response = strings.Replace(response, id, strings.Repeat("b", 32), 1)
			case "wrong-version":
				response = strings.Replace(response, "1.17.0", "1.16.0", 1)
			case "paused":
				response = strings.Replace(response, "Running", "Paused", 1)
			case "extra-json":
				response += "{}"
			case "oversized":
				response = strings.Repeat(" ", 17000) + response
			}
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: socket})
			if err != nil {
				t.Fatal(err)
			}
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodGet || request.URL.Path != "/" {
					t.Error("unexpected VMM API operation")
				}
				_, _ = w.Write([]byte(response))
			}), ReadHeaderTimeout: time.Second}
			done := make(chan error, 1)
			go func() { done <- server.Serve(listener) }()
			defer func() { _ = server.Close(); _ = <-done }()
			data, err := os.ReadFile("/proc/self/cgroup")
			if err != nil {
				t.Fatal(err)
			}
			unit := unitObservation{pid: uint32(os.Getpid()), cgroup: strings.TrimSuffix(strings.TrimPrefix(string(data), "0::"), "\n")}
			fd, err := unix.PidfdOpen(os.Getpid(), 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(fd) }()
			attempt := LaunchAttempt{ID: id, Plan: LaunchReview{APISocket: socket, Identity: HostIdentity{UID: uint32(os.Getuid())}, VMM: runtimeimage.Description{RuntimeVersion: "1.17.0"}}}
			err = (nativeLauncher{}).checkVMM(t.Context(), attempt, unit, fd)
			if change == "valid" && err != nil {
				t.Fatal(err)
			}
			if change != "valid" && err == nil {
				t.Fatalf("accepted %s VMM identity", change)
			}
		})
	}
}

func TestHostMemoryObservation(t *testing.T) {
	t.Parallel()
	for _, input := range []struct {
		data string
		want uint64
	}{{"MemTotal: 99999999 kB\nMemAvailable: 123456 kB\n", 123456 << 10}, {"MemFree: 123456 kB\n", 0}, {"MemAvailable: 18446744073709551615 kB\n", 0}, {"MemAvailable: 123456 MB\n", 0}, {"MemAvailable: -1 kB\n", 0}} {
		got, err := availableHostMemory([]byte(input.data))
		if input.want > 0 {
			if err != nil || got != input.want {
				t.Fatalf("memory observation: %d %v", got, err)
			}
		} else if err == nil {
			t.Fatalf("accepted invalid memory observation %q", input.data)
		}
	}
}

func TestHostMemoryReservations(t *testing.T) {
	t.Parallel()
	const needed = (12 << 30) + (512 << 20)
	commitments := []memoryCommitment{{Limit: 12 << 30, Current: 2 << 30}, {Limit: 8 << 30, Current: 1 << 30}}
	// Available memory excludes charged RAM already. Only each existing VM's
	// remaining commitment is counted again, plus the candidate and host reserve.
	const exact = (2 << 30) + needed + (10 << 30) + (7 << 30)
	if err := admitHostMemory(exact, needed, commitments); err != nil {
		t.Fatal(err)
	}
	if err := admitHostMemory(exact-1, needed, commitments); !errors.Is(err, ErrLaunchMemory) {
		t.Fatal("overcommitted the last byte of reserved memory")
	}
	if err := admitHostMemory((2<<30)+needed, needed, []memoryCommitment{{Limit: 1, Current: 2}}); err != nil {
		t.Fatalf("current charge above the limit underflowed: %v", err)
	}
	if err := admitHostMemory((2<<30)+needed-1, needed, nil); !errors.Is(err, ErrLaunchMemory) {
		t.Fatal("consumed the host reserve")
	}
	if err := admitHostMemory(1<<30, needed, nil); !errors.Is(err, ErrLaunchMemory) {
		t.Fatal("underflowed host reserve subtraction")
	}
}

func TestHostMemoryRefusalNamesItsNumbers(t *testing.T) {
	t.Parallel()
	// The 2026-11-06 shape: a running 10 GiB machine whose capture holds a
	// snapshot reservation, plus a refused resume still planned.
	commitments := []memoryCommitment{
		{Machine: "small", Stage: "running", Limit: 1 << 30, Current: 768 << 20, Measured: true},
		{Machine: "int-9315", Stage: "running", Limit: 20992 << 20, Current: 10 << 30, Measured: true},
		{Machine: "int-7536", Stage: "planned", Limit: 10752 << 20},
	}
	err := admitHostMemory(20<<30, 0, commitments)
	want := ErrLaunchMemory.Error() + ": available 20.00 GiB, reserve 2.00 GiB, needed 0.00 GiB, outstanding commitments 21.25 GiB (int-9315 running limit 20.50 GiB current 10.00 GiB; int-7536 planned limit 10.50 GiB current unmeasured; small running limit 1.00 GiB current 0.75 GiB)"
	if !errors.Is(err, ErrLaunchMemory) || err.Error() != want {
		t.Fatalf("refusal = %v\nwant      %s", err, want)
	}
	if err := admitHostMemory(1<<30, 0, nil); err == nil || err.Error() != ErrLaunchMemory.Error()+": available 1.00 GiB, reserve 2.00 GiB, needed 0.00 GiB, outstanding commitments 0.00 GiB" {
		t.Fatal("reserve refusal lost its numbers", err)
	}
}

// The 2026-11-06 refusal: int-7536's refused resume still planned, int-9315
// running with its capture's snapshot reservation, and a small canary.
func liveAdmissionAttempts() ([]LaunchAttempt, map[string]uint64) {
	resume := LaunchAttempt{ID: "resume", Stage: "planned", Plan: LaunchReview{Spec: MachineSpec{Name: "int-7536", MemoryMiB: 10240}}, SnapshotReservationBytes: 10240 << 20}
	source := LaunchAttempt{ID: "source", Stage: "running", Plan: LaunchReview{Spec: MachineSpec{Name: "int-9315", MemoryMiB: 10240}}, SnapshotReservationBytes: 10240 << 20}
	canary := LaunchAttempt{ID: "canary", Stage: "running", Plan: LaunchReview{Spec: MachineSpec{Name: "fc-reboot-cold-aedf1a", MemoryMiB: 512}}}
	return []LaunchAttempt{resume, source, canary}, map[string]uint64{"source": 10373 << 20, "canary": 287 << 20}
}

func liveCommitments(attempts []LaunchAttempt, current map[string]uint64) []memoryCommitment {
	var result []memoryCommitment
	for _, attempt := range attempts {
		commitment := attemptCommitment(attempt)
		commitment.Current, commitment.Measured = current[attempt.ID]
		result = append(result, commitment)
	}
	return result
}

func TestMemoryAdmissionOfTheLiveResumeRetryAndCapture(t *testing.T) {
	t.Parallel()
	attempts, current := liveAdmissionAttempts()
	// Before: each admission counted int-7536 at 20.50 GiB and int-9315 at
	// 20.50 GiB, 31.59 GiB outstanding against 25.44 GiB of headroom.
	needed, others := resumeAdmission(attempts[0], attempts)
	if needed != 10752<<20 || len(others) != 2 || others[0].ID != "source" {
		t.Fatal("the resume was not admitted once as its restored RAM", needed, others)
	}
	capture := liveCommitments(captureAdmission(attempts[1], attempts), current)
	if capture[0].Limit != 10752<<20 || capture[1].Limit != 10752<<20 || attempts[1].SnapshotReservationBytes != 10240<<20 {
		t.Fatal("a refused plan or the captured source kept its snapshot reservation", capture)
	}
	const live = 28099 << 20
	if err := admitHostMemory(live, needed, liveCommitments(others, current)); err != nil {
		t.Fatal("the resume retry was refused at the live headroom", err)
	}
	if err := admitHostMemory(live, 0, capture); err != nil {
		t.Fatal("the capture was refused at the live headroom", err)
	}
	err := admitHostMemory(12<<30, needed, liveCommitments(others, current))
	want := ErrLaunchMemory.Error() + ": available 12.00 GiB, reserve 2.00 GiB, needed 10.50 GiB, outstanding commitments 11.09 GiB (int-9315 running limit 20.50 GiB current 10.13 GiB; fc-reboot-cold-aedf1a running limit 1.00 GiB current 0.28 GiB)"
	if err == nil || err.Error() != want {
		t.Fatalf("resume refusal = %v\nwant              %s", err, want)
	}
	err = admitHostMemory(12<<30, 0, capture)
	want = ErrLaunchMemory.Error() + ": available 12.00 GiB, reserve 2.00 GiB, needed 0.00 GiB, outstanding commitments 11.59 GiB (int-7536 planned limit 10.50 GiB current unmeasured; fc-reboot-cold-aedf1a running limit 1.00 GiB current 0.28 GiB; int-9315 running limit 10.50 GiB current 10.13 GiB)"
	if err == nil || err.Error() != want {
		t.Fatalf("capture refusal = %v\nwant               %s", err, want)
	}
}

func TestQueuedSystemdStartKeepsWriterReservation(t *testing.T) {
	t.Parallel()
	attempt := LaunchAttempt{Stage: "starting", Plan: LaunchReview{UnitName: "forge-vm-canary.service"}}
	for _, job := range []string{"12345", "12345 /org/freedesktop/systemd1/job/12345"} {
		data := "LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nInvocationID=\nControlGroup=\nMemoryCurrent=[not set]\nJob=" + job + "\n"
		unit, err := parseSystemdUnit([]byte(data), nil, attempt)
		if err != nil || !unit.active || !unit.pending {
			t.Fatalf("queued systemd start appeared inactive: %+v %v", unit, err)
		}
	}
	data := []byte("LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nInvocationID=\nControlGroup=\nMemoryCurrent=[not set]\nJob=\n")
	unit, err := parseSystemdUnit(data, nil, attempt)
	if err != nil || unit.active {
		t.Fatalf("completed inactive unit appeared queued: %+v %v", unit, err)
	}
}

func TestSystemdCgroupMemoryDistinguishesUnknownFromMeasuredZero(t *testing.T) {
	t.Parallel()
	attempt := LaunchAttempt{Stage: "running", Plan: LaunchReview{UnitName: "forge-vm-memory.service"}}
	for _, check := range []struct {
		text           string
		value          uint64
		known, invalid bool
	}{
		{"0", 0, true, false},
		{"987654321", 987654321, true, false},
		{"[not set]", 0, false, false},
		{"", 0, false, false},
		{"-1", 0, false, true},
		{"18446744073709551616", 0, false, true},
	} {
		data := fmt.Sprintf("LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=123\nInvocationID=%s\nControlGroup=/system.slice/%s\nMemoryCurrent=%s\nJob=\n", strings.Repeat("a", 32), attempt.Plan.UnitName, check.text)
		observed, err := parseSystemdUnit([]byte(data), nil, attempt)
		if (err != nil) != check.invalid || err == nil && (observed.memoryKnown != check.known || observed.memory != check.value) {
			t.Fatalf("memory %q: %+v %v", check.text, observed, err)
		}
	}
}
