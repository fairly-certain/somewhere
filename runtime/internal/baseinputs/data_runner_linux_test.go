package baseinputs

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"golang.org/x/sys/unix"
)

func TestDataWorkerRetainsLeaseAfterParentDeath(t *testing.T) {
	const key = "SOMEWHERE_DATA_LEASE_HELPER"
	if state := os.Getenv(key); state != "" {
		lease, err := os.OpenFile(filepath.Join(state, "lease"), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lease.Close() }()
		if err := unix.Flock(int(lease.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		rootLease, err := os.OpenFile(filepath.Join(state, "root-lease"), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rootLease.Close() }()
		if err := unix.Flock(int(rootLease.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		commands := dataRunner{home: state, user: "fixture", lease: lease, workLease: rootLease}
		_, err = commands.Run(context.Background(), runner.Command{Name: "bash", Args: []string{"-c", `printf '%s\n' "$$" > "$1"; exec sleep 30`, "data-worker", filepath.Join(state, "worker.pid")}})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	state := t.TempDir()
	file, err := os.OpenFile(filepath.Join(state, "lease"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	rootFile, err := os.OpenFile(filepath.Join(state, "root-lease"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rootFile.Close() }()
	owner := exec.Command(os.Args[0], "-test.run=^TestDataWorkerRetainsLeaseAfterParentDeath$")
	owner.Env = append(os.Environ(), key+"="+state)
	owner.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Kill(-owner.Process.Pid, syscall.SIGKILL); _ = owner.Wait() }()
	var data []byte
	// The shell creates the file before it writes the line: wait for the whole line.
	if !wait.For(5*time.Second, func() bool {
		data, err = os.ReadFile(filepath.Join(state, "worker.pid"))
		return err == nil && len(data) > 1 && data[len(data)-1] == '\n'
	}) {
		t.Fatal("data worker did not start")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		t.Fatal("invalid worker checkpoint", err)
	}
	group, err := unix.Getpgid(pid)
	if err != nil || group != owner.Process.Pid {
		t.Fatal("data worker escaped its admitted process group", group, err)
	}
	if err := owner.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = owner.Wait()
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatal("worker did not survive the parent-only failure fixture", err)
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("parent death released the live data worker's lease", err)
	}
	if err := unix.Flock(int(rootFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("parent death released the live worker's root work lease", err)
	}
	if err := syscall.Kill(-owner.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	wait.Until(t, 5*time.Second, func() bool {
		if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
			if err := unix.Flock(int(rootFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
				return true
			}
			_ = unix.Flock(int(file.Fd()), unix.LOCK_UN)
		}
		return false
	}, "terminated worker retained its data lease")
}
