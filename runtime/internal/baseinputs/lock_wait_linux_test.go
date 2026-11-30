package baseinputs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLockGivesUpAndNamesItsLiveHolder(t *testing.T) {
	t.Setenv(LockWaitVariable, "150ms")
	directory := filepath.Join(t.TempDir(), "metadata")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	held, err := lock(context.Background(), root, "build.lock")
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err = lock(context.Background(), root, "build.lock")
	var timeout *LockTimeoutError
	if !errors.As(err, &timeout) {
		t.Fatalf("second lock = %v, want a LockTimeoutError", err)
	}
	if waited := time.Since(started); waited < 150*time.Millisecond || waited > 5*time.Second {
		t.Fatalf("waited %s, want the configured 150ms", waited)
	}
	if timeout.Name != "build.lock" || timeout.Holder.PID != os.Getpid() || timeout.Holder.Command == "" {
		t.Fatalf("refusal %+v does not name this process as the holder", timeout)
	}
	if !strings.Contains(err.Error(), "build.lock is held by pid ") || !strings.Contains(err.Error(), LockWaitVariable) {
		t.Fatalf("refusal %q does not name the lock, its holder and the override", err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := lock(context.Background(), root, "build.lock")
	if err != nil {
		t.Fatal("a released lock was not taken", err)
	}
	_ = again.Close()
}

func TestAcquireLockAnnouncesOnceAndHonoursCancellation(t *testing.T) {
	name := filepath.Join(t.TempDir(), "plan.lock")
	holder, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	if err := unix.Flock(int(holder.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	waiter, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waiter.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var notice bytes.Buffer
	if err := acquireLock(ctx, waiter, "plan.lock", time.Hour, &notice); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled wait = %v", err)
	}
	if strings.Count(notice.String(), "\n") != 1 || !strings.HasPrefix(notice.String(), "waiting up to 1h0m0s for plan.lock, held by pid ") {
		t.Fatalf("notice %q", notice.String())
	}
}

// A cancelled worker's parent can exit while the worker keeps the inherited
// lock. The refusal then names the worker, not only the exited parent.
func TestLockHolderNamesTheChildThatInheritedTheLock(t *testing.T) {
	const key = "SOMEWHERE_LOCK_INHERIT_HELPER"
	if state := os.Getenv(key); state != "" {
		file, err := os.OpenFile(filepath.Join(state, "lock"), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(file.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		child := exec.Command("/bin/sleep", "30")
		child.ExtraFiles = []*os.File{file}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(state, "child"), []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}
	state := t.TempDir()
	name := filepath.Join(state, "lock")
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	parent := exec.Command(os.Args[0], "-test.run=^TestLockHolderNamesTheChildThatInheritedTheLock$")
	parent.Env = append(os.Environ(), key+"="+state)
	if output, err := parent.CombinedOutput(); err != nil {
		t.Fatal(string(output), err)
	}
	raw, err := os.ReadFile(filepath.Join(state, "child"))
	if err != nil {
		t.Fatal(err)
	}
	child, err := strconv.Atoi(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Kill(child, unix.SIGKILL) })
	waiter, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waiter.Close() }()
	if err := unix.Flock(int(waiter.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("the inherited lock was released with its parent", err)
	}
	holder := lockHolder(waiter)
	if holder.PID != child || holder.From != parent.Process.Pid || !strings.Contains(holder.Command, "sleep 30") {
		t.Fatalf("holder %+v, want child %d inherited from %d", holder, child, parent.Process.Pid)
	}
	if !strings.Contains(holder.String(), "inherited it from exited pid") {
		t.Fatalf("holder described as %q", holder)
	}
}

func TestFlockHolderReadsGrantedLocksOnly(t *testing.T) {
	device := unix.Mkdev(0xfd, 0x01)
	locks := []byte(`1: POSIX  ADVISORY  WRITE 900 fd:01:42 0 EOF
2: FLOCK  ADVISORY  WRITE 1234 fd:01:42 0 EOF
2: -> FLOCK  ADVISORY  WRITE 5678 fd:01:42 0 EOF
3: FLOCK  ADVISORY  WRITE 777 00:2c:42 0 EOF
4: FLOCK  ADVISORY  WRITE 31 fd:01:43 0 EOF
`)
	if pid := flockHolder(locks, device, 42); pid != 1234 {
		t.Fatalf("holder %d, want the granted flock on the same device", pid)
	}
	if pid := flockHolder(locks, unix.Mkdev(8, 1), 42); pid != 1234 {
		t.Fatalf("holder %d, want the first inode match when no device matches", pid)
	}
	if pid := flockHolder(locks, device, 99); pid != 0 {
		t.Fatalf("holder %d for an unlocked inode", pid)
	}
	if holder := describeProcess(1 << 30); !holder.Exited || !strings.Contains(holder.String(), "has exited") {
		t.Fatalf("missing process described as %q", holder)
	}
}
