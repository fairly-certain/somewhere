package baseinputs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// DefaultLockWait bounds how long a command waits for a work lock that another
// command holds. A live holder is named in the refusal, so a stage that was
// cancelled on the host but kept running in the guest is visible at once.
const DefaultLockWait = 3 * time.Minute

// LockWaitVariable overrides DefaultLockWait with a Go duration, such as 30s.
const LockWaitVariable = "SOMEWHERE_LOCK_WAIT"

const lockPoll = 25 * time.Millisecond

func lockWait() time.Duration {
	if value, err := time.ParseDuration(os.Getenv(LockWaitVariable)); err == nil && value > 0 {
		return value
	}
	return DefaultLockWait
}

// LockHolder is the process /proc/locks records for a flock. Inherited
// descriptors keep a lock after its recorded process exits; From is then that
// exited process and PID a live one that still has the file open.
type LockHolder struct {
	PID     int
	Command string
	Exited  bool
	From    int
}

func (h LockHolder) String() string {
	var description string
	switch {
	case h.PID <= 0:
		return "an unknown process"
	case h.Exited:
		return fmt.Sprintf("pid %d, which has exited while a child still holds its descriptor", h.PID)
	case h.Command == "":
		description = fmt.Sprintf("pid %d", h.PID)
	default:
		description = fmt.Sprintf("pid %d (%s)", h.PID, h.Command)
	}
	if h.From > 0 {
		description += fmt.Sprintf(", which inherited it from exited pid %d", h.From)
	}
	return description
}

// LockTimeoutError names the lock, how long the command waited and who holds it.
type LockTimeoutError struct {
	Name   string
	Waited time.Duration
	Holder LockHolder
}

func (e *LockTimeoutError) Error() string {
	return fmt.Sprintf("%s is held by %s; gave up after %s (set %s to wait longer)", e.Name, e.Holder, e.Waited, LockWaitVariable)
}

// acquireLock takes an exclusive flock within wait. It says once on notice
// which lock it waits for and who holds it, then returns a LockTimeoutError.
func acquireLock(ctx context.Context, file *os.File, name string, wait time.Duration, notice io.Writer) error {
	deadline := time.Now().Add(wait)
	announced := false
	for {
		err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		if !announced && notice != nil {
			_, _ = fmt.Fprintf(notice, "waiting up to %s for %s, held by %s\n", wait, name, lockHolder(file))
			announced = true
		}
		if !time.Now().Before(deadline) {
			return &LockTimeoutError{Name: name, Waited: wait, Holder: lockHolder(file)}
		}
		timer := time.NewTimer(min(lockPoll, time.Until(deadline)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
