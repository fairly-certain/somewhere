package runner

import (
	"errors"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

// killedNow on macOS, which has no /proc and delivers a kill to a process's
// threads later, waits up to five seconds for the process to be gone. It is
// weaker than Linux's single read: a leak that ends itself within that time
// passes here.
func killedNow(t *testing.T, pid int) (bool, string) {
	t.Helper()
	var err error
	ended := wait.For(5*time.Second, func() bool {
		err = syscall.Kill(pid, 0)
		return errors.Is(err, syscall.ESRCH)
	})
	if err == nil {
		return ended, "still answers kill(pid, 0)"
	}
	return ended, err.Error()
}
