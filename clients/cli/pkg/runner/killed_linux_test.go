package runner

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// killedNow reads /proc/<pid>/status once and says whether the process has
// ended (gone, a zombie or dead) or has SIGKILL pending: the kernel keeps a
// sent SIGKILL in the pending sets until the process is reaped.
func killedNow(t *testing.T, pid int) (bool, string) {
	t.Helper()
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	// open(2) returns ENOENT when the PID is already gone; read(2) returns ESRCH
	// when the task exits between open and read. Both mean the process ended.
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return true, "gone"
	}
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	for line := range strings.Lines(string(status)) {
		name, value, _ := strings.Cut(line, ":")
		fields[name] = strings.TrimSpace(value)
	}
	seen := "State " + fields["State"] + ", SigPnd " + fields["SigPnd"] + ", ShdPnd " + fields["ShdPnd"]
	if state := fields["State"]; strings.HasPrefix(state, "Z") || strings.HasPrefix(state, "X") {
		return true, seen
	}
	kill := uint64(1) << (syscall.SIGKILL - 1)
	for _, set := range []string{"SigPnd", "ShdPnd"} {
		if mask, err := strconv.ParseUint(fields[set], 16, 64); err == nil && mask&kill != 0 {
			return true, seen
		}
	}
	return false, seen
}
