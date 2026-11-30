package build

import (
	"context"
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
)

func TestBuildSlotSurvivesOwnerDeath(t *testing.T) {
	const stateKey = "SOMEWHERE_BUILD_LOCK_HELPER_STATE"
	if state := os.Getenv(stateKey); state != "" {
		_, err := testRunner("").Run(context.Background(), Spec{
			Name: "orphan", StateDir: state, Timeout: time.Minute,
			Command: runner.Command{Name: "sh", Args: []string{"-c",
				`printf '%s\n' "$$" > "$1"; exec sleep 30`, "build", filepath.Join(state, "child.pid")}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	state := t.TempDir()
	owner := exec.Command(os.Args[0], "-test.run=^TestBuildSlotSurvivesOwnerDeath$")
	owner.Env = append(os.Environ(), stateKey+"="+state)
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if owner.ProcessState == nil {
			_ = owner.Process.Kill()
			_ = owner.Wait()
		}
	})
	var data []byte
	if !wait.For(5*time.Second, func() bool {
		var err error
		data, err = os.ReadFile(filepath.Join(state, "child.pid"))
		// The shell creates the file before it writes the line: wait for the whole line.
		return err == nil && len(data) > 1 && data[len(data)-1] == '\n'
	}) {
		t.Fatal("build did not reach its execution checkpoint")
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || childPID <= 0 {
		t.Fatalf("invalid build child PID: %q", data)
	}
	childStopped := false
	t.Cleanup(func() {
		if !childStopped {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
		}
	})
	if err := owner.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = owner.Wait()
	if err := syscall.Kill(childPID, 0); err != nil {
		t.Fatalf("build did not survive owner death: %v", err)
	}
	specification := Spec{Name: "contender", StateDir: state, NoWait: true, Command: runner.Command{Name: "true"}}
	if _, err := testRunner("").Run(context.Background(), specification); err == nil || !strings.Contains(err.Error(), "SW_BUILD_BUSY") {
		t.Fatalf("a surviving build must retain its slot: %v", err)
	}
	if err := syscall.Kill(childPID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	childStopped = true
	wait.Until(t, 5*time.Second, func() bool {
		_, err := testRunner("").Run(context.Background(), specification)
		return err == nil
	}, "finished build retained its slot")
}
