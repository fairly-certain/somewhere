package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/checktier"
)

// helperEnv makes the test binary run as forge-checks would: execute one step that leaves a
// background child, writing the shell's and the child's process IDs into the folder it names.
const helperEnv = "SOMEWHERE_CHECKS_TEST_HELPER"

func TestMain(m *testing.M) {
	if dir := os.Getenv(helperEnv); dir != "" {
		script := fmt.Sprintf("echo $$ >%s/shell; sleep 60 & echo $! >%s/child; wait", dir, dir)
		execute(context.Background(), checktier.Smoke, []checktier.Step{{Group: checktier.Rust, Args: []string{"sh", "-c", script}}}, os.Stdout, execStep(dir, stepWaitDelay))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// startHelper starts the helper in a process group of its own, as make runs forge-checks,
// and answers it and the step's shell and child process IDs once both run.
func startHelper(t *testing.T) (helper *exec.Cmd, shell, child int) {
	t.Helper()
	dir := t.TempDir()
	helper = exec.CommandContext(t.Context(), os.Args[0], "-test.run=^$")
	helper.Env = append(os.Environ(), helperEnv+"="+dir)
	helper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	read := func(name string) func() (int, bool) {
		return func() (int, bool) {
			text, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- the test's own file.
			if err != nil {
				return 0, false
			}
			n, err := strconv.Atoi(strings.TrimSpace(string(text)))
			return n, err == nil
		}
	}
	shell, child = waitFor(t, read("shell")), waitFor(t, read("child"))
	t.Cleanup(func() {
		for _, pid := range []int{shell, child, helper.Process.Pid} {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		_ = helper.Wait()
	})
	return helper, shell, child
}

// gone waits for pid to exit; a zombie, which a killed process is until its parent reaps it,
// counts as gone.
func gone(t *testing.T, pid int) {
	t.Helper()
	waitFor(t, func() (int, bool) {
		if syscall.Kill(pid, 0) != nil {
			return 0, true
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		return 0, err == nil && strings.Contains(string(stat), ") Z ")
	})
}

// A SIGKILL to the process group make runs forge-checks in, as the merge queue sends, ends
// the steps and their children with it.
func TestAKillOfTheGroupEndsTheSteps(t *testing.T) {
	helper, shell, child := startHelper(t)
	if err := syscall.Kill(-helper.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	gone(t, shell)
	gone(t, child)
}

// A step that exits 0 while a child it left holds its output passes, and its line says why.
func TestAStepWhoseChildHoldsTheOutputPasses(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	steps := []checktier.Step{{Group: checktier.Rust, Why: "leaves a child", Args: []string{"sh", "-c", "sleep 3 & echo started"}}}
	if !execute(t.Context(), checktier.Smoke, steps, &out, execStep(dir, 100*time.Millisecond)) {
		t.Fatalf("the step failed:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "passed in") || !strings.Contains(out.String(), "(a child process kept its output open)") {
		t.Errorf("the output:\n%s", out.String())
	}
}

// A step's own error, such as a missing command, is printed with its line and in the summary.
func TestAStepsErrorIsPrinted(t *testing.T) {
	var out bytes.Buffer
	steps := []checktier.Step{{Group: checktier.First, Why: "a missing tool", Args: []string{"forge-no-such-command"}}}
	execute(t.Context(), checktier.Smoke, steps, &out, execStep(t.TempDir(), stepWaitDelay))
	if n := strings.Count(out.String(), "executable file not found"); n != 2 {
		t.Errorf("the error is printed %d times, want 2:\n%s", n, out.String())
	}
}
