package machined

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// This integration check only creates an empty process namespace. It makes no
// mounts, starts no VM and changes no host service. Isolated root runners can
// exercise the real kernel boundary without adding a production injection hook.
func TestSystemRuntimeRejectsPrivateMountNamespace(t *testing.T) {
	t.Parallel()
	if os.Getenv("SOMEWHERE_RUNTIME_NAMESPACE_TEST_PROCESS") == "1" {
		err := CheckHostMountNamespace()
		if err == nil || !strings.Contains(err.Error(), "must share PID 1's mount namespace") {
			t.Fatalf("private mount namespace passed the system-runtime check: %v", err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("mount namespace integration requires an isolated root runner")
	}
	if err := CheckHostMountNamespace(); err != nil {
		t.Skipf("test runner does not share the host namespace: %v", err)
	}
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSystemRuntimeRejectsPrivateMountNamespace$")
	command.Env = append(os.Environ(), "SOMEWHERE_RUNTIME_NAMESPACE_TEST_PROCESS=1")
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}
	data, err := command.CombinedOutput()
	if errors.Is(err, syscall.EPERM) {
		t.Skip("test runner cannot create a mount namespace")
	}
	if err != nil {
		t.Fatalf("namespace integration: %v: %s", err, data)
	}
}
