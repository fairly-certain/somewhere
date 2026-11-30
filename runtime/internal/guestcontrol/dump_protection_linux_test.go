package guestcontrol

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/temporaryaccess"
	"golang.org/x/sys/unix"
)

// Process flags and the actual wire acknowledgement run in an isolated test
// executable. This does not boot an image, use vsock or qualify a native VM.
func TestGuestDumpProtectionFollowsExec(t *testing.T) {
	const key = "SOMEWHERE_DUMP_PROTECTION_TEST_PROCESS"
	spawn := func(mode string) {
		t.Helper()
		command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestGuestDumpProtectionFollowsExec$")
		for _, value := range os.Environ() {
			if !strings.HasPrefix(value, key+"=") {
				command.Env = append(command.Env, value)
			}
		}
		command.Env = append(command.Env, key+"="+mode)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("native process/wire contract failed: %v\n%s", err, output)
		}
	}
	mode := os.Getenv(key)
	if mode == "" {
		t.Parallel()
		spawn("protected")
		return
	}
	switch mode {
	case "protected":
		if err := temporaryaccess.ProtectProcess(); err != nil {
			t.Fatal(err)
		}
		if err := temporaryaccess.RequireProtected(); err != nil {
			t.Fatal(err)
		}
	case "after-exec":
		var limit unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &limit); err != nil || limit.Cur != 0 || limit.Max != 0 {
			t.Fatal("exec did not inherit the disabled size limit", err)
		}
		if err := temporaryaccess.RequireProtected(); err == nil {
			t.Fatal("an inherited size limit was mistaken for disabled dumpability")
		}
	default:
		t.Fatal("unknown isolated process mode")
	}
	connection, done := agentConnection(t)
	result, err := Execute(t.Context(), connection, Request{Method: "ping"}, Streams{OnReady: func(Ready) error { <-done; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if slices.Contains(result.Ready.Capabilities, NoCoreCapability) != (mode == "protected") {
		t.Fatal("agent advertised protection that differs from its kernel state")
	}
	if mode == "protected" {
		spawn("after-exec")
	}
}
