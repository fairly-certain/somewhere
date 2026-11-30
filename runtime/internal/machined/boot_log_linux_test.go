package machined

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLaunchInvocationKeepsPinnedJailerContract(t *testing.T) {
	t.Parallel()
	i := launchInvocation{AttemptID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), HostBootID: "11111111-2222-3333-4444-555555555555", VMM: strings.Repeat("c", 64), UID: 901, GID: 1901}
	name, args, err := i.command("/var/lib/sw-machined")
	vmm := "/var/lib/sw-machined/artifacts/objects/vmm/" + strings.Repeat("c", 64)
	want := []string{"--id", strings.Repeat("a", 32), "--exec-file", vmm + "/firecracker", "--uid", "901", "--gid", "1901", "--cgroup-version", "2", "--parent-cgroup", "system.slice/forge-vm-" + strings.Repeat("b", 32) + "-" + strings.Repeat("a", 32) + ".service", "--chroot-base-dir", "/var/lib/sw-machined/j", "--new-pid-ns", "--", "--api-sock", "/a.sock", "--config-file", "/boot.json"}
	if err != nil || name != vmm+"/jailer" || !reflect.DeepEqual(args, want) {
		t.Fatalf("changed pinned jailer invocation: %s %v %v", name, args, err)
	}

	restore := i
	restore.ResumeGenerationID = strings.Repeat("d", 32)
	restoreName, restoreArgs, err := restore.command("/var/lib/sw-machined")
	if err != nil || restoreName != name || !reflect.DeepEqual(restoreArgs, want[:len(want)-2]) {
		t.Fatal("restore configured a cold boot before snapshot load", restoreArgs, err)
	}
	restore.ResumeGenerationID = "../foreign"
	if _, _, err := restore.command("/var/lib/sw-machined"); err == nil {
		t.Fatal("foreign saved generation entered the pinned supervisor")
	}
	for _, invalid := range []launchInvocation{
		{AttemptID: "../other", MachineID: i.MachineID, HostBootID: i.HostBootID, VMM: i.VMM, UID: i.UID, GID: i.GID},
		{AttemptID: i.AttemptID, MachineID: i.MachineID, HostBootID: i.HostBootID, VMM: i.VMM, UID: 0, GID: i.GID},
		{AttemptID: i.AttemptID, MachineID: i.MachineID, HostBootID: i.HostBootID, VMM: "/foreign/executable", UID: i.UID, GID: i.GID},
	} {
		if _, _, err := invalid.command("/var/lib/sw-machined"); err == nil {
			t.Fatal("accepted unsafe private invocation")
		}
	}
}

func TestBootCaptureBoundsAndDrainsOutput(t *testing.T) {
	t.Parallel()
	for _, size := range []int{0, bootLogLimit, bootLogLimit + 1, 8 * bootLogLimit} {
		t.Run(fmt.Sprintf("%d-bytes", size), func(t *testing.T) {
			t.Parallel()
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			log, err := root.OpenFile("console.log", os.O_CREATE|os.O_RDWR, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = log.Close() }()
			status, err := root.OpenFile("console.status", os.O_CREATE|os.O_RDWR, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = status.Close() }()
			payload := bytes.Repeat([]byte{0, 0xff, 0x1b, '\n'}, (size+3)/4)[:size]
			input := bytes.NewReader(payload)
			if err := captureBootOutput(input, log, status); err != nil {
				t.Fatal(err)
			}
			if input.Len() != 0 {
				t.Fatal("capture stopped draining the producer")
			}
			actual, err := root.ReadFile("console.log")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(actual, payload[:min(size, bootLogLimit+1)]) {
				t.Fatal("capture changed bytes or exceeded its file bound")
			}
			state, err := root.ReadFile("console.status")
			if err != nil || !bytes.Equal(state, []byte{1}) {
				t.Fatalf("capture completion: %v %v", state, err)
			}
		})
	}
	t.Run("failed-disk-still-drains", func(t *testing.T) {
		t.Parallel()
		full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = full.Close() }()
		status, err := os.CreateTemp(t.TempDir(), "status")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = status.Close() }()
		input := bytes.NewReader(bytes.Repeat([]byte("untrusted console"), bootLogLimit))
		if err := captureBootOutput(input, full, status); err == nil {
			t.Fatal("hid the failed capture")
		}
		if input.Len() != 0 {
			t.Fatal("failed sink closed the guest output instead of draining it")
		}
		value := make([]byte, 1)
		if _, err := status.ReadAt(value, 0); err != nil || value[0] != 2 {
			t.Fatalf("capture error state: %v %v", value, err)
		}
	})
}

// The actual filesystem reader and Unix API share this owner test. The VMM
// lifecycle is simulated; reading must not probe it or alter retained intent.
func TestPrivateBootLogReadIsBoundedAndObservational(t *testing.T) {
	r, machine, host, _, directory := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	a, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 901, false)
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(directory, "j", "firecracker", a.ID)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := prepareBootInvocation(directory, a); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0x1b, 0xff, '\n', 'x'}, bootLogLimit/4+1)
	if err := os.WriteFile(filepath.Join(parent, "console.log"), data[:bootLogLimit+1], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "console.status"), []byte{1}, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	observations := host.observations
	r.launcher = nativeLauncher{directory: directory}
	client := registryTestClient(t, r)
	result, err := client.BootLog(t.Context(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Available || !result.Truncated || result.CaptureState != "finished" || !bytes.Equal(result.Data, data[:bootLogLimit]) {
		t.Fatal("lost private binary prefix or truncation state")
	}
	after, err := r.Launches(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) || host.observations != observations {
		t.Fatal("boot log read changed lifecycle intent or probed a machine")
	}
	for _, change := range []string{"symlink", "hardlink", "mode", "oversize", "invocation"} {
		t.Run(change, func(t *testing.T) {
			name := filepath.Join(parent, "console.log")
			switch change {
			case "symlink":
				if err := os.Rename(name, name+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(name+".retained", name); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = os.Remove(name); _ = os.Rename(name+".retained", name) }()
			case "hardlink":
				if err := os.Link(name, name+".alias"); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = os.Remove(name + ".alias") }()
			case "mode":
				if err := os.Chmod(name, 0o644); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = os.Chmod(name, 0o600) }()
			case "oversize":
				if err := os.Truncate(name, bootLogLimit+2); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = os.Truncate(name, bootLogLimit+1) }()
			case "invocation":
				name = filepath.Join(parent, "launch.json")
				previous, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				i := invocationFor(a)
				i.MachineID = strings.Repeat("f", 32)
				changed, err := json.Marshal(i)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(name, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, changed, 0o400); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(name, 0o400); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = os.Chmod(name, 0o600); _ = os.WriteFile(name, previous, 0o400); _ = os.Chmod(name, 0o400) }()
			}
			if _, err := client.BootLog(t.Context(), a.ID); err == nil || !strings.Contains(err.Error(), "boot-log-unavailable") {
				t.Fatalf("accepted unsafe capture: %v", err)
			}
		})
	}
	if _, err := client.BootLog(t.Context(), "../../etc/shadow"); !errors.Is(err, ErrLaunchConflict) {
		t.Fatal("accepted a path as attempt identity")
	}
	legacy := a
	legacy.Plan.Unit = "[Service]\nExecStart=/old/jailer\n"
	legacyLog, err := (nativeLauncher{directory: directory}).BootLog(t.Context(), legacy)
	if err != nil || legacyLog.Available {
		t.Fatal("invented diagnostics for a legacy generation")
	}
}
