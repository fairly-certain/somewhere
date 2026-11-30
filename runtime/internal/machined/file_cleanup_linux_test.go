package machined

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/fairly-certain/somewhere/runtime/internal/testutil/artifactfixture"
	"golang.org/x/sys/unix"
)

func cleanupTestFile(name string, data []byte) runtimeimage.File {
	hash := sha256.Sum256(data)
	return runtimeimage.File{Path: name, Bytes: int64(len(data)), SHA256: hex.EncodeToString(hash[:])}
}

func writeCleanupJail(t *testing.T, directory string, a LaunchAttempt, kernel, vmm []byte) string {
	t.Helper()
	parent := filepath.Join(directory, "j", "firecracker", a.ID)
	for _, name := range []string{"", "root", "root/dev", "root/dev/net", "root/run"} {
		if err := os.MkdirAll(filepath.Join(parent, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	boot, err := json.Marshal(a.Plan.BootConfig)
	if err != nil {
		t.Fatal(err)
	}
	invocation, err := json.Marshal(invocationFor(a))
	if err != nil {
		t.Fatal(err)
	}
	for name, file := range map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"root/kernel": {kernel, 0o400}, "root/boot.json": {boot, 0o400},
		"launch.json": {invocation, 0o400}, "console.log": {[]byte("retained console evidence\x00\xff"), 0o600},
	} {
		if err := os.WriteFile(filepath.Join(parent, name), file.data, file.mode); err != nil {
			t.Fatal(err)
		}
	}
	if vmm != nil {
		if err := os.WriteFile(filepath.Join(parent, "root/firecracker"), vmm, 0o500); err != nil {
			t.Fatal(err)
		}
	}
	if a.Plan.Identity.UID != uint32(os.Geteuid()) || a.Plan.Identity.GID != uint32(os.Getegid()) {
		for _, name := range []string{"root/kernel", "root/boot.json", "root/firecracker"} {
			path := filepath.Join(parent, name)
			if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err := os.Chown(path, int(a.Plan.Identity.UID), int(a.Plan.Identity.GID)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return parent
}

func cleanupFilesystemFixture(t *testing.T) (nativeLauncher, LaunchAttempt, string) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	id, machine := strings.Repeat("a", 32), strings.Repeat("b", 32)
	a := LaunchAttempt{ID: id, MachineID: machine, Mode: machineMode, Stage: "stopped", HostBootID: "11111111-2222-3333-4444-555555555555"}
	a.Plan = LaunchReview{ReviewID: id, MachineID: machine, Identity: HostIdentity{MachineID: machine, UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}, Root: RootDisk{MachineID: machine}, Spec: MachineSpec{Name: "file-cleanup"}, UnitName: launchUnitName(a), BootConfig: map[string]any{"fixture": "checked boot input"}}
	a.Plan.Kernel.Files = []runtimeimage.File{cleanupTestFile("kernel", []byte("checked kernel bytes\x00\xff"))}
	a.Plan.VMM.ManifestSHA256 = strings.Repeat("c", 64)
	a.Plan.VMM.Files = []runtimeimage.File{cleanupTestFile("firecracker", []byte("checked VMM bytes"))}
	a.Plan.JailRoot = filepath.Join(directory, "j", "firecracker", id, "root")
	a.Plan.APISocket, a.Plan.VSockSocket = filepath.Join(a.Plan.JailRoot, "a.sock"), filepath.Join(a.Plan.JailRoot, "v.sock")
	parent := writeCleanupJail(t, directory, a, []byte("checked kernel bytes\x00\xff"), []byte("checked VMM bytes"))
	return nativeLauncher{directory: directory}, a, parent
}

// These are real filesystem effects under the same native owner used by the
// service. The unit/kernel boundary has separate native installation evidence.
func TestJailCleanupRemovesReviewedInputsAndPreservesDiagnostics(t *testing.T) {
	t.Parallel()
	n, a, parent := cleanupFilesystemFixture(t)
	partial := filepath.Join(parent, "root/.kernel.prepare")
	if err := os.WriteFile(partial, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := n.reviewJailFiles(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	diagnostics, err := os.ReadFile(filepath.Join(parent, "console.log"))
	if err != nil {
		t.Fatal(err)
	}
	if err := n.removeJailFiles(t.Context(), a, set); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(parent, "root")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("jail retained", err)
	}
	if err := n.removeJailFiles(t.Context(), a, set); err != nil {
		t.Fatal("lost acknowledgement retry failed", err)
	}
	after, err := os.ReadFile(filepath.Join(parent, "console.log"))
	if err != nil || !reflect.DeepEqual(after, diagnostics) {
		t.Fatal("cleanup changed diagnostic history", err)
	}
	if _, err := loadBootInvocationMustOpen(t, parent, a.ID); err != nil {
		t.Fatal("cleanup lost launch receipt", err)
	}
}

// A VMM killed by a host shutdown leaves the unit's PIDFile in the jail.
// Cleanup removes it but still refuses one that is not a small private file.
func TestJailCleanupRemovesLeftoverPIDFile(t *testing.T) {
	t.Parallel()
	n, a, parent := cleanupFilesystemFixture(t)
	pid := filepath.Join(parent, "root/firecracker.pid")
	if err := os.WriteFile(pid, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := n.reviewJailFiles(t.Context(), a)
	if err != nil {
		t.Fatal("leftover PID file refused", err)
	}
	if err := n.removeJailFiles(t.Context(), a, set); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(parent, "root")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("jail retained", err)
	}
	for name, change := range map[string]func(string) error{
		"mode": func(path string) error {
			return errors.Join(os.WriteFile(path, []byte("4242\n"), 0o600), os.Chmod(path, 0o644))
		},
		"bytes": func(path string) error { return os.WriteFile(path, []byte(strings.Repeat("9", 64)), 0o600) },
	} {
		n, a, parent := cleanupFilesystemFixture(t)
		path := filepath.Join(parent, "root/firecracker.pid")
		if err := change(path); err != nil {
			t.Fatal(err)
		}
		if _, err := n.reviewJailFiles(t.Context(), a); err == nil {
			t.Fatal("unexpected PID file accepted:", name)
		}
	}
}

func loadBootInvocationMustOpen(t *testing.T, parent, id string) (launchInvocation, error) {
	t.Helper()
	root, err := os.OpenRoot(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	return loadBootInvocation(root, id)
}

func TestJailCleanupRefusesUnknownAndReplacedObjectsBeforeDeletion(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"unknown", "symlink", "hardlink", "replaced-inode", "changed-bytes", "fifo", "unsafe-mode"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			n, a, parent := cleanupFilesystemFixture(t)
			set, err := n.reviewJailFiles(t.Context(), a)
			if err != nil {
				t.Fatal(err)
			}
			kernel := filepath.Join(parent, "root/kernel")
			outside := filepath.Join(t.TempDir(), "preserved")
			switch kind {
			case "unknown":
				if err := os.WriteFile(filepath.Join(parent, "root/unknown-data"), []byte("preserve"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink", "replaced-inode", "changed-bytes":
				if err := os.Rename(kernel, outside); err != nil {
					t.Fatal(err)
				}
				if kind == "symlink" {
					if err := os.Symlink(outside, kernel); err != nil {
						t.Fatal(err)
					}
				} else {
					data := []byte("checked kernel bytes\x00\xff")
					if kind == "changed-bytes" {
						data = []byte("changed kernel bytes\x00\xff")
					}
					if err := os.WriteFile(kernel, data, 0o400); err != nil {
						t.Fatal(err)
					}
				}
			case "hardlink":
				if err := os.Link(kernel, outside); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(filepath.Join(parent, "root/root.disk"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "unsafe-mode":
				if err := os.Chmod(kernel, 0o666); err != nil {
					t.Fatal(err)
				}
			}
			if err := n.removeJailFiles(t.Context(), a, set); err == nil {
				t.Fatal("adopted changed cleanup input", kind)
			}
			if _, err := os.Lstat(filepath.Join(parent, "root/boot.json")); err != nil {
				t.Fatal("refusal followed deletion", err)
			}
			if _, err := os.Lstat(kernel); err != nil {
				t.Fatal("refusal removed the changed object", err)
			}
			if kind == "hardlink" || kind == "symlink" || kind == "replaced-inode" || kind == "changed-bytes" {
				data, err := os.ReadFile(outside)
				if err != nil || string(data) != "checked kernel bytes\x00\xff" {
					t.Fatal("cleanup changed external data", err)
				}
			}
		})
	}
}

func TestUnpreparedColdRetirementRequiresKernelAndJailAbsence(t *testing.T) {
	n, full, parent := cleanupFilesystemFixture(t)
	if err := os.RemoveAll(parent); err != nil {
		t.Fatal(err)
	} // Test fixture only; production never wipes a tree.
	a := full
	a.Stage, a.Process = "failed", LaunchObservation{}
	a.Plan = LaunchReview{ReviewID: a.ID, MachineID: a.MachineID, Spec: a.Plan.Spec}
	for _, kind := range []string{"absent", "loaded", "jail-present"} {
		t.Run(kind, func(t *testing.T) {
			properties := "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nInvocationID=\nControlGroup=\nJob=0\n"
			if kind == "loaded" {
				properties = strings.Replace(properties, "not-found", "loaded", 1)
			}
			if kind == "jail-present" {
				if err := os.Mkdir(parent, 0o700); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = os.Remove(parent) }()
			}
			response := runner.FakeResult{Result: runner.Result{Stdout: []byte(properties)}}
			fake := &runner.Fake{Responses: []runner.FakeResult{response, response}}
			n.runner = fake
			proof, err := n.Retire(t.Context(), a, true)
			if kind == "absent" {
				if err != nil || proof.UnitName != launchUnitName(a) {
					t.Fatal("failed preparation could not retire", proof, err)
				}
			} else if err == nil {
				t.Fatal("unprepared plan adopted unknown native resources", kind)
			}
			for _, command := range fake.Calls {
				if len(command.Args) == 0 || command.Args[0] != "show" {
					t.Fatal("unprepared retirement mutated a unit", command)
				}
			}
		})
	}
}

type filesystemCleanupHost struct {
	*launchHostDouble
	native  nativeLauncher
	removes int
}

func (h *filesystemCleanupHost) ReviewFiles(ctx context.Context, a LaunchAttempt) (LaunchFileCleanup, error) {
	return h.native.reviewJailFiles(ctx, a)
}
func (h *filesystemCleanupHost) RemoveFiles(ctx context.Context, a LaunchAttempt, set LaunchFileCleanup) error {
	h.removes++
	return h.native.removeJailFiles(ctx, a, set)
}

func TestFileCleanupUnixIntentAndLostAcknowledgementProtectRealFiles(t *testing.T) {
	r, machine, _, _, directory := diskRegistry(t)
	defer func() { _ = r.Close() }()
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	if uid == 0 {
		uid, gid = 901, 1901
	}
	r.identities = &identityHostDouble{accounts: map[string][2]uint32{machine.ID: {uid, gid}}}
	physical := &launchHostDouble{}
	r.launcher = physical
	if _, err := r.PrepareRootDisk(t.Context(), machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	a, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("b", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StopBootstrapCanary(t.Context(), machine.ID, true, 123); err != nil {
		t.Fatal(err)
	}
	fixture := artifactfixture.Kernel(t)
	kernel, err := os.ReadFile(filepath.Join(fixture.Directory, "kernel"))
	if err != nil {
		t.Fatal(err)
	}
	parent := writeCleanupJail(t, directory, a, kernel, nil)
	host := &filesystemCleanupHost{launchHostDouble: physical, native: nativeLauncher{directory: directory}}
	r.launcher = host
	client := registryTestClient(t, r)
	defer client.Close()
	held, err := client.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("c", 32))
	if err != nil {
		t.Fatal(err)
	}
	retired, err := client.RetireMachineProcesses(t.Context(), held.ID, strings.Repeat("d", 32), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_file_intent BEFORE UPDATE ON machine_file_cleanups WHEN NEW.stage='removing' BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	request := strings.Repeat("e", 32)
	if _, err := client.CleanupMachineFiles(t.Context(), retired.ID, request); err == nil {
		t.Fatal("uncommitted removal intent acknowledged")
	}
	if host.removes != 0 {
		t.Fatal("native removal preceded intent")
	}
	if _, err := os.Stat(filepath.Join(parent, "root/kernel")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_file_intent; CREATE TRIGGER deny_file_ack BEFORE UPDATE ON machine_file_cleanups WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'lost final acknowledgement'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CleanupMachineFiles(t.Context(), retired.ID, request); err == nil {
		t.Fatal("lost acknowledgement reported success")
	}
	if _, err := os.Lstat(filepath.Join(parent, "root")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("native removal did not run", err)
	}
	items, err := client.FileCleanups(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "removing" || len(items[0].Completed) != 1 {
		t.Fatal("lost cleanup progress", items, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_file_ack"); err != nil {
		t.Fatal(err)
	}
	client.Close()
	old := r
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.storage, r.diskHost, r.identities, r.launcher = old.storage, old.diskHost, old.identities, host
	client = registryTestClient(t, r)
	defer client.Close()
	complete, err := client.CleanupMachineFiles(t.Context(), retired.ID, request)
	if err != nil || complete.Stage != "ready" || complete.ID != items[0].ID {
		t.Fatal("restart did not resume original cleanup", complete, err)
	}
	again, err := client.CleanupMachineFiles(t.Context(), retired.ID, request)
	if err != nil || !reflect.DeepEqual(again, complete) {
		t.Fatal("completed replay changed original manifest", again, err)
	}
	if _, err := client.CleanupMachineFiles(t.Context(), retired.ID, strings.Repeat("f", 32)); err == nil {
		t.Fatal("second request replaced cleanup owner")
	}
	if _, err := client.AbandonMachineDestruction(t.Context(), held.ID); err == nil {
		t.Fatal("file cleanup released destruction exclusion")
	}
	if data, err := os.ReadFile(filepath.Join(parent, "console.log")); err != nil || string(data) != "retained console evidence\x00\xff" {
		t.Fatal("lost diagnostic history", err)
	}
	observed, err := client.ObserveMachines(t.Context())
	if err != nil || observed.Machines[0].State != "destroying" || observed.Machines[0].FileCleanup == nil || observed.Machines[0].FileCleanup.Stage != "ready" || observed.Machines[0].FileCleanup.CompletedLaunches != 1 {
		t.Fatal("passive read lost cleanup phase", observed, err)
	}
	if root, err := r.rootDisk(t.Context(), machine.ID); err != nil || root == nil || *root != *held.Root {
		t.Fatal("file cleanup changed root allocation", err)
	}
}

// procfs rejects directory fsync. Both real removal owners must propagate that
// failure while adopting a lost unlink reply, including missing parent paths.
func TestCleanupAbsentEntryRequiresDurableParent(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot("/proc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	mount, err := cleanupRootMount(root)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	syncErr := parent.Sync()
	_ = parent.Close()
	if !errors.Is(syncErr, unix.EINVAL) {
		t.Fatalf("procfs sync failure fixture unavailable: %v", syncErr)
	}
	for owner, remove := range map[string]func(context.Context, *os.Root, uint64, CleanupFileIdentity) error{
		"jail":   removeCleanupFile,
		"memory": removeMemoryEntry,
	} {
		for _, name := range []string{"forge-cleanup-absent-durability-test", "forge-cleanup-absent-durability-test/parent/state"} {
			t.Run(owner+"/"+name, func(t *testing.T) {
				t.Parallel()
				if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected absent procfs path: %v", err)
				}
				if err := remove(t.Context(), root, mount, CleanupFileIdentity{Path: name}); !errors.Is(err, unix.EINVAL) {
					t.Fatalf("lost unlink reply acknowledged without a durable parent: %v", err)
				}
			})
		}
	}
}

func TestCleanupAbsentEntryChecksParentBoundary(t *testing.T) {
	t.Parallel()
	for owner, remove := range map[string]func(context.Context, *os.Root, uint64, CleanupFileIdentity) error{
		"jail":   removeCleanupFile,
		"memory": removeMemoryEntry,
	} {
		t.Run(owner, func(t *testing.T) {
			t.Parallel()
			directory := t.TempDir()
			root, err := os.OpenRoot(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			mount, err := cleanupRootMount(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(directory, "removed/parent"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(directory, "removed")); err != nil {
				t.Fatal(err)
			}
			if err := remove(t.Context(), root, mount, CleanupFileIdentity{Path: "removed/parent/state"}); err != nil {
				t.Fatal("removed ancestors prevented durable retry", err)
			}
			if err := os.MkdirAll(filepath.Join(directory, "retained/child"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("retained", filepath.Join(directory, "replaced-parent")); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"replaced-parent/missing", "replaced-parent/child/missing"} {
				if err := remove(t.Context(), root, mount, CleanupFileIdentity{Path: name}); err == nil {
					t.Fatal("absence adopted through a symlink parent", name)
				}
			}
			host, err := os.OpenRoot("/")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = host.Close() }()
			hostMount, err := cleanupRootMount(host)
			if err != nil {
				t.Fatal(err)
			}
			if err := remove(t.Context(), host, hostMount, CleanupFileIdentity{Path: "proc/forge-cleanup-absent-durability-test"}); !errors.Is(err, ErrMachineDestruction) {
				t.Fatal("absence adopted through a foreign mount", err)
			}
		})
	}
}
