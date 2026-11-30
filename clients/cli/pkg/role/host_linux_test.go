package role

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRootCleanLinuxCLIHostDiscovery(t *testing.T) {
	t.Parallel()
	if os.Getenv("SOMEWHERE_ROLE_COMPONENT_TEST") != "1" {
		t.Skip("canonical-path case runs only in the isolated scratch component image")
	}
	data, err := os.ReadFile("/sw-role-component-test")
	if err != nil || string(data) != "isolated-role-component\n" || os.Geteuid() != 0 {
		t.Fatal("missing isolated root component scope", err)
	}
	if _, err := os.Stat(MarkerPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("clean component image already contains a role marker", err)
	}
	runBin := func(bin string, ok bool, explicit Role, args ...string) []byte {
		t.Helper()
		command := exec.CommandContext(t.Context(), bin, args...)
		command.Env = []string{"HOME=/tmp", "PATH=/absent", "XDG_CONFIG_HOME=/tmp/config"}
		if explicit != "" {
			command.Env = append(command.Env, "SOMEWHERE_ROLE="+string(explicit))
		}
		out, err := command.CombinedOutput()
		if (err == nil) != ok {
			t.Fatalf("%s %v returned %v: %s", bin, args, err, out)
		}
		return out
	}
	run := func(ok bool, explicit Role, args ...string) []byte {
		t.Helper()
		return runBin("/somewhere", ok, explicit, args...)
	}
	if got := Current(); got != Guest {
		t.Fatalf("unmarked clean Linux did not begin in its guest default: got %q", got)
	}
	run(true, "", "internal", "host-role")
	run(true, "", "internal", "host-role", "--apply")
	if got := Current(); got != Host {
		t.Fatalf("installed marker did not select host role without Incus or environment override: got %q", got)
	}
	var descriptor struct {
		Runtime struct {
			Protocol int `json:"Protocol"`
		} `json:"Runtime"`
	}
	if err := json.Unmarshal(runBin("/sw-machined", true, "", "host", "runtime", "release-info", "--output", "json"), &descriptor); err != nil || descriptor.Runtime.Protocol != 1 {
		t.Fatal("sw-machined did not report runtime release info", descriptor, err)
	}
	if out := run(true, "", "doctor", "--help"); !strings.Contains(string(out), "version drift") {
		t.Fatal("installed host doctor help did not report version drift", string(out))
	}
	if err := os.WriteFile(MarkerPath, []byte("guest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := Current(); got != Guest {
		t.Fatalf("guest marker did not select guest role: got %q", got)
	}
	if out := run(false, Host, "internal", "host-role", "--apply"); !strings.Contains(string(out), "guest or unknown") {
		t.Fatal("explicit host bootstrap replaced an existing guest", string(out))
	}
	data, err = os.ReadFile(MarkerPath)
	if err != nil || string(data) != "guest\n" {
		t.Fatal("guest role marker changed", string(data), err)
	}
}

// Root cases run against private fixture directories in an isolated container.
// Even when invoked by root, these tests never install into the host's /etc.
func hostRoleFixture(t *testing.T) (int, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned filesystem case; run the compiled role tests in the documented isolated container")
	}
	directory := t.TempDir()
	etc := filepath.Join(directory, "etc")
	if err := os.Mkdir(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd, filepath.Join(etc, "somewhere", "role")
}

func writeRoleFixture(t *testing.T, path, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHostRoleInstallRequiresRoot(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("unprivileged guard case")
	}
	if err := InstallHostMarker(); err == nil || !strings.Contains(err.Error(), "requires root") {
		t.Fatal("unprivileged installation did not refuse before filesystem work", err)
	}
}

func TestRootHostRolePublishesAndDetectsHostWithoutIncus(t *testing.T) {
	t.Parallel()
	fd, path := hostRoleFixture(t)
	if present, err := hostMarkerAt(fd, false); err != nil || present {
		t.Fatal("absent marker review failed", present, err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("review created a directory", err)
	}
	if present, err := hostMarkerAt(fd, true); err != nil || !present {
		t.Fatal("host marker publication failed", present, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "host\n" {
		t.Fatal("marker has wrong contents", string(data), err)
	}
	options := fixed(nil, "")
	options.MarkerPath, options.ReadFile = path, os.ReadFile
	if got, source := Detect(options); got != Host || source != "marker" {
		t.Fatal("installed host role still depended on Incus or an environment override", got, source)
	}
	before, err := os.Stat(path)
	if err != nil || before.Mode().Perm() != 0o644 {
		t.Fatal("host marker is not publicly readable", before, err)
	}
	if _, err := hostMarkerAt(fd, true); err != nil {
		t.Fatal("idempotent installation failed", err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("repeat installation replaced an existing valid host marker", after, err)
	}
}

func TestRootHostRoleRefusesConflictsAndUnsafePaths(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"guest", "unknown", "redirected-file", "redirected-directory", "foreign-file", "writable-directory", "private-marker", "hardlink", "fifo"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fd, path := hostRoleFixture(t)
			writeRoleFixture(t, path, "host\n")
			switch name {
			case "guest", "unknown":
				writeRoleFixture(t, path, name+"\n")
			case "redirected-file":
				if err := os.Rename(path, path+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("role-original", path); err != nil {
					t.Fatal(err)
				}
			case "redirected-directory":
				dir := filepath.Dir(path)
				if err := os.Rename(dir, dir+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("somewhere-original", dir); err != nil {
					t.Fatal(err)
				}
			case "foreign-file":
				if err := os.Chown(path, 1234, -1); err != nil {
					t.Fatal(err)
				}
			case "writable-directory":
				if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
					t.Fatal(err)
				}
			case "private-marker":
				if err := os.Chmod(path, 0o600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, path+"-linked"); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, apply := range []bool{false, true} {
				if _, err := hostMarkerAt(fd, apply); err == nil {
					t.Fatal("unsafe marker was accepted", name, apply)
				}
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatal("refusal replaced the source marker", after, err)
			}
			if name != "fifo" {
				data, err := os.ReadFile(path)
				expected := "host\n"
				if name == "guest" || name == "unknown" {
					expected = name + "\n"
				}
				if err != nil || string(data) != expected {
					t.Fatal("refusal changed marker contents", string(data), err)
				}
			}
		})
	}
}

func TestRootHostRolePublicationDoesNotReplaceAConcurrentGuestMarker(t *testing.T) {
	t.Parallel()
	_, path := hostRoleFixture(t)
	writeRoleFixture(t, path, "guest\n")
	dir, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dir) }()
	if err := publishHostMarker(dir); err == nil {
		t.Fatal("publication replaced a marker created after the initial inspection")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "guest\n" {
		t.Fatal("publication overwrote the guest marker", string(data), err)
	}
}

func TestRootHostRoleConcurrentPublicationsRetainOneMarker(t *testing.T) {
	t.Parallel()
	_, path := hostRoleFixture(t)
	writeRoleFixture(t, path, "host\n")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	dir, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dir) }()
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			if err := publishHostMarker(dir); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 || entries[0].Name() != "role" {
		t.Fatal("publication left competing markers or temporary files", entries, err)
	}
	if present, err := inspectRoleFile(dir, false); err != nil || !present {
		t.Fatal("concurrent publication did not retain a valid host marker", present, err)
	}
}
