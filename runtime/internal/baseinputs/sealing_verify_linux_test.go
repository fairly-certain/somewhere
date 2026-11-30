//go:build linux

package baseinputs

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Exercise real inherited open-file descriptions, rather than modelling flock.
// The parent must retain exclusion after either verifier success or failure.
func TestSealingVerifierRetainsParentLease(t *testing.T) {
	const helper = "SOMEWHERE_SEALING_LEASE_TEST"
	if directory := os.Getenv(helper); directory != "" {
		metadata, err := os.OpenRoot(directory)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = metadata.Close() }()
		lease := os.NewFile(3, "preparation-lease")
		defer func() { _ = lease.Close() }()
		if err := checkSealingLease(metadata, lease); err != nil {
			t.Fatal(err)
		}
		if os.Getenv(helper+"_FAIL") == "1" {
			t.Fatal("injected verifier failure after checking the inherited lease")
		}
		return
	}
	if os.Getuid() != 1000 {
		t.Skip("the inherited guest lease belongs to UID 1000")
	}
	for _, failure := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failed verifier"}[failure], func(t *testing.T) {
			directory := t.TempDir()
			metadata, err := os.OpenRoot(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = metadata.Close() }()
			lease, err := metadata.OpenFile("build.lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lease.Close() }()
			info, err := lease.Stat()
			if err != nil {
				t.Fatal(err)
			}
			var root syscall.Stat_t
			if err := syscall.Stat("/", &root); err != nil {
				t.Fatal(err)
			}
			if info.Sys().(*syscall.Stat_t).Dev != root.Dev {
				t.Skip("fixture directory is on another filesystem than the captured root")
			}
			if err := checkSealingLease(metadata, lease); err == nil || !strings.Contains(err.Error(), "was not held") {
				t.Fatal("an unlocked descriptor became an inherited lease", err)
			}
			if err := unix.Flock(int(lease.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			if err := metadata.Rename("build.lock", "held-inode"); err != nil {
				t.Fatal(err)
			}
			if err := metadata.Symlink("held-inode", "build.lock"); err != nil {
				t.Fatal(err)
			}
			if err := checkSealingLease(metadata, lease); err == nil {
				t.Fatal("symlink substituted for the workspace lease")
			}
			if err := metadata.Remove("build.lock"); err != nil {
				t.Fatal(err)
			}
			if err := metadata.Rename("held-inode", "build.lock"); err != nil {
				t.Fatal(err)
			}
			other, err := os.OpenFile(filepath.Join(directory, "build.lock"), os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = other.Close() }()
			if err := checkSealingLease(metadata, other); err == nil {
				t.Fatal("another open description impersonated the held lease")
			}
			child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSealingVerifierRetainsParentLease$")
			child.Env = append(os.Environ(), helper+"="+directory)
			if failure {
				child.Env = append(child.Env, helper+"_FAIL=1")
			}
			child.ExtraFiles = []*os.File{lease}
			out, err := child.CombinedOutput()
			var exit *exec.ExitError
			if failure && (!errors.As(err, &exit) || exit.ExitCode() != 1) || !failure && err != nil {
				t.Fatalf("verifier did not reach its expected exit: %v %s", err, out)
			}
			if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
				t.Fatal("child completion released the parent's workspace lease", err)
			}
			if err := unix.Flock(int(lease.Fd()), unix.LOCK_UN); err != nil {
				t.Fatal(err)
			}
			if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal("parent release did not end exclusion", err)
			}
		})
	}
}
