//go:build linux

package baseinputs

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
)

type routingFixture struct {
	home, state         *os.Root
	homePath, statePath string
	binding             baseseal.Binding
	expected            []byte
}

func newRoutingFixture(t *testing.T, direct bool) routingFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("run root filesystem ownership checks in a disposable guest")
	}
	parent := t.TempDir()
	f := routingFixture{homePath: filepath.Join(parent, "home"), statePath: filepath.Join(parent, "reservation"), binding: baseseal.Binding{Schema: 1, ReservationID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), RootID: strings.Repeat("3", 32), RootGUID: "12345", GuestBootID: "00000000-0000-0000-0000-000000000001", GuestUser: "fixture", SealingSHA256: strings.Repeat("4", 64), VerifierSHA256: strings.Repeat("5", 64)}}
	for _, p := range []string{f.homePath, f.statePath} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(f.homePath, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	var err error
	f.home, err = os.OpenRoot(f.homePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.home.Close() })
	f.state, err = os.OpenRoot(f.statePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.state.Close() })
	if !direct {
		f.expected, err = gateway.NPMRouting(gateway.ModeForward, "172.31.240.1:1080")
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.homePath, ".npmrc"), f.expected, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.home.Chown(".npmrc", 1000, 1000); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSealingRoutingRetainsPublicFileAndRecoversLostAcknowledgements(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(map[bool]string{false: "forward", true: "direct"}[direct], func(t *testing.T) {
			f := newRoutingFixture(t, direct)
			original, err := f.home.Lstat(".npmrc")
			if err != nil {
				t.Fatal(err)
			}
			move := func() {
				t.Helper()
				if err := preserveSealingRouting(t.Context(), f.home, f.state, f.binding, f.expected); err != nil {
					t.Fatal(err)
				}
			}
			check := func() {
				t.Helper()
				if _, err := f.home.Lstat(".npmrc"); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("source configuration still present", err)
				}
				retained, err := f.state.Stat(retainedRoutingName)
				if err != nil || !os.SameFile(original, retained) || retained.Mode().Perm() != 0o400 || retained.Sys().(*syscall.Stat_t).Uid != 0 {
					t.Fatal("retention did not preserve and protect the original inode", err)
				}
				value, err := readOwnedSealingFile(f.state, retainedRoutingName, 0o400, 0, 4096)
				if err != nil || !bytes.Equal(value, f.expected) {
					t.Fatal("retained public routing changed", err)
				}
			}
			move()
			check()
			intent, err := readOwnedSealingFile(f.state, routingIntentName, 0o400, 0, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			// Simulate loss of completion acknowledgement, then death immediately
			// after rename and after chown. The production owner created the intent.
			for _, uid := range []int{0, 1000} {
				if err := f.state.Chmod(retainedRoutingName, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := f.state.Chown(retainedRoutingName, uid, uid); err != nil {
					t.Fatal(err)
				}
				move()
				check()
			}
			// Recover a durable intent from before rename using the same source inode.
			if err := os.Rename(filepath.Join(f.statePath, retainedRoutingName), filepath.Join(f.homePath, ".npmrc")); err != nil {
				t.Fatal(err)
			}
			if err := f.home.Chmod(".npmrc", 0o600); err != nil {
				t.Fatal(err)
			}
			if err := f.home.Chown(".npmrc", 1000, 1000); err != nil {
				t.Fatal(err)
			}
			move()
			check()
			move()
			check()
			after, err := readOwnedSealingFile(f.state, routingIntentName, 0o400, 0, 1<<20)
			if err != nil || !bytes.Equal(after, intent) {
				t.Fatal("retry replaced retained intent", err)
			}
		})
	}
}

func TestSealingRoutingRefusesPrivateOrUnownedFilesWithoutMovingThem(t *testing.T) {
	for _, kind := range []string{"private setting", "changed route", "symlink", "hard link", "writable", "wrong owner", "missing"} {
		t.Run(kind, func(t *testing.T) {
			f := newRoutingFixture(t, false)
			path := filepath.Join(f.homePath, ".npmrc")
			switch kind {
			case "private setting":
				file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = file.WriteString("_authToken=synthetic-private\n")
				_ = file.Close()
				if err != nil {
					t.Fatal(err)
				}
			case "changed route":
				if err := os.WriteFile(path, bytes.ReplaceAll(f.expected, []byte("1080"), []byte("1081")), 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+".target"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(".npmrc.target", path); err != nil {
					t.Fatal(err)
				}
			case "hard link":
				if err := os.Link(path, path+".linked"); err != nil {
					t.Fatal(err)
				}
			case "writable":
				if err := os.Chmod(path, 0o660); err != nil {
					t.Fatal(err)
				}
			case "wrong owner":
				if err := os.Chown(path, 0, 0); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			before, beforeErr := os.Lstat(path)
			value, valueErr := os.ReadFile(path)
			if err := preserveSealingRouting(t.Context(), f.home, f.state, f.binding, f.expected); err == nil {
				t.Fatal("unexpected configuration accepted")
			}
			after, afterErr := os.Lstat(path)
			actual, actualErr := os.ReadFile(path)
			if (beforeErr == nil) != (afterErr == nil) || beforeErr == nil && (!os.SameFile(before, after) || before.Mode() != after.Mode()) || (valueErr == nil) != (actualErr == nil) || !bytes.Equal(value, actual) {
				t.Fatal("refused configuration moved or changed")
			}
			for _, name := range []string{routingIntentName, retainedRoutingName} {
				if _, err := f.state.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refused input retained an approval or copy", name, err)
				}
			}
		})
	}
}

func TestSealingRoutingRejectsChangedRecoveryEvidence(t *testing.T) {
	for _, kind := range []string{"binding", "replacement inode", "duplicate source", "changed retained bytes"} {
		t.Run(kind, func(t *testing.T) {
			f := newRoutingFixture(t, false)
			if err := preserveSealingRouting(t.Context(), f.home, f.state, f.binding, f.expected); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "binding":
				f.binding.GuestBootID = "00000000-0000-0000-0000-000000000002"
			case "replacement inode":
				if err := f.state.Rename(retainedRoutingName, "original-witness"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(f.statePath, retainedRoutingName), f.expected, 0o400); err != nil {
					t.Fatal(err)
				}
			case "duplicate source":
				if err := os.WriteFile(filepath.Join(f.homePath, ".npmrc"), f.expected, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := f.home.Chown(".npmrc", 1000, 1000); err != nil {
					t.Fatal(err)
				}
			case "changed retained bytes":
				if err := os.WriteFile(filepath.Join(f.statePath, retainedRoutingName), bytes.ReplaceAll(f.expected, []byte("1080"), []byte("1081")), 0o400); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(filepath.Join(f.statePath, retainedRoutingName))
			if err != nil {
				t.Fatal(err)
			}
			if err := preserveSealingRouting(t.Context(), f.home, f.state, f.binding, f.expected); err == nil {
				t.Fatal("changed recovery evidence accepted")
			}
			after, err := os.ReadFile(filepath.Join(f.statePath, retainedRoutingName))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("refused retry replaced retained evidence", err)
			}
		})
	}
}

func TestSealingRoutingRefusesLiveGuestLoginWriter(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("run process ownership checks in a disposable guest")
	}
	if err := noGuestLoginProcesses(); err != nil {
		t.Skip("disposable guest already has login writers")
	}
	for _, dumpable := range []string{"1", "0"} {
		t.Run("dumpable-"+dumpable, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-c", `import ctypes,signal,sys
if sys.argv[1]=='0':
 libc=ctypes.CDLL(None,use_errno=True)
 assert libc.prctl(4,0,0,0,0)==0 and libc.prctl(3,0,0,0,0)==0
print('ready',flush=True)
signal.pause()
`, dumpable)
			child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
			output, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
			line, err := bufio.NewReader(output).ReadString('\n')
			if err != nil || line != "ready\n" {
				t.Fatal("guest writer did not reach the process checkpoint", err)
			}
			if err := noGuestLoginProcesses(); err == nil {
				t.Fatal("active guest login writer admitted routing cleanup")
			}
			if err := child.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = child.Wait()
			if err := noGuestLoginProcesses(); err != nil {
				t.Fatal("stopped guest writer still blocks routing cleanup", err)
			}
		})
	}
}
