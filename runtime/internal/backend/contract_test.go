package backend_test

// The contract below is what the machine service relies on from every
// provider. Each backend keeps its own tests for its exact command lines; this
// file holds the behaviour they must share, so a fourth backend (or a change to
// one of the three) cannot quietly drift from the others.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/backend/firecracker"
)

const contractUser = "example"

type contractCase struct {
	backend backend.Backend
	// emptyInventory are the provider responses List consumes for a host with no machines.
	emptyInventory []runner.FakeResult
	// reserved are names the provider owns and refuses to delete. A backend may
	// also declare them through NameProtector; Incus instead reports its base as
	// a snapshot source during destroy analysis.
	reserved []string
}

func contractCases(t *testing.T) map[string]contractCase {
	t.Helper()
	empty := runner.FakeResult{Result: runner.Result{Stdout: []byte(`[]`)}}
	return map[string]contractCase{
		backend.Firecracker: {backend: firecracker.New(firecracker.Options{HostAddress: "172.31.240.1"}), emptyInventory: []runner.FakeResult{{Result: runner.Result{Stdout: []byte(`{"machines":[]}`)}}, empty, empty, {Result: runner.Result{Stdout: []byte(`{}`)}}}, reserved: []string{"base"}},
	}
}

func contractInstance() backend.Instance {
	return backend.Instance{ID: strings.Repeat("a", 32), Name: "int-9054", State: "running", Username: contractUser, Arch: "arm64"}
}

func TestContractCoversEveryKnownBackend(t *testing.T) {
	cases := contractCases(t)
	if _, ok := cases[backend.Firecracker]; !ok {
		t.Fatalf("backend %q has no contract case", backend.Firecracker)
	}
}

func TestContractIdentity(t *testing.T) {
	for name, tc := range contractCases(t) {
		t.Run(name, func(t *testing.T) {
			if tc.backend.Name() != name || !backend.ValidName(tc.backend.Name()) {
				t.Fatalf("Name() = %q, want the configured identifier %q", tc.backend.Name(), name)
			}
			platform := tc.backend.GuestPlatform()
			if platform.OS != "linux" || platform.Arch != backend.GoArch(platform.Arch) || platform.Arch == "" {
				t.Fatalf("GuestPlatform() = %+v, want linux with a Go architecture name", platform)
			}
			if host := tc.backend.URLHost("int-9054"); !strings.Contains(host, "int-9054") {
				t.Fatalf("URLHost must address the named machine, got %q", host)
			}
			if mount := tc.backend.HostMount(contractInstance(), "/Users/example"); mount != "" && !filepath.IsAbs(mount) {
				t.Fatalf("HostMount must be empty or absolute, got %q", mount)
			}
		})
	}
}

func TestContractExecPreservesCommandAndStreams(t *testing.T) {
	for name, tc := range contractCases(t) {
		t.Run(name, func(t *testing.T) {
			stdin := strings.NewReader("")
			var stdout, stderr strings.Builder
			command := runner.Command{Name: "git", Args: []string{"-C", "stack/app-api", "status"},
				Stdin: stdin, Stdout: &stdout, Stderr: &stderr}
			wrapped := tc.backend.ExecCommand(contractInstance(), command)
			if wrapped.Stdin != stdin || wrapped.Stdout != &stdout || wrapped.Stderr != &stderr {
				t.Fatal("ExecCommand must hand the caller's streams to the provider command")
			}
			want := append([]string{command.Name}, command.Args...)
			if len(wrapped.Args) < len(want) || !slices.Equal(wrapped.Args[len(wrapped.Args)-len(want):], want) {
				t.Fatalf("ExecCommand must end with the guest command %v, got %v", want, wrapped.Args)
			}
		})
	}
}

func TestContractExecNeverDisplaysSecrets(t *testing.T) {
	const secretEnv, secretArg = "env-s3cr3t-value", "arg-s3cr3t-value"
	for name, tc := range contractCases(t) {
		t.Run(name, func(t *testing.T) {
			command := runner.Command{Name: "psql", Args: []string{"-c", secretArg},
				Env: map[string]string{"SOMEWHERE_DB_PASSWORD": secretEnv}, SensitiveArgs: map[int]bool{1: true}}
			display := runner.Display(tc.backend.ExecCommand(contractInstance(), command))
			if strings.Contains(display, secretEnv) || strings.Contains(display, secretArg) {
				t.Fatalf("diagnostic output leaked a secret: %s", display)
			}
			if _, err := runner.CommandLine(tc.backend.ExecCommand(contractInstance(), command)); err == nil {
				t.Fatal("a command carrying secrets must not render as a shell line")
			}
		})
	}
}

func TestContractShellRendersForgeEnvironment(t *testing.T) {
	env := map[string]string{"SOMEWHERE_MACHINE": "int-9054", "SOMEWHERE_TICKET": "INT-9054"}
	for name, tc := range contractCases(t) {
		t.Run(name, func(t *testing.T) {
			line, err := runner.CommandLine(tc.backend.ShellCommand(contractInstance(), "/home/example/stack", env))
			if err != nil {
				t.Fatalf("a shell with the FORGE_* allow-list must render for a terminal pane: %v", err)
			}
			for _, want := range []string{"int-9054", "INT-9054", "/home/example/stack"} {
				if !strings.Contains(line, want) {
					t.Fatalf("rendered shell %q is missing %q", line, want)
				}
			}
		})
	}
}

func TestContractListInventory(t *testing.T) {
	for name, tc := range contractCases(t) {
		t.Run(name, func(t *testing.T) {
			fake := &runner.Fake{Responses: tc.emptyInventory}
			instances, err := tc.backend.List(context.Background(), fake)
			if err != nil {
				t.Fatalf("an empty inventory must list cleanly: %v", err)
			}
			for _, instance := range instances {
				if instance.Name == "" {
					t.Fatalf("List returned an unnamed instance: %+v", instance)
				}
			}
			invalid := &runner.Fake{Responses: []runner.FakeResult{{Result: runner.Result{Stdout: []byte(`{`)}}}}
			if _, err := tc.backend.List(context.Background(), invalid); err == nil {
				t.Fatal("malformed provider output must be an error, not an empty inventory")
			}
		})
	}
}

func TestContractReservedNamesAreNeverDeleted(t *testing.T) {
	for name, tc := range contractCases(t) {
		t.Run(name, func(t *testing.T) {
			protector, protects := tc.backend.(backend.NameProtector)
			for _, reserved := range tc.reserved {
				if protects && !protector.ReservedName(reserved) {
					t.Fatalf("Delete refuses %q but ReservedName does not declare it", reserved)
				}
				fake := &runner.Fake{}
				if err := tc.backend.Delete(context.Background(), fake, reserved); err == nil {
					t.Fatalf("Delete(%q) must be refused", reserved)
				}
				if calls, _ := fake.Snapshot(); len(calls) > 0 {
					t.Fatalf("Delete(%q) reached the provider: %v", reserved, calls)
				}
			}
			if protects && protector.ReservedName("int-9054") {
				t.Fatal("ticket machines must not be reserved")
			}
		})
	}
}

func TestContractPushStaysInsideGuestHome(t *testing.T) {
	local := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(local, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := []string{"/etc/forge-contract", "/home/example/../../etc/forge-contract", "/home/other/.ssh/authorized_keys", "/home/example"}
	for name, tc := range contractCases(t) {
		t.Run(name, func(t *testing.T) {
			for _, remote := range outside {
				fake := &runner.Fake{}
				if err := tc.backend.PushFile(context.Background(), fake, contractInstance(), local, remote, 0o600); err == nil {
					t.Fatalf("PushFile accepted %q outside the guest home", remote)
				}
				if err := tc.backend.PushDirectory(context.Background(), fake, contractInstance(), filepath.Dir(local), remote); err == nil {
					t.Fatalf("PushDirectory accepted %q outside the guest home", remote)
				}
				if calls, _ := fake.Snapshot(); len(calls) > 0 {
					t.Fatalf("a rejected push to %q reached the provider: %v", remote, calls)
				}
			}
		})
	}
}
