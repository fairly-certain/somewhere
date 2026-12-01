// Package firecracker drives the local checked Forge runtime through the same
// host executable and runner used by the normal machine command boundary.
package firecracker

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

const Base = "base"

type Options struct {
	ImportedBaseGenerations []string
	ImportedMachineIDs      []string
	Binary                  string
	Socket                  string
	Arch                    string
	HostAddress             string
	CPUs                    int
	MemoryMiB               int
	Artifacts               machined.ArtifactSelection
}

type Backend struct{ options Options }

func defaultRuntimeBinary() string {
	if self, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(self), "sw-machined")
		if info, statErr := os.Stat(sibling); statErr == nil && !info.IsDir() {
			return sibling
		}
		if found, lookErr := exec.LookPath("sw-machined"); lookErr == nil {
			return found
		}
		return self
	}
	if found, lookErr := exec.LookPath("sw-machined"); lookErr == nil {
		return found
	}
	return ""
}

func New(q Options) Backend {
	if q.Binary == "" {
		q.Binary = defaultRuntimeBinary()
	}
	q.Socket = cmp.Or(q.Socket, machined.DefaultSocket)
	q.Arch = cmp.Or(q.Arch, runtime.GOARCH)
	q.Artifacts.Architecture = q.Arch
	q.CPUs = cmp.Or(q.CPUs, 8)
	q.MemoryMiB = cmp.Or(q.MemoryMiB, 12288)
	return Backend{options: q}
}
func (Backend) Name() string { return backend.Firecracker }

// RuntimeSocket is the endpoint frozen into unattended host policies.
func (b Backend) RuntimeSocket() string { return b.options.Socket }
func (b Backend) GuestPlatform() backend.Platform {
	return backend.Platform{OS: "linux", Arch: b.options.Arch}
}
func (Backend) DefaultSource() string                     { return Base }
func (Backend) ReservedName(name string) bool             { return name == Base }
func (Backend) HostMount(backend.Instance, string) string { return "" }
func (Backend) URLHost(name string) string                { return name + ".sw.localhost" }
func (b Backend) HostAlias() string                       { return b.options.HostAddress }
func (Backend) DirectGuestExec() bool                     { return true }

func (b Backend) command(operation string, args ...string) runner.Command {
	command := []string{"host", "runtime", operation, "--socket", b.options.Socket, "--output", "json"}
	return runner.Command{Name: b.options.Binary, Args: append(command, args...)}
}
func (b Backend) read(ctx context.Context, r runner.Runner, operation string, result any, args ...string) error {
	response, err := r.Run(ctx, b.command(operation, args...))
	if err != nil {
		// A refusal with a step or detail keeps its type, so callers can print
		// them apart. Other refusals keep their historical text unchanged.
		if refusal, ok := machined.ParseRuntimeError(string(response.Stderr)); ok && (refusal.Step != "" || refusal.Detail != "") {
			return fmt.Errorf("firecracker %s: %w", operation, refusal)
		}
		return fmt.Errorf("firecracker %s: %w: %s", operation, err, strings.TrimSpace(string(response.Stderr)))
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(response.Stdout, result); err != nil {
		return fmt.Errorf("firecracker %s response: %w", operation, err)
	}
	return nil
}
func operationID(parts ...string) string {
	hash := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(hash[:16])
}
func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
func validateTarget(instance backend.Instance) error {
	if instance.Name == Base {
		return backend.Reserved(instance.Name)
	}
	if !validID(instance.ID) || instance.Username == "" {
		return errors.New("firecracker target requires its checked application machine identity")
	}
	return nil
}
func (b Backend) resolve(ctx context.Context, r runner.Runner, name string) (applicationTarget, error) {
	if name == Base {
		return applicationTarget{}, backend.Reserved(name)
	}
	inventory, err := b.inventory(ctx, r)
	if err != nil {
		return applicationTarget{}, err
	}
	target, found := inventory.Targets[name]
	if !found {
		return applicationTarget{}, fmt.Errorf("firecracker application machine %q is unavailable", name)
	}
	if err := validateTarget(target.Instance); err != nil {
		return applicationTarget{}, err
	}
	return target, nil
}

func (b Backend) readyNetwork(ctx context.Context, r runner.Runner) error {
	var topology machined.NetworkInventory
	if err := b.read(ctx, r, "network", &topology, "status"); err != nil {
		return err
	}
	if topology.Topology == nil || topology.Topology.Stage != "topology-ready" || topology.Topology.Gateway != b.options.HostAddress {
		return errors.New("configure firecracker.host_address to match the ready runtime-owned gateway")
	}
	return nil
}
