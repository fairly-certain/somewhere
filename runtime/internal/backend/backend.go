// Package backend abstracts the virtual-machine provider that hosts managed
// development machines. Backends execute through the runner they are handed, so the machine
// service keeps one external-process boundary and tests keep one fake.
package backend

import (
	"context"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Platform identifies the operating system and architecture of a guest.
type Platform struct {
	OS   string `json:"os" yaml:"os"`
	Arch string `json:"arch" yaml:"arch"`
}

// String returns the release-asset form, for example linux-arm64.
func (p Platform) String() string { return p.OS + "-" + p.Arch }

// Instance is one provider-managed machine as the provider reports it.
type Instance struct {
	Resources   *MachineResources
	CloneSource *CloneSource
	ID          string
	Name        string
	State       string // lowercase provider-neutral state: running, stopped, snapshot
	Distro      string
	Version     string
	Arch        string // Go architecture name: arm64, amd64
	Username    string // guest login user; empty when the provider does not report one
	Address     string // IPv4 address when the provider reports one
	Title       string // provider-stored ticket title when available
}

// Backend drives one provider. Lifecycle methods execute through r; ExecCommand
// only shapes a command so callers can stream or process-replace it themselves.
type Backend interface {
	// Name is the stable identifier used in configuration and output.
	Name() string
	// GuestPlatform is the platform every guest of this backend runs.
	GuestPlatform() Platform
	// List returns every instance, including any synthetic clone source.
	List(ctx context.Context, r runner.Runner) ([]Instance, error)
	// Create makes a fresh guest from the provider's base image.
	Create(ctx context.Context, r runner.Runner, name string) error
	// Start boots the instance and returns once commands can run in it.
	Start(ctx context.Context, r runner.Runner, name string) error
	Stop(ctx context.Context, r runner.Runner, name string) error
	Delete(ctx context.Context, r runner.Runner, name string) error
	// ExecCommand wraps command so it runs inside the instance as the guest
	// user. Stdin, Stdout, Stderr, and Dir of command are preserved.
	ExecCommand(instance Instance, command runner.Command) runner.Command
	// ShellCommand opens an interactive login shell inside the instance at the
	// guest path dir; an empty dir means the guest home directory. It is meant
	// to be rendered as a command line and typed into a terminal. Entries in env
	// are set inside the guest shell; providers do not forward the host
	// environment on their own. Callers pass an explicit allow-list and never
	// the pane environment, so no HERDR_* variable reaches a guest where the
	// Herdr socket is unreachable.
	ShellCommand(instance Instance, dir string, env map[string]string) runner.Command
	// PushFile copies one host file into the guest at remote with mode, owned by the guest user.
	PushFile(ctx context.Context, r runner.Runner, instance Instance, local, remote string, mode os.FileMode) error
	// PushDirectory copies a host directory tree into the guest at remote, owned by the guest user.
	PushDirectory(ctx context.Context, r runner.Runner, instance Instance, local, remote string) error
	// HostMount is the host path of the guest's stack directory, or "" when the
	// provider does not mount guests on the host.
	HostMount(instance Instance, homeDir string) string
	// URLHost is the host part of a URL that reaches instance ports from the host.
	URLHost(name string) string
	// HostAlias is the address a guest uses to reach services on the host.
	HostAlias() string
}

// Cloner is an optional capability. Image-based providers must not pretend
// that creating a fresh instance is equivalent to cloning a populated guest.
type Cloner interface {
	Clone(ctx context.Context, r runner.Runner, source, name string) error
}

// Puller is an optional capability for backends that support symmetric atomic
// file and directory downloads from a running guest.
type Puller interface {
	PullFile(ctx context.Context, r runner.Runner, instance Instance, remote, local string) error
	PullDirectory(ctx context.Context, r runner.Runner, instance Instance, remote, local string) error
}

// NameProtector marks provider-owned machines that Forge must never destroy,
// even with --force (for example a persistent source with private data).
type NameProtector interface {
	ReservedName(name string) bool
}

// Origin identifies what an existing machine actually copied, independently
// of the host's currently configured image or currently published template.
type Origin struct {
	Image   string
	Seed    string
	Version string
}

type OriginReporter interface {
	Origin(name string) (Origin, error)
}

// DirectGuestExec marks runtimes whose command transport preserves an argument
// vector but not the quoted shell -c wrapper used for other providers. Forge
// invokes the requested executable directly and supplies a guest PATH.
type DirectGuestExec interface {
	DirectGuestExec() bool
}

// WebAddressing lets a provider expose stable host-side links whose ports may
// differ from guest service ports (for example a shared hostname router).
type WebAddressing interface {
	ServiceURL(name, service string) string
}

// SSHAddressing separates a remote-editor alias from a provider's web host.
type SSHAddressing interface {
	SSHHost(name string) string
}

// GuestServiceUnits maps Forge's small service vocabulary onto a provider's
// guest supervisor. Providers without this capability keep their existing
// stack controls and need not emulate systemd.
type GuestServiceUnits interface {
	ServiceUnit(component string) (string, bool)
}

// HostCheck is one host-preparation or subsystem readiness check reported by forge doctor.
type HostCheck struct {
	Subject string `json:"subject,omitempty" yaml:"subject,omitempty"`
	Name    string `json:"name" yaml:"name"`
	Level   string `json:"level" yaml:"level"` // ok | warn | fail | unknown
	Message string `json:"message" yaml:"message"`
	Fix     string `json:"fix,omitempty" yaml:"fix,omitempty"`
	// BlocksInventory prevents a later inventory read after a failed session or
	// incompatible protocol. Partial diagnostics still reach the caller.
	BlocksInventory bool `json:"-" yaml:"-"`
}

// Known backend names.
const (
	Firecracker = "firecracker"
	Apple       = "apple"
)

// Names lists the backend identifiers accepted in configuration.
func Names() []string { return []string{Apple, Firecracker} }

// ValidName reports whether name is empty (automatic) or a known backend.
func ValidName(name string) bool {
	switch strings.TrimSpace(name) {
	case "", Apple, Firecracker:
		return true
	}
	return false
}

// DefaultName chooses the native runtime for Linux and macOS hosts.
func DefaultName(goos string, _ func(string) (string, error)) string {
	if goos == "darwin" {
		return Apple
	}
	if goos == "linux" {
		return Firecracker
	}
	return ""
}

// Unsupported is returned for a known backend that this build cannot drive.
func Unsupported(name string) error {
	return clierror.New("SW_BACKEND_UNSUPPORTED", fmt.Sprintf("backend %q is not implemented in this Forge build", name))
}

// Invalid is returned for an unknown backend name.
func Invalid(name string) error {
	return clierror.New("SW_BACKEND_INVALID", fmt.Sprintf("unknown backend %q", name)).
		WithHint("Valid backends: " + strings.Join(Names(), ", "))
}

// Reserved is returned when a lifecycle operation targets a name the backend protects.
func Reserved(name string) error {
	return clierror.New("SW_MACHINE_NAME_RESERVED", fmt.Sprintf("%q is reserved by the machine backend and cannot be created, started, or destroyed", name))
}

// GoArch maps provider architecture strings onto Go names.
func GoArch(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	}
	return strings.ToLower(strings.TrimSpace(value))
}

// ValidateGuestPath confines a push target to the guest user's home directory.
// The path must be absolute and already clean, so ".." can never step outside
// the home either inside the guest or on a host mount that maps it.
func ValidateGuestPath(instance Instance, remote string) error {
	home := path.Join("/home", instance.Username)
	if instance.Username == "" || remote != path.Clean(remote) || !strings.HasPrefix(remote, home+"/") {
		return fmt.Errorf("push target %q must be a clean path inside %s", remote, home)
	}
	return nil
}
