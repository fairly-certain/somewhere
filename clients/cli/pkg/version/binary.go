package version

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"runtime/debug"
	"time"
)

// CommandPackage is the exact Go command path embedded in Somewhere release binaries.
const CommandPackage = "github.com/fairly-certain/somewhere/clients/cli/cmd/somewhere"

// SwCommandPackage is the Go command path embedded in the short `sw` CLI shim binary.
const SwCommandPackage = "github.com/fairly-certain/somewhere/clients/cli/cmd/sw"

// MachinedCommandPackage is the Go command path embedded in standalone host runtime binaries.
const MachinedCommandPackage = "github.com/fairly-certain/somewhere/runtime/cmd/sw-machined"

// GuestAgentIdentitySection is the allocated read-only ELF section embedded in
// the Rust sw-guestd binary for offline release and image verification.
const GuestAgentIdentitySection = ".sw.guestd"

// GuestAgentIdentity is the expected payload of GuestAgentIdentitySection
// (excluding trailing NUL padding).
const GuestAgentIdentity = "somewhere:sw-guestd:protocol=1"

// VerifyMachinedCommandFile checks that path is a Somewhere host runtime binary (or, for
// bootstrap image verification, the Somewhere CLI binary).
func VerifyMachinedCommandFile(path string) error {
	return verifyMachinedCommandFile(path, true)
}

// VerifyStandaloneMachinedCommandFile requires the separate sw-machined command.
func VerifyStandaloneMachinedCommandFile(path string) error {
	return verifyMachinedCommandFile(path, false)
}

func verifyMachinedCommandFile(path string, allowCLI bool) error {
	identity, err := buildinfo.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read Go build identity: %w", err)
	}
	if identity.Path == MachinedCommandPackage ||
		allowCLI && (identity.Path == CommandPackage || identity.Path == SwCommandPackage) {
		return nil
	}
	return fmt.Errorf("unexpected Go runtime command path %q", identity.Path)
}

// VerifyGuestCommandFile checks that path is a Somewhere CLI binary.
func VerifyGuestCommandFile(path string) error {
	identity, err := buildinfo.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read Go build identity: %w", err)
	}
	switch identity.Path {
	case CommandPackage, SwCommandPackage:
		return nil
	default:
		return fmt.Errorf("unexpected Go guest command path %q", identity.Path)
	}
}

// VerifyGuestAgentFile checks that path is a static Linux ELF64 Rust sw-guestd
// binary for amd64 or arm64 carrying the Forge guest control agent identity
// section, without accepting Go binaries (such as the Forge CLI), dynamically
// linked executables, or unrelated programs with the same filename.
func VerifyGuestAgentFile(path string) error {
	binary, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("cannot read ELF guest agent binary: %w", err)
	}
	defer func() { _ = binary.Close() }()

	if binary.Class != elf.ELFCLASS64 || binary.Data != elf.ELFDATA2LSB {
		return fmt.Errorf("guest agent must be a 64-bit little-endian ELF binary (got class=%v data=%v)", binary.Class, binary.Data)
	}
	if binary.Machine != elf.EM_X86_64 && binary.Machine != elf.EM_AARCH64 {
		return fmt.Errorf("unsupported guest agent ELF architecture %v", binary.Machine)
	}
	if binary.Type != elf.ET_EXEC && binary.Type != elf.ET_DYN {
		return fmt.Errorf("guest agent must be an ELF executable (got type=%v)", binary.Type)
	}

	hasLoad := false
	for _, prog := range binary.Progs {
		switch prog.Type {
		case elf.PT_LOAD:
			hasLoad = true
		case elf.PT_INTERP:
			return errors.New("guest agent must be statically linked (found PT_INTERP)")
		default:
		}
	}
	if !hasLoad {
		return errors.New("guest agent ELF binary has no loadable segment")
	}
	if libs, err := binary.ImportedLibraries(); err == nil && len(libs) > 0 {
		return fmt.Errorf("guest agent must be statically linked (found shared libraries %v)", libs)
	}
	if binary.Section(".go.buildinfo") != nil || binary.Section(".gopclntab") != nil {
		return errors.New("unexpected Go binary; expected Rust sw-guestd")
	}

	section := binary.Section(GuestAgentIdentitySection)
	if section == nil {
		return fmt.Errorf("missing %s identity section", GuestAgentIdentitySection)
	}
	if section.Flags&elf.SHF_ALLOC == 0 || section.Flags&(elf.SHF_WRITE|elf.SHF_EXECINSTR) != 0 {
		return fmt.Errorf("%s identity section must be read-only allocated data (flags=%v)", GuestAgentIdentitySection, section.Flags)
	}
	if section.Size == 0 || section.Size > 4096 {
		return fmt.Errorf("%s identity section has invalid size %d", GuestAgentIdentitySection, section.Size)
	}
	data, err := section.Data()
	if err != nil {
		return fmt.Errorf("cannot read %s identity section: %w", GuestAgentIdentitySection, err)
	}
	if !bytes.Equal(bytes.TrimRight(data, "\x00"), []byte(GuestAgentIdentity)) {
		return fmt.Errorf("unexpected guest agent identity %q", string(bytes.TrimRight(data, "\x00")))
	}
	return nil
}

// VerifyCommandFile rejects binaries that were not built from Forge's command package.
// It provides a static identity check for companion binaries that the host cannot run.
func VerifyCommandFile(path string) error {
	identity, err := buildinfo.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read Go build identity: %w", err)
	}
	return verifyCommandPath(identity.Path)
}

func verifyCommandPath(path string) error {
	switch path {
	case CommandPackage, SwCommandPackage:
		return nil
	default:
		return fmt.Errorf("unexpected Go command path %q", path)
	}
}

// FileRevision returns the Git commit a Go binary records it was built from,
// or "" when the build recorded none (outside a checkout, or -buildvcs=false).
// It reads the binary without running it, so it works for other platforms.
func FileRevision(path string) (string, error) {
	identity, err := buildinfo.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("cannot read Go build identity: %w", err)
	}
	for _, setting := range identity.Settings {
		if setting.Key == "vcs.revision" {
			return setting.Value, nil
		}
	}
	return "", nil
}

// Build is where a Forge binary came from: the Git commit Go recorded, that commit's
// time, and whether the checkout had uncommitted changes. Go records these even with
// -trimpath, which drops the linker flags that carry Version.
type Build struct {
	Version  string
	Commit   string
	Date     time.Time
	Modified bool
}

// CurrentBuild is this binary's own build.
func CurrentBuild() Build {
	b := Build{Version: Version}
	if info, ok := debug.ReadBuildInfo(); ok {
		b.read(info.Settings)
	}
	return b
}

// FileBuild reads a Go binary's build without running it, so it works for a Linux
// binary on a Mac. Version is unknown from outside and left empty.
func FileBuild(path string) (Build, error) {
	identity, err := buildinfo.ReadFile(path)
	if err != nil {
		return Build{}, fmt.Errorf("cannot read Go build identity: %w", err)
	}
	var b Build
	b.read(identity.Settings)
	if b.Commit == "" {
		return Build{}, errors.New("the binary records no Git commit; build it in a checkout")
	}
	return b, nil
}

func (b *Build) read(settings []debug.BuildSetting) {
	for _, setting := range settings {
		switch setting.Key {
		case "vcs.revision":
			b.Commit = setting.Value
		case "vcs.time":
			b.Date, _ = time.Parse(time.RFC3339, setting.Value)
		case "vcs.modified":
			b.Modified = setting.Value == "true"
		}
	}
}

// NewerThan reports whether b should replace running. An unknown running build is
// replaced. The same clean commit is not. A build with uncommitted changes replaces a
// clean one at its commit. Otherwise the later commit wins, and without commit times
// nothing is replaced, so an upgrade never becomes a guess.
func (b Build) NewerThan(running *Build) bool {
	switch {
	case running == nil:
		return true
	case b.Commit == running.Commit:
		return b.Modified && !running.Modified
	case b.Date.IsZero() || running.Date.IsZero():
		return false
	}
	return b.Date.After(running.Date)
}
