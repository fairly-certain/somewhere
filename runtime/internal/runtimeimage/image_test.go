package runtimeimage

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// This fixture has only a synthetic superblock, not a bootable filesystem.
// It protects the directory admission contract; the real producer separately
// runs e2fsck and extracts its embedded executables from an actual filesystem.
func TestVerifyArtifactDirectory(t *testing.T) {
	binaries := buildCommands(t)
	for _, name := range []string{"somewhere", "sw-machined"} {
		t.Run("bootstrap receiver "+name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			write(t, path, binaries[name])
			err := updater.VerifyBootstrapReceiver(path, "linux-amd64")
			if name == "sw-machined" && err != nil {
				t.Fatal(err)
			}
			if name == "somewhere" && (err == nil || !strings.Contains(err.Error(), "build-image --forge requires the Linux sw-machined binary")) {
				t.Fatalf("new image accepted the split interactive CLI: %v", err)
			}
		})
	}
	for _, scenario := range []struct {
		name string
		edit func(*testing.T, string, *Manifest)
		want string
	}{
		{name: "intact"},
		{name: "standalone runtime receiver", edit: func(t *testing.T, dir string, m *Manifest) {
			t.Helper()
			write(t, filepath.Join(dir, "somewhere"), binaries["sw-machined"])
			m.Files["somewhere"] = record("somewhere", binaries["sw-machined"])
			m.Inputs.Context["somewhere"] = m.Files["somewhere"].SHA256
		}},
		{name: "tampered bytes", edit: func(t *testing.T, dir string, _ *Manifest) {
			t.Helper()
			write(t, filepath.Join(dir, "packages.txt"), []byte("altered\n"))
		}, want: "SHA-256"},
		{name: "missing file", edit: func(t *testing.T, dir string, _ *Manifest) {
			t.Helper()
			if err := os.Remove(filepath.Join(dir, "packages.txt")); err != nil {
				t.Fatal(err)
			}
		}, want: "packages.txt"},
		{name: "symlink", edit: func(t *testing.T, dir string, _ *Manifest) {
			t.Helper()
			if err := os.Remove(filepath.Join(dir, "packages.txt")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("inspection.json", filepath.Join(dir, "packages.txt")); err != nil {
				t.Fatal(err)
			}
		}, want: "regular file"},
		{name: "path escape", edit: func(_ *testing.T, _ string, m *Manifest) {
			f := m.Files["packages"]
			f.Path = "../packages.txt"
			m.Files["packages"] = f
		}, want: "role packages"},
		{name: "incomplete artifact set", edit: func(_ *testing.T, _ string, m *Manifest) {
			delete(m.Files, "agent")
		}, want: "artifact set"},
		{name: "boot claim", edit: func(_ *testing.T, _ string, m *Manifest) {
			m.Validation.BootTested = true
		}, want: "cannot assert live boot"},
		{name: "wrong architecture", edit: func(_ *testing.T, _ string, m *Manifest) {
			m.Architecture = "arm64"
			m.Inputs.Architecture = "arm64"
		}, want: "somewhere:"},
		{name: "wrong binary role", edit: func(t *testing.T, dir string, m *Manifest) {
			t.Helper()
			write(t, filepath.Join(dir, "sw-guestd"), binaries["somewhere"])
			m.Files["agent"] = record("sw-guestd", binaries["somewhere"])
			m.Inputs.Context["sw-guestd"] = m.Files["agent"].SHA256
		}, want: "not the Forge guest control agent"},
		{name: "wrong root format", edit: func(t *testing.T, dir string, m *Manifest) {
			t.Helper()
			data, err := os.ReadFile(filepath.Join(dir, "rootfs.ext4"))
			if err != nil {
				t.Fatal(err)
			}
			data[1080] = 0
			write(t, filepath.Join(dir, "rootfs.ext4"), data)
			m.Files["rootfs"] = record("rootfs.ext4", data)
		}, want: "filesystem magic"},
		{name: "unfrozen input", edit: func(_ *testing.T, _ string, m *Manifest) {
			m.Inputs.Pins.UbuntuImage = "ubuntu:24.04"
		}, want: "not pinned"},
		{name: "input artifact disagreement", edit: func(_ *testing.T, _ string, m *Manifest) {
			m.Inputs.Context["sw-guestd"] = strings.Repeat("c", 64)
		}, want: "declared build inputs"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			dir, manifest := fixture(t, binaries)
			if scenario.edit != nil {
				scenario.edit(t, dir, &manifest)
			}
			data, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "image.json"), data)
			report, err := Verify(t.Context(), dir)
			if scenario.want != "" {
				if err == nil || !strings.Contains(err.Error(), scenario.want) {
					t.Fatalf("want %q, got %v", scenario.want, err)
				}
				if report.IntegrityVerified {
					t.Fatal("failed artifact reported verified")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !report.IntegrityVerified || report.BootTested || report.ManifestSHA256 != sum(data) || len(report.Files) != 5 {
				t.Fatalf("incorrect report: %+v", report)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := Verify(ctx, dir); err == nil {
				t.Fatal("verification ignored cancellation")
			}
		})
	}
}

func buildCommands(t *testing.T) map[string][]byte {
	t.Helper()
	directory := t.TempDir()
	const module = "github.com/fairly-certain/somewhere"
	write(t, filepath.Join(directory, "go.mod"), []byte("module "+module+"\n\ngo 1.26\n"))
	result := make(map[string][]byte)
	for _, packagePath := range []string{version.CommandPackage, version.MachinedCommandPackage} {
		relative := strings.TrimPrefix(packagePath, module+"/")
		path := filepath.Join(directory, filepath.FromSlash(relative))
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(path, "main.go"), []byte("package main\nfunc main() {}\n"))
		name := filepath.Base(path)
		binaryPath := filepath.Join(directory, name)
		command := exec.CommandContext(t.Context(), "go", "build", "-o", binaryPath, "./"+relative)
		command.Dir = directory
		command.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("build: %v: %s", err, output)
		}
		data, err := os.ReadFile(binaryPath)
		if err != nil {
			t.Fatal(err)
		}
		result[name] = data
	}
	result["sw-guestd"] = buildRustGuestAgentFixture(t, elf.EM_X86_64)
	return result
}

func buildRustGuestAgentFixture(t *testing.T, machine elf.Machine) []byte {
	t.Helper()
	shstrtab := []byte("\x00.shstrtab\x00" + version.GuestAgentIdentitySection + "\x00")
	idData := append([]byte(version.GuestAgentIdentity), 0)
	const headerSize, progSize, sectionSize = 64, 56, 64
	shstrOff := uint64(headerSize + progSize)
	idOff := shstrOff + uint64(len(shstrtab))
	shoff := idOff + uint64(len(idData))
	header := elf.Header64{
		Ident:     [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT), byte(elf.ELFOSABI_NONE)},
		Type:      uint16(elf.ET_DYN),
		Machine:   uint16(machine),
		Version:   uint32(elf.EV_CURRENT),
		Phoff:     headerSize,
		Shoff:     shoff,
		Ehsize:    headerSize,
		Phentsize: progSize,
		Phnum:     1,
		Shentsize: sectionSize,
		Shnum:     3,
		Shstrndx:  1,
	}
	prog := elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R), Align: 0x1000}
	sections := []elf.Section64{
		{},
		{Name: 1, Type: uint32(elf.SHT_STRTAB), Off: shstrOff, Size: uint64(len(shstrtab)), Addralign: 1},
		{Name: uint32(len("\x00.shstrtab\x00")), Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Off: idOff, Size: uint64(len(idData)), Addralign: 1},
	}
	var out bytes.Buffer
	for _, item := range []any{header, prog} {
		if err := binary.Write(&out, binary.LittleEndian, item); err != nil {
			t.Fatal(err)
		}
	}
	out.Write(shstrtab)
	out.Write(idData)
	for _, s := range sections {
		if err := binary.Write(&out, binary.LittleEndian, s); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
}

func fixture(t *testing.T, binaries map[string][]byte) (string, Manifest) {
	t.Helper()
	directory := t.TempDir()
	uuid := "aabbccdd-0011-2233-4455-667788990011"
	header := make([]byte, 2048)
	header[1080], header[1081] = 0x53, 0xef
	id, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	copy(header[1128:], id)
	receipt, err := json.Marshal(inspection{Schema: 1, Filesystem: "ext4", GuestUser: "developer", UID: 1000,
		AgentEmbedded: true, CLIEmbedded: true, SSHKeysAbsent: true, DatabaseClusterAbsent: true})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"rootfs.ext4": header, "somewhere": binaries["somewhere"], "sw-guestd": binaries["sw-guestd"],
		"packages.txt": []byte("package\n"), "inspection.json": receipt}
	manifest := Manifest{Schema: 1, Kind: "somewhere-bootstrap-image", OS: "ubuntu-24.04", Architecture: "amd64", GuestUser: "developer",
		GuestUID: 1000, GuestProtocol: 1, RootDevice: "/dev/vda", FilesystemUUID: uuid,
		Inputs: Inputs{Schema: 1, Architecture: "amd64", GuestUser: "developer", Context: map[string]string{"Containerfile": strings.Repeat("a", 64)},
			Pins: Pins{Schema: 1, UbuntuImage: "ubuntu:24.04@sha256:" + strings.Repeat("a", 64), APTSnapshot: "20261025T000000Z", SourceDateEpoch: 1792886400,
				BootstrapCA: Download{URL: "https://snapshot.ubuntu.com/ubuntu/20261025T000000Z/pool/ca.deb", SHA256: strings.Repeat("b", 64)}}},
		Files: make(map[string]File), Validation: Checks{FilesystemChecked: true, RepeatPackMatches: true}}
	for _, entry := range fileNames {
		write(t, filepath.Join(directory, entry.name), files[entry.name])
		manifest.Files[entry.role] = record(entry.name, files[entry.name])
	}
	manifest.Inputs.Context["somewhere"] = manifest.Files["somewhere"].SHA256
	manifest.Inputs.Context["sw-guestd"] = manifest.Files["agent"].SHA256
	manifest.Inputs.Context["bootstrap-ca.deb"] = manifest.Inputs.Pins.BootstrapCA.SHA256
	return directory, manifest
}

func record(name string, data []byte) File {
	return File{Path: name, SHA256: sum(data), Bytes: int64(len(data))}
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
