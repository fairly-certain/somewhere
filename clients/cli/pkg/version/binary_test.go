package version

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileRevisionReadsGoBinariesOnly(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FileRevision(self); err != nil {
		t.Fatalf("a Go binary must be readable: %v", err)
	}
	script := filepath.Join(t.TempDir(), "forge")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := FileRevision(script); err == nil {
		t.Fatal("a non-Go file has no build commit")
	}
}

func TestFileBuildReadsTheCommitOfALinuxBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	out := filepath.Join(t.TempDir(), "stamped")
	build := exec.Command("go", "build", "-trimpath", "-o", out, "./testdata/stamped")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	got, err := FileBuild(out)
	if err != nil {
		t.Skipf("this checkout records no VCS stamp: %v", err)
	}
	if len(got.Commit) != 40 || got.Date.IsZero() {
		t.Fatalf("FileBuild = %+v", got)
	}
	if self := CurrentBuild(); self.Version != Version {
		t.Fatalf("CurrentBuild = %+v", self)
	}
}

func TestNewerThan(t *testing.T) {
	at := func(commit string, hour int, modified bool) Build {
		return Build{Commit: commit, Date: time.Date(2026, 10, 31, hour, 0, 0, 0, time.UTC), Modified: modified}
	}
	running := at("aaa", 10, false)
	for _, c := range []struct {
		name    string
		offered Build
		running *Build
		want    bool
	}{
		{"later commit", at("bbb", 11, false), &running, true},
		{"earlier commit", at("bbb", 9, false), &running, false},
		{"same clean commit", at("aaa", 10, false), &running, false},
		{"uncommitted changes on the running commit", at("aaa", 10, true), &running, true},
		{"unknown running daemon", at("bbb", 9, false), nil, true},
		{"no commit time", Build{Commit: "bbb"}, &running, false},
	} {
		if got := c.offered.NewerThan(c.running); got != c.want {
			t.Errorf("%s: NewerThan = %v", c.name, got)
		}
	}
}

type elfFixtureSpec struct {
	class        elf.Class
	data         elf.Data
	elfType      elf.Type
	machine      elf.Machine
	omitLoad     bool
	addInterp    bool
	addGoSection bool
	omitIdentity bool
	identityData []byte
	sectionFlags elf.SectionFlag
}

func buildELF64Fixture(t *testing.T, spec elfFixtureSpec) []byte {
	t.Helper()
	if spec.class == 0 {
		spec.class = elf.ELFCLASS64
	}
	if spec.data == 0 {
		spec.data = elf.ELFDATA2LSB
	}
	if spec.elfType == 0 {
		spec.elfType = elf.ET_DYN
	}
	if spec.machine == 0 {
		spec.machine = elf.EM_X86_64
	}
	if spec.identityData == nil {
		spec.identityData = append([]byte(GuestAgentIdentity), 0)
	}
	if spec.sectionFlags == 0 {
		spec.sectionFlags = elf.SHF_ALLOC
	}

	var order binary.ByteOrder = binary.LittleEndian
	if spec.data == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}

	var progs []elf.Prog64
	if !spec.omitLoad {
		progs = append(progs, elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R), Align: 0x1000})
	}
	if spec.addInterp {
		progs = append(progs, elf.Prog64{Type: uint32(elf.PT_INTERP), Flags: uint32(elf.PF_R), Align: 1})
	}

	var shstrtab bytes.Buffer
	shstrtab.WriteByte(0)
	addName := func(name string) uint32 {
		off := uint32(shstrtab.Len())
		shstrtab.WriteString(name)
		shstrtab.WriteByte(0)
		return off
	}
	shstrName := addName(".shstrtab")
	var idName, goName uint32
	if !spec.omitIdentity {
		idName = addName(GuestAgentIdentitySection)
	}
	if spec.addGoSection {
		goName = addName(".go.buildinfo")
	}

	const headerSize = 64
	const progSize = 56
	const sectionSize = 64

	phoff := uint64(headerSize)
	dataStart := headerSize + len(progs)*progSize
	shstrOff := uint64(dataStart)
	shstrBytes := shstrtab.Bytes()
	idOff := shstrOff + uint64(len(shstrBytes))
	var goOff uint64
	bodyLen := len(shstrBytes)
	if !spec.omitIdentity {
		bodyLen += len(spec.identityData)
	}
	goData := []byte("go")
	if spec.addGoSection {
		goOff = shstrOff + uint64(bodyLen)
		bodyLen += len(goData)
	}
	shoff := uint64(dataStart + bodyLen)

	sections := []elf.Section64{
		{},
		{Name: shstrName, Type: uint32(elf.SHT_STRTAB), Off: shstrOff, Size: uint64(len(shstrBytes)), Addralign: 1},
	}
	if !spec.omitIdentity {
		sections = append(sections, elf.Section64{
			Name: idName, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(spec.sectionFlags),
			Off: idOff, Size: uint64(len(spec.identityData)), Addralign: 1,
		})
	}
	if spec.addGoSection {
		sections = append(sections, elf.Section64{
			Name: goName, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC),
			Off: goOff, Size: uint64(len(goData)), Addralign: 1,
		})
	}

	header := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{
			0x7f, 'E', 'L', 'F', byte(spec.class), byte(spec.data), byte(elf.EV_CURRENT), byte(elf.ELFOSABI_NONE),
		},
		Type:      uint16(spec.elfType),
		Machine:   uint16(spec.machine),
		Version:   uint32(elf.EV_CURRENT),
		Phoff:     phoff,
		Shoff:     shoff,
		Ehsize:    headerSize,
		Phentsize: progSize,
		Phnum:     uint16(len(progs)),
		Shentsize: sectionSize,
		Shnum:     uint16(len(sections)),
		Shstrndx:  1,
	}

	var out bytes.Buffer
	mustWrite := func(v any) {
		if err := binary.Write(&out, order, v); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(header)
	for _, p := range progs {
		mustWrite(p)
	}
	out.Write(shstrBytes)
	if !spec.omitIdentity {
		out.Write(spec.identityData)
	}
	if spec.addGoSection {
		out.Write(goData)
	}
	for _, s := range sections {
		mustWrite(s)
	}
	return out.Bytes()
}

func TestVerifyGuestAgentFileValidatesRustStaticELF(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}

	for _, tc := range []struct {
		name string
		spec elfFixtureSpec
		want string
	}{
		{name: "valid amd64 PIE", spec: elfFixtureSpec{machine: elf.EM_X86_64, elfType: elf.ET_DYN}},
		{name: "valid arm64 EXEC", spec: elfFixtureSpec{machine: elf.EM_AARCH64, elfType: elf.ET_EXEC}},
		{name: "unsupported architecture", spec: elfFixtureSpec{machine: elf.EM_RISCV}, want: "unsupported guest agent ELF architecture"},
		{name: "big endian", spec: elfFixtureSpec{data: elf.ELFDATA2MSB}, want: "64-bit little-endian ELF"},
		{name: "relocatable object", spec: elfFixtureSpec{elfType: elf.ET_REL}, want: "ELF executable"},
		{name: "no load segment", spec: elfFixtureSpec{omitLoad: true}, want: "no loadable segment"},
		{name: "dynamic interpreter", spec: elfFixtureSpec{addInterp: true}, want: "PT_INTERP"},
		{name: "go binary with marker", spec: elfFixtureSpec{addGoSection: true}, want: "unexpected Go binary"},
		{name: "missing identity section", spec: elfFixtureSpec{omitIdentity: true}, want: "missing .sw.guestd identity section"},
		{name: "wrong identity value", spec: elfFixtureSpec{identityData: []byte("other-app:forged:protocol=1\x00")}, want: "unexpected guest agent identity"},
		{name: "writable identity section", spec: elfFixtureSpec{sectionFlags: elf.SHF_ALLOC | elf.SHF_WRITE}, want: "read-only allocated data"},
		{name: "executable identity section", spec: elfFixtureSpec{sectionFlags: elf.SHF_ALLOC | elf.SHF_EXECINSTR}, want: "read-only allocated data"},
		{name: "non-allocated identity section", spec: elfFixtureSpec{sectionFlags: elf.SHF_STRINGS}, want: "read-only allocated data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writeFile(strings.ReplaceAll(tc.name, " ", "_"), buildELF64Fixture(t, tc.spec))
			err := VerifyGuestAgentFile(path)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("valid guest agent rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %v, want substring %q", err, tc.want)
			}
		})
	}

	t.Run("non-ELF file", func(t *testing.T) {
		t.Parallel()
		path := writeFile("script", []byte("#!/bin/sh\necho hi\n"))
		if err := VerifyGuestAgentFile(path); err == nil || !strings.Contains(err.Error(), "cannot read ELF") {
			t.Fatalf("non-ELF accepted: %v", err)
		}
	})

	t.Run("Go test binary rejected", func(t *testing.T) {
		t.Parallel()
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyGuestAgentFile(self); err == nil {
			t.Fatal("Go binary was accepted as Rust sw-guestd")
		}
	})
}

func TestVerifyGuestAgentFileAcceptsBuiltRustBinary(t *testing.T) {
	t.Parallel()
	binaryPath := os.Getenv("SOMEWHERE_GUESTD_BINARY")
	if binaryPath == "" {
		t.Skip("SOMEWHERE_GUESTD_BINARY is not set")
	}
	if err := VerifyGuestAgentFile(binaryPath); err != nil {
		t.Fatalf("built Rust sw-guestd rejected: %v", err)
	}
	if err := VerifyCommandFile(binaryPath); err == nil {
		t.Fatal("Rust sw-guestd was accepted as the Go CLI")
	}
}
