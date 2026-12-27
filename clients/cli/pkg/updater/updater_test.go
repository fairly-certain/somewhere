package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"golang.org/x/crypto/ssh"
)

type fixtureManifestSource struct {
	version       string
	buildVersion  string
	corrupt       bool
	corruptBinary bool
	missingSig    bool
	missingMan    bool
	signer        testSigner
	includeAll    bool
}

type countingSource struct{ resolves int }

func (s *countingSource) Resolve(context.Context, string) (Release, error) {
	s.resolves++
	return Release{Version: "v1.0.0"}, nil
}

func (*countingSource) Download(context.Context, Release, string) error { return nil }

func (s fixtureManifestSource) Resolve(context.Context, string) (Release, error) {
	return Release{Version: s.version}, nil
}

func (s fixtureManifestSource) Download(_ context.Context, _ Release, directory string) error {
	if s.missingMan {
		return nil
	}
	plats := make(map[string]PlatformRelease, len(platforms))
	for _, platform := range platforms {
		comps := make(map[string]ComponentRelease)
		specs := []ComponentSpec{{Name: "somewhere", IsGo: true}}
		if s.includeAll {
			specs = HostComponents(platform)
		}
		for _, spec := range specs {
			name := componentArchiveName(spec.Name, platform)
			path := filepath.Join(directory, name)
			payload := []byte(platform + ":" + spec.Name)
			if spec.Name == "sw-kind-docker" {
				dockerDigest := "sha256:" + sha256BytesHex([]byte(`{"bundle":"sw-kind-docker"}`))
				payload = []byte("#!/bin/sh\nset -eu\nif [ \"$#\" -ge 2 ] && [ \"$1\" = manifest ]; then\n  printf '%s\\n' '{\"bundle\":\"sw-kind-docker\"}' >\"$2/manifest.json\"\n  printf '%s\\n' '{}' >\"$2/schemas.json\"\n  exit 0\nfi\nIFS= read -r _req\nprintf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocol\":1,\"bundle\":\"" + dockerDigest + "\",\"capabilities\":[]}}'\n")
			}
			if err := writeComponentArchive(path, spec.Name, payload); err != nil {
				return err
			}
			archDigest, _, err := fileSHA256AndSize(path)
			if err != nil {
				return err
			}
			if s.corrupt && platform == "linux-arm64" && spec.Name == "somewhere" {
				archDigest = strings.Repeat("0", sha256.Size*2)
			}
			binDigest := sha256BytesHex(payload)
			if s.corruptBinary && platform == "linux-arm64" && spec.Name == "somewhere" {
				binDigest = strings.Repeat("1", sha256.Size*2)
			}
			comps[spec.Name] = ComponentRelease{
				Archive:       name,
				ArchiveSHA256: archDigest,
				Binary:        spec.Name,
				BinarySHA256:  binDigest,
				Size:          int64(len(payload)),
				Privileged:    spec.Privileged,
			}
		}
		plats[platform] = PlatformRelease{Components: comps}
	}

	channel := version.ChannelOf(s.version)
	if channel == "" || channel == ChannelLocal {
		channel = ChannelStable
	}
	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       s.version,
		BuildVersion:  s.buildVersion,
		Channel:       channel,
		Commit:        "8d1ce5452",
		BuildDate:     "2026-11-25T21:00:00Z",
		Protocols:     DefaultProtocols(),
		Platforms:     plats,
	}
	canonical, err := EncodeReleaseManifest(manifest)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(directory, ManifestFilename), canonical, 0o600); err != nil {
		return err
	}
	if !s.missingSig {
		sig := signBytesForFixture(s.signer.priv, s.signer.pub, canonical)
		if err := os.WriteFile(filepath.Join(directory, ManifestSignatureFilename), sig, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func signBytesForFixture(priv ed25519.PrivateKey, pub ssh.PublicKey, canonical []byte) []byte {
	sum := sha256.Sum256(canonical)
	payload := struct {
		Namespace string
		Reserved  []byte
		HashAlg   string
		Hash      []byte
	}{
		Namespace: ReleaseNamespace,
		HashAlg:   "sha256",
		Hash:      sum[:],
	}
	signedData := append([]byte(sshSigMagic), ssh.Marshal(payload)...)
	signer, _ := ssh.NewSignerFromKey(priv)
	sig, _ := signer.Sign(rand.Reader, signedData)
	var buf bytes.Buffer
	buf.WriteString(sshSigMagic)
	_ = binary.Write(&buf, binary.BigEndian, sshSigVersion)
	writeSSHBytes(&buf, pub.Marshal())
	writeSSHBytes(&buf, []byte(ReleaseNamespace))
	writeSSHBytes(&buf, nil)
	writeSSHBytes(&buf, []byte("sha256"))
	writeSSHBytes(&buf, ssh.Marshal(sig))
	return pem.EncodeToMemory(&pem.Block{Type: sshSigPEMType, Bytes: buf.Bytes()})
}

func fixtureTestSigner() (testSigner, *TrustRootsConfig) {
	pubRaw, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pubRaw)
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	ts := testSigner{
		priv:          priv,
		pub:           sshPub,
		pubLine:       pubLine,
		principal:     "release@example.com",
		allowedSigner: `release@example.com namespaces="sw-release" ` + pubLine,
	}
	roots := &TrustRootsConfig{
		SchemaVersion: 1,
		Namespace:     ReleaseNamespace,
		Signers: []TrustRootSigner{{
			KeyID:         "fixture-1",
			Principal:     ts.principal,
			Status:        "active",
			ValidFrom:     "2026-01-01T00:00:00Z",
			ValidUntil:    "2028-01-01T00:00:00Z",
			AllowedSigner: ts.allowedSigner,
		}},
	}
	return ts, roots
}

func TestInstallAndRollbackAreAtomic(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager, signer := fixtureManagerWithSigner(home, "v1.0.0")
	first, err := manager.Install(context.Background(), "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	wantActive := filepath.Join(currentLink(manager.installRoot()), "darwin-arm64", "somewhere")
	assertLink(t, first.ActivePath, wantActive)
	assertLink(t, currentLink(manager.installRoot()), first.ReleaseDir)

	manager.Source = fixtureManifestSource{version: "v1.1.0", signer: signer}
	second, err := manager.Install(context.Background(), "v1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	assertLink(t, second.ActivePath, wantActive)
	assertLink(t, currentLink(manager.installRoot()), second.ReleaseDir)
	assertLink(t, previousLink(manager.installRoot()), first.ReleaseDir)

	rolledBack, err := manager.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	if rolledBack.Version != "v1.0.0" {
		t.Fatalf("rollback version = %q", rolledBack.Version)
	}
	assertLink(t, manager.activePath(), wantActive)
	assertLink(t, currentLink(manager.installRoot()), first.ReleaseDir)
	assertLink(t, previousLink(manager.installRoot()), second.ReleaseDir)
}

func TestPromotedInstallVerifiesEmbeddedVersionAndTracksChannelVersion(t *testing.T) {
	t.Parallel()
	const buildVersion = "v1.0.0-canary.7.abcdef1"
	manager, signer := fixtureManagerWithSigner(t.TempDir(), "v1.0.0")
	manager.Source = fixtureManifestSource{version: "v1.0.0", buildVersion: buildVersion, signer: signer}
	manager.SmokeBinary = func(_ context.Context, _ string, expected string) error {
		if expected != buildVersion {
			t.Fatalf("expected embedded version %s, got %s", buildVersion, expected)
		}
		return nil
	}
	if _, err := manager.Install(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	manager.CurrentVersion = buildVersion
	status, err := manager.Check(context.Background(), "")
	if err != nil || status.Current != "v1.0.0" || status.UpdateAvailable {
		t.Fatalf("promoted version check: %+v, %v", status, err)
	}
}

func TestFailedActivationRestoresExistingRollbackLink(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager, signer := fixtureManagerWithSigner(home, "v0.9.0")
	if _, err := manager.Install(context.Background(), "v0.9.0"); err != nil {
		t.Fatal(err)
	}
	manager.Source = fixtureManifestSource{version: "v1.0.0", signer: signer}
	if _, err := manager.Install(context.Background(), "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	curTarget, err := os.Readlink(currentLink(manager.installRoot()))
	if err != nil {
		t.Fatal(err)
	}
	previous := previousLink(manager.installRoot())
	previousTarget, err := os.Readlink(previous)
	if err != nil {
		t.Fatal(err)
	}

	manager.Source = fixtureManifestSource{version: "v1.1.0", signer: signer}
	manager.SwitchLink = failLinkSwitch(currentLink(manager.installRoot()), "v1.1.0")
	if _, err := manager.Install(context.Background(), "v1.1.0"); err == nil {
		t.Fatal("injected activation failure was accepted")
	}
	assertLink(t, currentLink(manager.installRoot()), curTarget)
	assertLink(t, previous, previousTarget)
}

func TestFailedActivationRemovesNewRollbackLink(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager, signer := fixtureManagerWithSigner(home, "v1.0.0")
	if _, err := manager.Install(context.Background(), "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	curTarget, err := os.Readlink(currentLink(manager.installRoot()))
	if err != nil {
		t.Fatal(err)
	}

	manager.Source = fixtureManifestSource{version: "v1.1.0", signer: signer}
	manager.SwitchLink = failLinkSwitch(currentLink(manager.installRoot()), "v1.1.0")
	if _, err := manager.Install(context.Background(), "v1.1.0"); err == nil {
		t.Fatal("injected activation failure was accepted")
	}
	assertLink(t, currentLink(manager.installRoot()), curTarget)
	if _, err := os.Lstat(previousLink(manager.installRoot())); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed activation left a new rollback link: %v", err)
	}
}

func TestFailedRollbackRestoresBothLinks(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager, signer := fixtureManagerWithSigner(home, "v1.0.0")
	if _, err := manager.Install(context.Background(), "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	manager.Source = fixtureManifestSource{version: "v1.1.0", signer: signer}
	if _, err := manager.Install(context.Background(), "v1.1.0"); err != nil {
		t.Fatal(err)
	}
	curTarget, err := os.Readlink(currentLink(manager.installRoot()))
	if err != nil {
		t.Fatal(err)
	}
	previous := previousLink(manager.installRoot())
	previousTarget, err := os.Readlink(previous)
	if err != nil {
		t.Fatal(err)
	}

	manager.SwitchLink = failLinkSwitch(currentLink(manager.installRoot()), "v1.0.0")
	if _, err := manager.Rollback(); err == nil {
		t.Fatal("injected rollback failure was accepted")
	}
	assertLink(t, currentLink(manager.installRoot()), curTarget)
	assertLink(t, previous, previousTarget)
}

func TestInstallRejectsUnrelatedRollbackPath(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager, signer := fixtureManagerWithSigner(home, "v1.0.0")
	if _, err := manager.Install(context.Background(), "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	activeTarget, err := os.Readlink(manager.activePath())
	if err != nil {
		t.Fatal(err)
	}
	previous := previousLink(manager.installRoot())
	if err := os.WriteFile(previous, []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}

	manager.Source = fixtureManifestSource{version: "v1.1.0", signer: signer}
	_, err = manager.Install(context.Background(), "v1.1.0")
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_COLLISION") {
		t.Fatalf("unrelated rollback path was replaced: %v", err)
	}
	assertLink(t, manager.activePath(), activeTarget)
	contents, readErr := os.ReadFile(previous)
	if readErr != nil || string(contents) != "unrelated" {
		t.Fatalf("unrelated rollback path changed: %q, %v", contents, readErr)
	}
}

func TestAtomicSymlinkPreservesPredictableSibling(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	link := filepath.Join(directory, "forge")
	sentinel := filepath.Join(directory, ".forge.new")
	if err := os.WriteFile(sentinel, []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicSymlink("target", link); err != nil {
		t.Fatal(err)
	}
	assertLink(t, link, "target")
	contents, err := os.ReadFile(sentinel)
	if err != nil || string(contents) != "unrelated" {
		t.Fatalf("predictable sibling changed: %q, %v", contents, err)
	}
}

func TestInstallRejectsCollision(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	active := filepath.Join(home, ".local", "bin", "somewhere")
	if err := os.MkdirAll(filepath.Dir(active), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active, []byte("unrelated"), 0o755); err != nil {
		t.Fatal(err)
	}
	manager := fixtureManager(home, "v1.0.0")
	_, err := manager.Install(context.Background(), "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_COLLISION") {
		t.Fatalf("expected collision error, got %v", err)
	}
	data, readErr := os.ReadFile(active)
	if readErr != nil || string(data) != "unrelated" {
		t.Fatalf("unrelated executable changed: %q, %v", data, readErr)
	}
}

func TestInstallRejectsCorruptAssetOrMissingManifestBeforeActivation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		mod  func(*fixtureManifestSource)
		want string
	}{
		{"corrupt archive", func(s *fixtureManifestSource) { s.corrupt = true }, "SW_UPDATE_CHECKSUM_MISMATCH"},
		{"corrupt binary", func(s *fixtureManifestSource) { s.corruptBinary = true }, "SW_UPDATE_CHECKSUM_MISMATCH"},
		{"missing manifest", func(s *fixtureManifestSource) { s.missingMan = true }, "SW_UPDATE_MANIFEST_MISSING"},
		{"missing sig", func(s *fixtureManifestSource) { s.missingSig = true }, "SW_UPDATE_SIGNATURE_MISSING"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			manager, signer := fixtureManagerWithSigner(home, "v1.0.0")
			src := fixtureManifestSource{version: "v1.0.0", signer: signer}
			tc.mod(&src)
			manager.Source = src
			_, err := manager.Install(context.Background(), "v1.0.0")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %s, got %v", tc.want, err)
			}
			if _, statErr := os.Lstat(manager.activePath()); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("active link exists after rejected update: %v", statErr)
			}
		})
	}
}

func TestVerifyChecksumsRejectsNonCanonicalManifest(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	var checksums strings.Builder
	for _, platform := range platforms {
		name := assetName(platform)
		path := filepath.Join(directory, name)
		if err := writeArchive(path, []byte(platform)); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		checksums.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	}
	canonical := checksums.String()
	rows := nonEmptyTestLines(canonical)
	manifests := map[string]string{
		"duplicate":  canonical + rows[0] + "\n",
		"unexpected": canonical + strings.Repeat("0", sha256.Size*2) + "  forge_windows_arm64.tar.gz\n",
		"malformed":  canonical + "not-a-checksum-row\n",
		"non-hex":    "z" + rows[0][1:] + "\n" + rows[1] + "\n",
	}
	for name, manifest := range manifests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			subDir := t.TempDir()
			for _, platform := range platforms {
				src := filepath.Join(directory, assetName(platform))
				dst := filepath.Join(subDir, assetName(platform))
				data, readErr := os.ReadFile(src)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if writeErr := os.WriteFile(dst, data, 0o600); writeErr != nil {
					t.Fatal(writeErr)
				}
			}
			if err := os.WriteFile(filepath.Join(subDir, "checksums.txt"), []byte(manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			err := verifyChecksums(subDir)
			if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_CHECKSUMS_INVALID") {
				t.Fatalf("non-canonical checksum manifest accepted: %v", err)
			}
		})
	}
}

func TestExtractBinaryRejectsSymlinkArchiveEntry(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	archive := filepath.Join(directory, "forge.tar.gz")
	file, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "forge", Typeflag: tar.TypeSymlink, Linkname: "/tmp/unrelated-forge", Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tw.Close(), gz.Close(), file.Close()); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(directory, "extracted", "forge")
	if err := extractBinary(archive, destination); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_ARCHIVE_INVALID") {
		t.Fatalf("symlink archive entry was accepted: %v", err)
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected archive created a destination: %v", err)
	}
}

func TestVerifyReleaseBinaryRejectsUnrelatedGoCommand(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	source := filepath.Join(directory, "main.go")
	binary := filepath.Join(directory, "unrelated")
	if err := os.WriteFile(source, []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("go", "build", "-trimpath", "-o", binary, source)
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=arm64")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build unrelated fixture: %v\n%s", err, output)
	}

	err := VerifyReleaseBinary(binary, "linux-arm64")
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_BINARY_IDENTITY_MISMATCH") {
		t.Fatalf("unrelated Go command accepted: %v", err)
	}
}

func TestVerifyReleaseBinaryAcceptsForgeCommand(t *testing.T) {
	t.Parallel()
	for _, pkg := range []string{"./cmd/somewhere", "./cmd/sw"} {
		binary := filepath.Join(t.TempDir(), filepath.Base(pkg))
		command := exec.Command("go", "build", "-trimpath", "-o", binary, pkg)
		command.Dir = filepath.Join("..", "..")
		command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=arm64")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("build %s fixture: %v\n%s", pkg, err, output)
		}
		if err := VerifyReleaseBinary(binary, "linux-arm64"); err != nil {
			t.Fatalf("%s command rejected: %v", pkg, err)
		}
		if err := VerifyReleaseGuestAgent(binary, "linux-arm64"); err == nil {
			t.Fatalf("%s CLI was accepted as a guest control agent", pkg)
		}
	}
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

func TestVerifyReleaseGuestAgentRequiresItsOwnCommandAndArchitecture(t *testing.T) {
	t.Parallel()
	arm64Binary := filepath.Join(t.TempDir(), "sw-guestd")
	if err := os.WriteFile(arm64Binary, buildRustGuestAgentFixture(t, elf.EM_AARCH64), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReleaseGuestAgent(arm64Binary, "linux-arm64"); err != nil {
		t.Fatalf("valid arm64 agent rejected: %v", err)
	}
	if err := VerifyReleaseGuestAgent(arm64Binary, "linux-amd64"); err == nil {
		t.Fatal("agent was accepted for the wrong CPU architecture")
	}
	if err := VerifyReleaseGuestAgent(arm64Binary, "darwin-arm64"); err == nil {
		t.Fatal("agent was accepted for a Mac host platform")
	}
	if err := VerifyReleaseBinary(arm64Binary, "linux-arm64"); err == nil {
		t.Fatal("the guest control agent was accepted as the CLI")
	}
	if built := os.Getenv("SOMEWHERE_GUESTD_BINARY"); built != "" {
		if err := VerifyReleaseGuestAgent(built, "linux-amd64"); err != nil {
			t.Fatalf("built Rust sw-guestd rejected: %v", err)
		}
		if err := VerifyReleaseGuestAgent(built, "linux-arm64"); err == nil {
			t.Fatal("amd64 Rust sw-guestd accepted as arm64")
		}
		if err := VerifyReleaseBinary(built, "linux-amd64"); err == nil {
			t.Fatal("Rust sw-guestd accepted as the CLI")
		}
	}
}

func TestRejectedUpdatePreservesActiveAndPreviousLinks(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager, signer := fixtureManagerWithSigner(home, "v1.0.0")
	if _, err := manager.Install(context.Background(), "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	activeTarget, err := os.Readlink(manager.activePath())
	if err != nil {
		t.Fatal(err)
	}
	manager.Source = fixtureManifestSource{version: "v1.1.0", corrupt: true, signer: signer}
	if _, err := manager.Install(context.Background(), "v1.1.0"); err == nil {
		t.Fatal("corrupt update was accepted")
	}
	assertLink(t, manager.activePath(), activeTarget)
	if _, err := os.Lstat(previousLink(manager.installRoot())); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed update changed previous link: %v", err)
	}
}

func TestInstallRejectsTamperedExistingRelease(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager, _ := fixtureManagerWithSigner(home, "v1.0.0")
	res, err := manager.Install(context.Background(), "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(res.ReleaseDir, "linux-arm64", "somewhere")
	if err := os.WriteFile(installed, []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = manager.Install(context.Background(), "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_INSTALLED_MISMATCH") {
		t.Fatalf("expected installed mismatch error, got %v", err)
	}
}

func TestInstallRejectsUntrustedSymlink(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	active := filepath.Join(home, ".local", "bin", "somewhere")
	if err := os.MkdirAll(filepath.Dir(active), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "another-forge")
	if err := os.WriteFile(target, []byte("unrelated"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, active); err != nil {
		t.Fatal(err)
	}
	manager := fixtureManager(home, "v1.0.0")
	_, err := manager.Install(context.Background(), "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_COLLISION") {
		t.Fatalf("expected collision error, got %v", err)
	}
	assertLink(t, active, target)
}

func TestInstallRejectsManagedPathThatResolvesThroughSymlink(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager, _ := fixtureManagerWithSigner(home, "v1.1.0")
	target := filepath.Join(manager.installRoot(), "versions", "v1.0.0", "darwin-arm64", "forge")
	versionDir := filepath.Dir(filepath.Dir(target))
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	externalPlatform := filepath.Join(home, "unrelated-platform")
	if err := os.MkdirAll(externalPlatform, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(externalPlatform, "forge"), []byte("unrelated"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(externalPlatform, filepath.Join(versionDir, "darwin-arm64")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(manager.activePath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, manager.activePath()); err != nil {
		t.Fatal(err)
	}

	_, err := manager.Install(context.Background(), "v1.1.0")
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_COLLISION") {
		t.Fatalf("expected collision error, got %v", err)
	}
	assertLink(t, manager.activePath(), target)
}

func TestInstallRejectsSymlinkedReleasesDirectoryBeforeStaging(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager := fixtureManager(home, "v1.0.0")
	outside := filepath.Join(home, "outside-releases")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(manager.installRoot(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, releasesDir(manager.installRoot())); err != nil {
		t.Fatal(err)
	}

	_, err := manager.Install(context.Background(), "v1.0.0")
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_COLLISION") {
		t.Fatalf("expected collision error, got %v", err)
	}
	entries, readErr := os.ReadDir(outside)
	if readErr != nil || len(entries) != 0 {
		t.Fatalf("rejected install wrote through releases symlink: entries=%v err=%v", entries, readErr)
	}
	if _, statErr := os.Lstat(manager.activePath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("rejected install activated a version: %v", statErr)
	}
}

func TestRollbackRejectsTamperedPreviousTargetWithoutChangingActive(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	manager, signer := fixtureManagerWithSigner(home, "v1.0.0")
	first, err := manager.Install(context.Background(), "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	manager.Source = fixtureManifestSource{version: "v1.1.0", signer: signer}
	if _, err := manager.Install(context.Background(), "v1.1.0"); err != nil {
		t.Fatal(err)
	}
	activeTarget, err := os.Readlink(manager.activePath())
	if err != nil {
		t.Fatal(err)
	}
	prevLink := previousLink(manager.installRoot())
	prevForge := filepath.Join(first.ReleaseDir, "darwin-arm64", "somewhere")
	if err := os.Remove(prevForge); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(home, "unrelated-forge")
	if err := os.WriteFile(external, []byte("unrelated"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, prevForge); err != nil {
		t.Fatal(err)
	}

	_, err = manager.Rollback()
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_COLLISION") {
		t.Fatalf("expected collision error, got %v", err)
	}
	assertLink(t, manager.activePath(), activeTarget)
	assertLink(t, prevLink, first.ReleaseDir)
}

func TestValidateVersionAcceptsChannelReleases(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"v0.0.0", "v1.2.3", "v10.20.30", "v1.2.3-beta.1", "v1.2.3-canary.57.abcdef1"} {
		if err := validateVersion(valid); err != nil {
			t.Fatalf("valid version %q rejected: %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "1.2.3", "v1", "v1.2", "v1.2.3.4", "v01.2.3", "v1.02.3", "v1.2.03", "v1.2.x", "v1.2.3-rc.1", "v1.2.3+build"} {
		if err := validateVersion(invalid); err == nil {
			t.Fatalf("invalid version %q accepted", invalid)
		}
	}
}

func TestInstallAndRollbackAcceptCanaryAndBetaChannelReleases(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	mgr, signer := fixtureManagerWithSigner(home, "v1.2.3-canary.57.abcdef1")
	mgr.PrivilegedTargets = map[string]string{}

	status, err := mgr.CheckWithOptions(context.Background(), InstallOptions{Channel: ChannelCanary})
	if err != nil {
		t.Fatalf("CheckWithOptions canary: %v", err)
	}
	if status.Available != "v1.2.3-canary.57.abcdef1" {
		t.Fatalf("canary status available = %q, want v1.2.3-canary.57.abcdef1", status.Available)
	}

	first, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Channel: ChannelCanary})
	if err != nil {
		t.Fatalf("InstallWithOptions canary: %v", err)
	}

	mgr.Source = fixtureManifestSource{version: "v1.2.3-beta.1", signer: signer}
	second, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Channel: ChannelBeta})
	if err != nil {
		t.Fatalf("InstallWithOptions beta: %v", err)
	}
	if second.PreviousTarget != first.ReleaseDir {
		t.Fatalf("PreviousTarget = %q, want %q", second.PreviousTarget, first.ReleaseDir)
	}

	rolled, err := mgr.Rollback()
	if err != nil {
		t.Fatalf("Rollback from beta to canary: %v", err)
	}
	if rolled.Version != "v1.2.3-canary.57.abcdef1" || rolled.ReleaseDir != first.ReleaseDir {
		t.Fatalf("Rollback result = %+v, want version v1.2.3-canary.57.abcdef1 at %s", rolled, first.ReleaseDir)
	}
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)
}

func TestCheckRejectsInvalidResolvedVersion(t *testing.T) {
	t.Parallel()
	manager := fixtureManager(t.TempDir(), "v1.2.3-rc.1")
	if _, err := manager.Check(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_VERSION_INVALID") {
		t.Fatalf("invalid resolved version was accepted: %v", err)
	}
}

func TestReleaseManagementRejectsUnsupportedHostBeforeReleaseAccess(t *testing.T) {
	t.Parallel()
	source := &countingSource{}
	manager := &Manager{
		Source: source, Runner: &runner.Fake{}, HomeDir: t.TempDir(), CurrentVersion: "v1.0.0",
		HostOS: "linux", HostArch: "riscv64",
	}
	if _, err := manager.Check(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_HOST_REQUIRED") {
		t.Fatalf("unsupported release check was accepted: %v", err)
	}
	if _, err := manager.Install(context.Background(), "v1.0.0"); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_HOST_REQUIRED") {
		t.Fatalf("unsupported release install was accepted: %v", err)
	}
	if _, err := manager.Rollback(); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_HOST_REQUIRED") {
		t.Fatalf("unsupported rollback was accepted: %v", err)
	}
	if source.resolves != 0 {
		t.Fatalf("unsupported release management reached the release source %d time(s)", source.resolves)
	}
	for _, host := range [][2]string{{"darwin", "arm64"}, {"linux", "arm64"}, {"linux", "amd64"}} {
		if !SupportedHost(host[0], host[1]) {
			t.Fatalf("%s/%s must be a supported host", host[0], host[1])
		}
	}
}

func fixtureManagerWithSigner(home, releaseVersion string) (*Manager, testSigner) {
	signer, roots := fixtureTestSigner()
	return &Manager{
		Source:         fixtureManifestSource{version: releaseVersion, signer: signer},
		Runner:         &runner.Fake{},
		HomeDir:        home,
		CurrentVersion: "dev",
		HostOS:         "darwin",
		HostArch:       "arm64",
		VerifyBinary:   func(string, string) error { return nil },
		SmokeBinary:    func(context.Context, string, string) error { return nil },
		TrustRoots:     roots,
		Clock:          fixedClock{now: time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC)},
		DiskAvailable:  func(string) (uint64, error) { return 1 << 30, nil },
	}, signer
}

func fixtureManager(home, releaseVersion string) *Manager {
	mgr, _ := fixtureManagerWithSigner(home, releaseVersion)
	return mgr
}

func writeArchive(path string, contents []byte) error {
	return writeComponentArchive(path, "somewhere", contents)
}

func assertLink(t *testing.T, link, want string) {
	t.Helper()
	got, err := os.Readlink(link)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("link %s = %q, want %q", link, got, want)
	}
}

func failLinkSwitch(failedLink, failedVersion string) func(string, string) error {
	return func(target, link string) error {
		if link == failedLink && strings.Contains(target, failedVersion) {
			return errors.New("injected link switch failure")
		}
		return AtomicSymlink(target, link)
	}
}

func nonEmptyTestLines(value string) []string {
	lines := make([]string, 0)
	for _, line := range strings.Split(value, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
