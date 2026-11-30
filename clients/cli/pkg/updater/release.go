package updater

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// Release asset verification: archive shape, SHA-256 integrity, and binary format/identity.

// assetName is the release archive for a platform, e.g. somewhere_linux_amd64.tar.gz.
func assetName(platform string) string {
	return componentArchiveName("somewhere", platform)
}

// sha256Hex is the lowercase hex SHA-256 of everything r yields.
func sha256Hex(r io.Reader) (string, error) {
	hash := sha256.New()
	if _, err := io.Copy(hash, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func verifyChecksums(directory string) error {
	data, err := os.ReadFile(filepath.Clean(filepath.Join(directory, "checksums.txt"))) // #nosec G304 -- temp staging directory.
	if err != nil {
		return clierror.New("SW_UPDATE_CHECKSUMS_MISSING", "release checksums are missing").WithCause(err)
	}
	allowed := make(map[string]struct{}, len(platforms))
	for _, platform := range platforms {
		allowed[assetName(platform)] = struct{}{}
	}
	expected := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return clierror.New("SW_UPDATE_CHECKSUMS_INVALID", "release checksum manifest contains a malformed row")
		}
		name := strings.TrimPrefix(fields[1], "*")
		if _, ok := allowed[name]; !ok {
			return clierror.New("SW_UPDATE_CHECKSUMS_INVALID", "release checksum manifest contains an unexpected asset")
		}
		if _, duplicate := expected[name]; duplicate {
			return clierror.New("SW_UPDATE_CHECKSUMS_INVALID", "release checksum manifest contains a duplicate asset")
		}
		digest := strings.ToLower(fields[0])
		if len(digest) != sha256.Size*2 {
			return clierror.New("SW_UPDATE_CHECKSUMS_INVALID", "release checksum manifest contains an invalid SHA-256 digest")
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return clierror.New("SW_UPDATE_CHECKSUMS_INVALID", "release checksum manifest contains an invalid SHA-256 digest").WithCause(err)
		}
		expected[name] = digest
	}
	for _, platform := range platforms {
		name := assetName(platform)
		want, ok := expected[name]
		if !ok {
			return clierror.New("SW_UPDATE_CHECKSUM_MISSING", fmt.Sprintf("checksum for %s is missing", name))
		}
		if err := verifyFileDigest(filepath.Join(directory, name), want, name); err != nil {
			return err
		}
	}
	return nil
}

func verifyFileDigest(path, wantHex, label string) error {
	file, err := os.Open(filepath.Clean(path)) // #nosec G304 -- release staging path.
	if err != nil {
		return clierror.New("SW_UPDATE_ASSET_MISSING", fmt.Sprintf("release asset %s is missing", label)).WithCause(err)
	}
	got, hashErr := sha256Hex(file)
	closeErr := file.Close()
	if hashErr != nil || closeErr != nil {
		return clierror.New("SW_UPDATE_CHECKSUM_FAILED", fmt.Sprintf("cannot hash %s", label)).WithCause(errors.Join(hashErr, closeErr))
	}
	if len(wantHex) != sha256.Size*2 || got != wantHex {
		return clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("checksum verification failed for %s", label))
	}
	return nil
}

func extractBinary(archive, destination string) error {
	return extractComponent(archive, "somewhere", destination)
}

func extractComponent(archive, component, destination string) error {
	file, err := os.Open(filepath.Clean(archive)) // #nosec G304 -- staged archive path.
	if err != nil {
		return clierror.New("SW_UPDATE_ARCHIVE_INVALID", "cannot open release archive").WithCause(err)
	}
	defer func() { _ = file.Close() }()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return clierror.New("SW_UPDATE_ARCHIVE_INVALID", "cannot decompress release archive").WithCause(err)
	}
	defer func() { _ = gz.Close() }()
	reader := tar.NewReader(gz)
	found := false
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return clierror.New("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").WithCause(err)
		}
		if header.Name != component || !header.FileInfo().Mode().IsRegular() || found {
			return clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("release archive must contain exactly one %s binary", component))
		}
		if header.Size <= 0 || header.Size > 256<<20 {
			return clierror.New("SW_UPDATE_ARCHIVE_INVALID", "release binary has an invalid size")
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755) // #nosec G304 -- extracted inside temp dir.
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(out, reader, header.Size)
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil {
			return errors.Join(copyErr, closeErr)
		}
		found = true
	}
	if !found {
		return clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("release archive does not contain %s", component))
	}
	return nil
}

func verifyArchitecture(path, platform string) error {
	switch platform {
	case "darwin-arm64":
		binary, err := macho.Open(path)
		if err != nil {
			return clierror.New("SW_UPDATE_BINARY_INVALID", "Darwin asset is not a Mach-O binary").WithCause(err)
		}
		defer func() { _ = binary.Close() }()
		if binary.Cpu != macho.CpuArm64 {
			return clierror.New("SW_UPDATE_BINARY_MISMATCH", "Darwin asset is not ARM64")
		}
	case "linux-arm64", "linux-amd64":
		binary, err := elf.Open(path)
		if err != nil {
			return clierror.New("SW_UPDATE_BINARY_INVALID", "Linux asset is not an ELF binary").WithCause(err)
		}
		defer func() { _ = binary.Close() }()
		want := elf.EM_AARCH64
		if platform == "linux-amd64" {
			want = elf.EM_X86_64
		}
		if binary.Machine != want {
			return clierror.New("SW_UPDATE_BINARY_MISMATCH", fmt.Sprintf("Linux asset is not %s", strings.TrimPrefix(platform, "linux-")))
		}
	default:
		return clierror.New("SW_UPDATE_PLATFORM_UNSUPPORTED", "release contains an unsupported platform")
	}
	return nil
}

// VerifyReleaseBinary checks a release asset's executable format, architecture,
// and exact Forge Go command identity without running it.
func VerifyReleaseBinary(path, platform string) error {
	if err := verifyArchitecture(path, platform); err != nil {
		return err
	}
	if err := version.VerifyCommandFile(path); err != nil {
		return clierror.New("SW_UPDATE_BINARY_IDENTITY_MISMATCH", fmt.Sprintf("%s asset is not the Forge command", platform)).WithCause(err)
	}
	return nil
}

// VerifyReleaseRuntimeBinary checks a release asset's executable format, architecture,
// and Forge host runtime (or legacy combined CLI) Go command identity without running it.
func VerifyReleaseRuntimeBinary(path, platform string) error {
	if err := verifyArchitecture(path, platform); err != nil {
		return err
	}
	if err := version.VerifyMachinedCommandFile(path); err != nil {
		return clierror.New("SW_UPDATE_BINARY_IDENTITY_MISMATCH", fmt.Sprintf("%s asset is not the Forge runtime or CLI command", platform)).WithCause(err)
	}
	return nil
}

// VerifyBootstrapReceiver checks the executable used for transfers in new images.
func VerifyBootstrapReceiver(path, platform string) error {
	if platform != "linux-amd64" && platform != "linux-arm64" {
		return clierror.New("SW_UPDATE_PLATFORM_UNSUPPORTED", "bootstrap receivers require Linux amd64 or arm64")
	}
	if err := verifyArchitecture(path, platform); err != nil {
		return err
	}
	if err := version.VerifyStandaloneMachinedCommandFile(path); err != nil {
		return clierror.New("SW_UPDATE_BINARY_IDENTITY_MISMATCH", "build-image --forge requires the Linux sw-machined binary for guest file receivers").WithCause(err)
	}
	return nil
}

// VerifyReleaseGuestAgent verifies the Linux control agent independently of
// the CLI. Keeping their identities distinct prevents replacing either with
// the other during a runtime or companion update.
func VerifyReleaseGuestAgent(path, platform string) error {
	if platform != "linux-amd64" && platform != "linux-arm64" {
		return clierror.New("SW_AGENT_PLATFORM_UNSUPPORTED", "guest control artifacts require Linux amd64 or arm64")
	}
	if err := verifyArchitecture(path, platform); err != nil {
		return err
	}
	if err := version.VerifyGuestAgentFile(path); err != nil {
		return clierror.New("SW_AGENT_IDENTITY_MISMATCH", "artifact is not the Forge guest control agent").WithCause(err)
	}
	return nil
}

// VerifyReleaseComponent verifies any host release component's executable format and identity.
func VerifyReleaseComponent(path, platform, component string) error {
	switch component {
	case "somewhere", "sw":
		return VerifyReleaseBinary(path, platform)
	case "sw-guestd":
		return VerifyReleaseGuestAgent(path, platform)
	default:
		return verifyArchitecture(path, platform)
	}
}
