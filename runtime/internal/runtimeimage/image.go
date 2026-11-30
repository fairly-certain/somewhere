// Package runtimeimage checks guest filesystem and kernel artifacts without
// mounting a filesystem, executing a guest binary or contacting a runtime.
package runtimeimage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type Download struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type Pins struct {
	Schema          int      `json:"schema"`
	UbuntuImage     string   `json:"ubuntu_image"`
	APTSnapshot     string   `json:"apt_snapshot"`
	SourceDateEpoch int64    `json:"source_date_epoch"`
	BootstrapCA     Download `json:"bootstrap_ca"`
}

type Inputs struct {
	Schema       int               `json:"schema"`
	Architecture string            `json:"architecture"`
	GuestUser    string            `json:"guest_user"`
	Pins         Pins              `json:"pins"`
	Context      map[string]string `json:"context"`
}

// Checks records the producer's offline checks. It is not a live boot receipt.
type Checks struct {
	FilesystemChecked bool `json:"filesystem_checked"`
	RepeatPackMatches bool `json:"repeat_pack_matches"`
	BootTested        bool `json:"boot_tested"`
}

type Manifest struct {
	Schema         int             `json:"schema"`
	Kind           string          `json:"kind"`
	OS             string          `json:"os"`
	Architecture   string          `json:"architecture"`
	GuestUser      string          `json:"guest_user"`
	GuestUID       int             `json:"guest_uid"`
	GuestProtocol  int             `json:"guest_protocol"`
	RootDevice     string          `json:"root_device"`
	FilesystemUUID string          `json:"filesystem_uuid"`
	Inputs         Inputs          `json:"inputs"`
	Files          map[string]File `json:"files"`
	Validation     Checks          `json:"validation"`
}

type inspection struct {
	Schema                int    `json:"schema"`
	Filesystem            string `json:"filesystem"`
	GuestUser             string `json:"guest_user"`
	UID                   int    `json:"uid"`
	AgentEmbedded         bool   `json:"agent_embedded"`
	CLIEmbedded           bool   `json:"cli_embedded"`
	SSHKeysAbsent         bool   `json:"ssh_keys_absent"`
	DatabaseClusterAbsent bool   `json:"database_cluster_absent"`
	BootTested            bool   `json:"boot_tested"`
}

type Report struct {
	ManifestSHA256    string   `json:"manifest_sha256" yaml:"manifest_sha256"`
	Architecture      string   `json:"architecture" yaml:"architecture"`
	GuestUser         string   `json:"guest_user" yaml:"guest_user"`
	IntegrityVerified bool     `json:"integrity_verified" yaml:"integrity_verified"`
	BootTested        bool     `json:"boot_tested" yaml:"boot_tested"`
	Files             []string `json:"files" yaml:"files"`
}

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var userPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)
var uuidPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

var fileNames = []struct{ role, name string }{
	{"rootfs", "rootfs.ext4"}, {"somewhere", "somewhere"}, {"agent", "sw-guestd"},
	{"packages", "packages.txt"}, {"inspection", "inspection.json"},
}

// Verify checks one local artifact directory. The caller must obtain its
// expected manifest digest from a trusted source before privileged import.
// This report cannot certify publisher identity, filesystem contents or boot
// behaviour. Runtime admission must freeze the bytes and record live tests.
func Verify(ctx context.Context, directory string) (Report, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = root.Close() }()
	manifestBytes, err := readSmall(root, "image.json")
	if err != nil {
		return Report{}, err
	}
	var manifest Manifest
	if err := decode(manifestBytes, &manifest); err != nil {
		return Report{}, fmt.Errorf("image.json: %w", err)
	}
	if err := manifest.validate(); err != nil {
		return Report{}, err
	}
	staging, err := os.MkdirTemp("", "forge-image-verify-")
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = os.RemoveAll(staging) }()
	report := Report{ManifestSHA256: sum(manifestBytes), Architecture: manifest.Architecture, GuestUser: manifest.GuestUser}
	for _, entry := range fileNames {
		file := manifest.Files[entry.role]
		if err := checkFile(ctx, root, file, entry.role, staging, manifest); err != nil {
			return Report{}, fmt.Errorf("%s: %w", entry.name, err)
		}
		report.Files = append(report.Files, entry.name)
	}
	report.IntegrityVerified = true
	return report, nil
}

func (m Manifest) validate() error {
	if m.Schema != 1 || m.Kind != "somewhere-bootstrap-image" || m.OS != "ubuntu-24.04" ||
		(m.Architecture != "amd64" && m.Architecture != "arm64") ||
		!userPattern.MatchString(m.GuestUser) || m.GuestUser == "root" || m.GuestUID != 1000 ||
		m.GuestProtocol != 1 || m.RootDevice != "/dev/vda" || !uuidPattern.MatchString(m.FilesystemUUID) {
		return fmt.Errorf("unsupported bootstrap image contract")
	}
	if !m.Validation.FilesystemChecked || !m.Validation.RepeatPackMatches || m.Validation.BootTested {
		return fmt.Errorf("bootstrap manifest requires offline checks and cannot assert live boot verification")
	}
	if m.Inputs.Schema != 1 || m.Inputs.Architecture != m.Architecture || m.Inputs.GuestUser != m.GuestUser {
		return fmt.Errorf("image and build inputs disagree")
	}
	p := m.Inputs.Pins
	if err := p.validate(); err != nil {
		return err
	}
	if err := validateContext(m.Inputs.Context); err != nil {
		return err
	}
	if len(m.Files) != len(fileNames) {
		return fmt.Errorf("image manifest has an incomplete or unknown artifact set")
	}
	for _, entry := range fileNames {
		file := m.Files[entry.role]
		if file.Path != entry.name || file.Bytes <= 0 || !digestPattern.MatchString(file.SHA256) {
			return fmt.Errorf("invalid artifact for role %s", entry.role)
		}
	}
	if m.Inputs.Context["somewhere"] != m.Files["somewhere"].SHA256 ||
		m.Inputs.Context["sw-guestd"] != m.Files["agent"].SHA256 ||
		m.Inputs.Context["bootstrap-ca.deb"] != p.BootstrapCA.SHA256 {
		return fmt.Errorf("artifacts disagree with their declared build inputs")
	}
	return nil
}

func (p Pins) validate() error {
	stamp, err := time.Parse("20060102T150405Z", p.APTSnapshot)
	if err != nil || p.Schema != 1 || stamp.Unix() != p.SourceDateEpoch ||
		!strings.HasPrefix(p.UbuntuImage, "ubuntu:24.04@sha256:") ||
		!digestPattern.MatchString(strings.TrimPrefix(p.UbuntuImage, "ubuntu:24.04@sha256:")) ||
		!strings.HasPrefix(p.BootstrapCA.URL, "https://snapshot.ubuntu.com/ubuntu/"+p.APTSnapshot+"/pool/") ||
		!digestPattern.MatchString(p.BootstrapCA.SHA256) {
		return fmt.Errorf("OS build inputs are not pinned")
	}
	return nil
}

func validateContext(entries map[string]string) error {
	if len(entries) == 0 {
		return fmt.Errorf("build context hashes are missing")
	}
	for name, digest := range entries {
		if filepath.Base(name) != name || name == "." || !digestPattern.MatchString(digest) {
			return fmt.Errorf("invalid build context entry %q", name)
		}
	}
	return nil
}

func checkFile(ctx context.Context, root *os.Root, declared File, role, staging string, m Manifest) error {
	file, err := openRegular(root, declared.Path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	stat, err := file.Stat()
	if err != nil {
		return err
	}
	if stat.Size() != declared.Bytes {
		return fmt.Errorf("size differs from manifest")
	}
	if role == "rootfs" {
		header := make([]byte, 120)
		if _, err := file.ReadAt(header, 1024); err != nil {
			return fmt.Errorf("read ext4 superblock: %w", err)
		}
		if header[56] != 0x53 || header[57] != 0xef || hex.EncodeToString(header[104:120]) != strings.ReplaceAll(m.FilesystemUUID, "-", "") {
			return fmt.Errorf("filesystem magic or UUID differs from manifest")
		}
	}
	var destination *os.File
	var mirror io.Writer
	if role == "somewhere" || role == "agent" {
		destination, err = os.OpenFile(filepath.Join(staging, declared.Path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer func() { _ = destination.Close() }()
		mirror = destination
	}
	if err := verifyStream(ctx, file, declared, mirror); err != nil {
		return err
	}
	platform := "linux-" + m.Architecture
	switch role {
	case "somewhere":
		return updater.VerifyReleaseRuntimeBinary(destination.Name(), platform)
	case "agent":
		return updater.VerifyReleaseGuestAgent(destination.Name(), platform)
	case "inspection":
		data, err := readSmall(root, declared.Path)
		if err != nil {
			return err
		}
		if sum(data) != declared.SHA256 {
			return fmt.Errorf("inspection changed while verifying")
		}
		var receipt inspection
		if err := decode(data, &receipt); err != nil {
			return err
		}
		if receipt.Schema != 1 || receipt.Filesystem != "ext4" || receipt.GuestUser != m.GuestUser || receipt.UID != m.GuestUID ||
			!receipt.AgentEmbedded || !receipt.CLIEmbedded || !receipt.SSHKeysAbsent || !receipt.DatabaseClusterAbsent || receipt.BootTested {
			return fmt.Errorf("producer inspection disagrees with bootstrap contract")
		}
	}
	return nil
}

// verifyStream optionally snapshots the same bytes it hashes for static binary
// inspection. Callers open a regular file. Its observed size must match the
// declaration, including if it changes while being read.
func verifyStream(ctx context.Context, source io.Reader, declared File, mirror io.Writer) error {
	digest := sha256.New()
	var writer io.Writer = digest
	if mirror != nil {
		writer = io.MultiWriter(digest, mirror)
	}
	buffer := make([]byte, 256*1024)
	var size int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := source.Read(buffer)
		if n > 0 {
			size += int64(n)
			if size > declared.Bytes {
				return fmt.Errorf("size differs from manifest")
			}
			if _, err := writer.Write(buffer[:n]); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if size != declared.Bytes || hex.EncodeToString(digest.Sum(nil)) != declared.SHA256 {
		return fmt.Errorf("SHA-256 or size differs from manifest")
	}
	return nil
}

func openRegular(root *os.Root, name string) (*os.File, error) {
	stat, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() {
		return nil, fmt.Errorf("artifact must be a regular file")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(stat, opened) {
		_ = file.Close()
		return nil, fmt.Errorf("artifact changed while opening")
	}
	return file, nil
}

func readSmall(root *os.Root, name string) ([]byte, error) {
	file, err := openRegular(root, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 1024*1024+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1024*1024 {
		return nil, fmt.Errorf("%s exceeds the metadata size limit", name)
	}
	return data, nil
}

func decode(data []byte, target any) error {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("metadata must contain exactly one JSON document")
	}
	return nil
}

func sum(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
