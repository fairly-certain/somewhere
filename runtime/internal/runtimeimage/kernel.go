package runtimeimage

import (
	"bufio"
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
)

type KernelSource struct {
	Tag    string `json:"tag"`
	Commit string `json:"commit"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type KernelPins struct {
	Schema                int                 `json:"schema"`
	KernelRelease         string              `json:"kernel_release"`
	FirecrackerMinVersion string              `json:"firecracker_min_version"`
	Source                KernelSource        `json:"source"`
	Configs               map[string]Download `json:"configs"`
}

type KernelInputs struct {
	Schema       int               `json:"schema"`
	Architecture string            `json:"architecture"`
	Pins         KernelPins        `json:"pins"`
	OSPins       Pins              `json:"os_pins"`
	Context      map[string]string `json:"context"`
}

type KernelManifest struct {
	Schema                int             `json:"schema"`
	Kind                  string          `json:"kind"`
	Architecture          string          `json:"architecture"`
	KernelRelease         string          `json:"kernel_release"`
	FirecrackerMinVersion string          `json:"firecracker_min_version"`
	Format                string          `json:"format"`
	Inputs                KernelInputs    `json:"inputs"`
	Files                 map[string]File `json:"files"`
	Validation            struct {
		ResolvedFeaturesChecked bool `json:"resolved_features_checked"`
		BootTested              bool `json:"boot_tested"`
	} `json:"validation"`
}

type KernelReport struct {
	ManifestSHA256    string   `json:"manifest_sha256" yaml:"manifest_sha256"`
	Architecture      string   `json:"architecture" yaml:"architecture"`
	KernelRelease     string   `json:"kernel_release" yaml:"kernel_release"`
	IntegrityVerified bool     `json:"integrity_verified" yaml:"integrity_verified"`
	BootTested        bool     `json:"boot_tested" yaml:"boot_tested"`
	Files             []string `json:"files" yaml:"files"`
}

var kernelFiles = []string{"COPYING", "build-packages.txt", "features.json", "kernel", "kernel-release.txt", "kernel.config", "source.tar.gz"}
var kernelReleasePattern = regexp.MustCompile(`^6\.18\.[0-9]+-forge$`)
var commitPattern = regexp.MustCompile(`^[a-f0-9]{40}$`)

// VerifyKernel checks a local candidate without executing it. As with Verify,
// admission still requires a separately approved digest, frozen runtime-owned
// bytes and live KVM evidence. The report never asserts boot compatibility.
func VerifyKernel(ctx context.Context, directory string) (KernelReport, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return KernelReport{}, err
	}
	defer func() { _ = root.Close() }()
	data, err := readSmall(root, "kernel.json")
	if err != nil {
		return KernelReport{}, err
	}
	var manifest KernelManifest
	if err := decode(data, &manifest); err != nil {
		return KernelReport{}, err
	}
	if err := manifest.validate(); err != nil {
		return KernelReport{}, err
	}
	staging, err := os.CreateTemp("", "forge-kernel-verify-")
	if err != nil {
		return KernelReport{}, err
	}
	defer func() { _ = staging.Close(); _ = os.Remove(staging.Name()) }()
	for _, name := range kernelFiles {
		file, err := openRegular(root, name)
		if err != nil {
			return KernelReport{}, fmt.Errorf("%s: %w", name, err)
		}
		var mirror io.Writer
		if name == "kernel" {
			mirror = staging
		}
		err = verifyStream(ctx, file, manifest.Files[name], mirror)
		err = errors.Join(err, file.Close())
		if err != nil {
			return KernelReport{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	if err := inspectKernel(staging, manifest); err != nil {
		return KernelReport{}, err
	}
	if err := inspectKernelMetadata(root, manifest); err != nil {
		return KernelReport{}, err
	}
	return KernelReport{ManifestSHA256: sum(data), Architecture: manifest.Architecture, KernelRelease: manifest.KernelRelease,
		IntegrityVerified: true, Files: append([]string(nil), kernelFiles...)}, nil
}

func (m KernelManifest) validate() error {
	if m.Schema != 1 || m.Kind != "forge-guest-kernel" || !kernelReleasePattern.MatchString(m.KernelRelease) ||
		(m.Architecture != "amd64" && m.Architecture != "arm64") ||
		(m.Architecture == "amd64" && m.Format != "elf") || (m.Architecture == "arm64" && m.Format != "arm64-image") ||
		m.FirecrackerMinVersion != "1.17.0" || !m.Validation.ResolvedFeaturesChecked || m.Validation.BootTested {
		return fmt.Errorf("unsupported guest kernel artifact contract")
	}
	i, p := m.Inputs, m.Inputs.Pins
	if i.Schema != 1 || i.Architecture != m.Architecture || p.Schema != 1 || p.KernelRelease != m.KernelRelease ||
		p.FirecrackerMinVersion != m.FirecrackerMinVersion || !commitPattern.MatchString(p.Source.Commit) ||
		p.Source.Tag == "" || p.Source.URL != "https://codeload.github.com/amazonlinux/linux/tar.gz/"+p.Source.Commit ||
		!digestPattern.MatchString(p.Source.SHA256) {
		return fmt.Errorf("kernel source inputs are inconsistent or unpinned")
	}
	if err := i.OSPins.validate(); err != nil {
		return err
	}
	if err := validateContext(i.Context); err != nil {
		return err
	}
	config, ok := p.Configs[m.Architecture]
	if !ok || !strings.HasPrefix(config.URL, "https://raw.githubusercontent.com/firecracker-microvm/firecracker/v1.17.0/resources/guest_configs/") ||
		!digestPattern.MatchString(config.SHA256) || i.Context["upstream.config"] != config.SHA256 ||
		i.Context["bootstrap-ca.deb"] != i.OSPins.BootstrapCA.SHA256 {
		return fmt.Errorf("kernel configuration inputs disagree with their pins")
	}
	if len(m.Files) != len(kernelFiles) {
		return fmt.Errorf("kernel artifact set is incomplete or unknown")
	}
	for _, name := range kernelFiles {
		f := m.Files[name]
		if f.Path != name || f.Bytes <= 0 || !digestPattern.MatchString(f.SHA256) {
			return fmt.Errorf("invalid kernel artifact %s", name)
		}
	}
	if m.Files["kernel"].Bytes > 256<<20 || m.Files["source.tar.gz"].SHA256 != p.Source.SHA256 ||
		i.Context["source.tar.gz"] != p.Source.SHA256 || i.Context["features.json"] != m.Files["features.json"].SHA256 {
		return fmt.Errorf("kernel artifacts disagree with their declared inputs")
	}
	return nil
}

func inspectKernel(file *os.File, m KernelManifest) error {
	if m.Architecture == "amd64" {
		image, err := elf.NewFile(file)
		if err != nil {
			return err
		}
		if image.Type != elf.ET_EXEC || image.Class != elf.ELFCLASS64 || image.Data != elf.ELFDATA2LSB || image.Machine != elf.EM_X86_64 {
			return fmt.Errorf("kernel must be a Linux x86-64 executable ELF image")
		}
		loadable := false
		for _, program := range image.Progs {
			// Firecracker's ELF loader copies PT_LOAD bytes to p_paddr and
			// enters at the physical e_entry. Linux init text can be in an
			// ELF RW segment; virtual ranges and PF_X do not govern this boot.
			if program.Type == elf.PT_LOAD && image.Entry >= program.Paddr && image.Entry-program.Paddr < program.Filesz {
				loadable = true
			}
		}
		if !loadable {
			return fmt.Errorf("kernel has no physical load segment containing its entry point")
		}
	} else {
		header := make([]byte, 64)
		if _, err := file.ReadAt(header, 0); err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(header[56:60]) != 0x644d5241 {
			return fmt.Errorf("kernel must be an uncompressed ARM64 Linux Image")
		}
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// Both formats are uncompressed. Check the embedded Linux banner rather
	// than accepting an arbitrary ELF or a renamed host executable.
	needle := []byte("Linux version " + m.KernelRelease + " ")
	buffer := make([]byte, 64*1024+len(needle))
	previous := 0
	for {
		n, err := file.Read(buffer[previous:])
		length := previous + n
		if bytes.Contains(buffer[:length], needle) {
			return nil
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
		previous = min(length, len(needle)-1)
		copy(buffer, buffer[length-previous:length])
	}
	return fmt.Errorf("kernel lacks the declared Linux version banner")
}

func inspectKernelMetadata(root *os.Root, m KernelManifest) error {
	contents := make(map[string][]byte)
	for _, name := range []string{"features.json", "kernel.config", "kernel-release.txt"} {
		data, err := readSmall(root, name)
		if err != nil {
			return err
		}
		if sum(data) != m.Files[name].SHA256 {
			return fmt.Errorf("%s changed while verifying", name)
		}
		contents[name] = data
	}
	if string(contents["kernel-release.txt"]) != m.KernelRelease+"\n" {
		return fmt.Errorf("kernel release receipt disagrees with the manifest")
	}
	var features struct {
		Schema        int                          `json:"schema"`
		Common        map[string]map[string]string `json:"common"`
		Architectures map[string]map[string]string `json:"architectures"`
	}
	if err := decode(contents["features.json"], &features); err != nil {
		return err
	}
	architecture, ok := features.Architectures[m.Architecture]
	if features.Schema != 1 || !ok {
		return fmt.Errorf("unsupported kernel feature requirements")
	}
	actual := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(contents["kernel.config"]))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "CONFIG_") {
			if name, value, ok := strings.Cut(strings.TrimPrefix(line, "CONFIG_"), "="); ok {
				actual[name] = value
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	groups := []map[string]string{architecture}
	for _, name := range slices.Sorted(maps.Keys(features.Common)) {
		groups = append(groups, features.Common[name])
	}
	seen := make(map[string]bool)
	for _, group := range groups {
		for _, name := range slices.Sorted(maps.Keys(group)) {
			expected := group[name]
			if seen[name] || !featureNamePattern.MatchString(name) || !featureValuePattern.MatchString(expected) {
				return fmt.Errorf("duplicate or invalid kernel feature %q", name)
			}
			seen[name] = true
			value := actual[name]
			if value == "" {
				value = "n"
			}
			if value != expected {
				return fmt.Errorf("CONFIG_%s requires %s, resolved %s", name, expected, value)
			}
		}
	}
	if len(seen) == 0 {
		return fmt.Errorf("kernel feature requirements must not be empty")
	}
	return nil
}

var featureNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
var featureValuePattern = regexp.MustCompile(`^(y|n|[0-9]+|"[a-zA-Z0-9_,. /-]*")$`)
