package runtimeimage

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimevmm"
)

type Kind string

const (
	ImageKind  Kind = "image"
	KernelKind Kind = "kernel"
	VMMKind    Kind = "vmm"
)

// Description identifies approved bytes, not their boot qualification.
type Description struct {
	Kind           Kind   `json:"kind" yaml:"kind"`
	ManifestSHA256 string `json:"manifest_sha256" yaml:"manifest_sha256"`
	Architecture   string `json:"architecture" yaml:"architecture"`
	GuestUser      string `json:"guest_user,omitempty" yaml:"guest_user,omitempty"`
	KernelRelease  string `json:"kernel_release,omitempty" yaml:"kernel_release,omitempty"`
	RuntimeVersion string `json:"runtime_version,omitempty" yaml:"runtime_version,omitempty"`
	Files          []File `json:"files" yaml:"files"`
}

// BootRequirements carries compatibility constraints from checked manifests.
// It does not certify the stored bytes or qualify a boot combination.
type BootRequirements struct {
	GuestProtocol     int
	MinimumVMMVersion string
}

// Bundle owns a parsed manifest and its only supported archive representation.
// The manifest validators remain authoritative for filenames and relationships.
type Bundle struct {
	boot        BootRequirements
	description Description
	manifest    []byte
}

func (b Bundle) BootRequirements() BootRequirements { return b.boot }

func (b Bundle) Description() Description {
	result := b.description
	result.Files = append([]File(nil), result.Files...)
	return result
}

func (k Kind) ManifestName() (string, error) {
	switch k {
	case ImageKind:
		return "image.json", nil
	case KernelKind:
		return "kernel.json", nil
	case VMMKind:
		return "vmm.json", nil
	default:
		return "", fmt.Errorf("unknown artifact kind %q", k)
	}
}

func ReadBundle(directory string, kind Kind) (Bundle, error) {
	name, err := kind.ManifestName()
	if err != nil {
		return Bundle{}, err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return Bundle{}, err
	}
	defer func() { _ = root.Close() }()
	data, err := readSmall(root, name)
	if err != nil {
		return Bundle{}, err
	}
	return describeBundle(kind, data)
}

func describeBundle(kind Kind, data []byte) (Bundle, error) {
	if len(data) == 0 || len(data) > 1<<20 {
		return Bundle{}, fmt.Errorf("artifact manifest exceeds its size limit")
	}
	b := Bundle{description: Description{Kind: kind, ManifestSHA256: sum(data)}, manifest: bytes.Clone(data)}
	switch kind {
	case ImageKind:
		var manifest Manifest
		if err := decode(data, &manifest); err != nil {
			return Bundle{}, err
		}
		if err := manifest.validate(); err != nil {
			return Bundle{}, err
		}
		b.description.Architecture, b.description.GuestUser = manifest.Architecture, manifest.GuestUser
		b.boot.GuestProtocol = manifest.GuestProtocol
		for _, entry := range fileNames {
			b.description.Files = append(b.description.Files, manifest.Files[entry.role])
		}
	case KernelKind:
		var manifest KernelManifest
		if err := decode(data, &manifest); err != nil {
			return Bundle{}, err
		}
		if err := manifest.validate(); err != nil {
			return Bundle{}, err
		}
		b.description.Architecture, b.description.KernelRelease = manifest.Architecture, manifest.KernelRelease
		b.boot.MinimumVMMVersion = manifest.FirecrackerMinVersion
		for _, name := range kernelFiles {
			b.description.Files = append(b.description.Files, manifest.Files[name])
		}
	case VMMKind:
		release, err := runtimevmm.ParseManifest(data)
		if err != nil {
			return Bundle{}, err
		}
		b.description.Architecture, b.description.RuntimeVersion = release.Architecture, release.Version
		for _, file := range release.Files {
			b.description.Files = append(b.description.Files, File{Path: file.Path, SHA256: file.SHA256, Bytes: file.Bytes})
		}
	default:
		return Bundle{}, fmt.Errorf("unknown artifact kind %q", kind)
	}
	for _, file := range b.description.Files {
		limit := int64(1 << 20)
		switch file.Path {
		case "rootfs.ext4":
			limit = 8 << 30
		case "somewhere", "sw-guestd", "kernel", "firecracker", "jailer":
			limit = 256 << 20
		case "release.tgz":
			limit = 32 << 20
		case "source.tar.gz":
			limit = 1 << 30
		}
		if file.Bytes > limit {
			return Bundle{}, fmt.Errorf("artifact %s exceeds its import size limit", file.Path)
		}
	}
	return b, nil
}

// ArchiveSize is exact for WriteArchive's GNU regular-file headers and trailer.
// GNU format represents the 8 GiB bootstrap disk without PAX or sparse headers.
func (b Bundle) ArchiveSize() int64 {
	total := int64(1024 + 512 + (len(b.manifest)+511)/512*512)
	for _, file := range b.description.Files {
		total += 512 + (file.Bytes+511)/512*512
	}
	return total
}

func (b Bundle) Verify(ctx context.Context, directory string) error {
	var verified string
	switch b.description.Kind {
	case ImageKind:
		report, err := Verify(ctx, directory)
		if err != nil {
			return err
		}
		verified = report.ManifestSHA256
	case KernelKind:
		report, err := VerifyKernel(ctx, directory)
		if err != nil {
			return err
		}
		verified = report.ManifestSHA256
	case VMMKind:
		report, err := runtimevmm.Verify(ctx, directory)
		if err != nil {
			return err
		}
		verified = report.ManifestSHA256
	default:
		return fmt.Errorf("unknown artifact kind %q", b.description.Kind)
	}
	if verified != b.description.ManifestSHA256 {
		return fmt.Errorf("frozen manifest differs from the approved digest")
	}
	return nil
}

// StoredMode grants host execution only to the two roles whose complete bytes
// and metadata are approved by the embedded VMM catalog. Guest images, kernels
// and all provenance files remain non-executable host data.
func (d Description) StoredMode(name string) (os.FileMode, error) {
	manifest, err := d.Kind.ManifestName()
	if err != nil {
		return 0, err
	}
	if name == manifest || d.Kind != VMMKind {
		return 0o400, nil
	}
	release, err := runtimevmm.Approved(d.Architecture, d.RuntimeVersion)
	if err != nil {
		return 0, err
	}
	file, err := release.File(name)
	if err != nil {
		return 0, err
	}
	if file.Executable {
		return 0o555, nil
	}
	return 0o400, nil
}

// WriteArchive reads only the declared regular files. The receiver verifies the
// frozen bytes again, so changes to the source directory cannot alter admission.
// The caller must release a blocked writer when its context is cancelled.
func (b Bundle) WriteArchive(ctx context.Context, directory string, destination io.Writer) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	writer := tar.NewWriter(destination)
	name, err := b.description.Kind.ManifestName()
	if err != nil {
		return err
	}
	if err := writeHeader(writer, name, int64(len(b.manifest))); err != nil {
		return err
	}
	if _, err := writer.Write(b.manifest); err != nil {
		return err
	}
	for _, declared := range b.description.Files {
		if err := writeHeader(writer, declared.Path, declared.Bytes); err != nil {
			return err
		}
		file, err := openRegular(root, declared.Path)
		if err != nil {
			return err
		}
		err = verifyStream(ctx, file, declared, writer)
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
	}
	return writer.Close()
}

func writeHeader(writer *tar.Writer, name string, size int64) error {
	return writer.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: size, Mode: 0o600, ModTime: time.Unix(0, 0), Format: tar.FormatGNU})
}

// IncomingArchive has consumed only the first, bounded manifest member. This
// lets the runtime persist intent and reserve space before creating any files.
type IncomingArchive struct {
	Bundle
	reader *tar.Reader
	source io.Reader
}

func OpenArchive(kind Kind, approved string, source io.Reader) (*IncomingArchive, error) {
	if !digestPattern.MatchString(approved) {
		return nil, fmt.Errorf("an approved manifest SHA-256 is required")
	}
	name, err := kind.ManifestName()
	if err != nil {
		return nil, err
	}
	reader := tar.NewReader(source)
	header, err := reader.Next()
	if err != nil {
		return nil, err
	}
	if err := checkHeader(header, name, header.Size); err != nil {
		return nil, err
	}
	if header.Size <= 0 || header.Size > 1<<20 {
		return nil, fmt.Errorf("artifact manifest exceeds its size limit")
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if sum(data) != approved {
		return nil, fmt.Errorf("manifest differs from the approved SHA-256")
	}
	bundle, err := describeBundle(kind, data)
	if err != nil {
		return nil, err
	}
	return &IncomingArchive{Bundle: bundle, reader: reader, source: source}, nil
}

func checkHeader(header *tar.Header, name string, size int64) error {
	if header.Typeflag != tar.TypeReg || header.Name != name || header.Size != size || header.Format != tar.FormatGNU ||
		header.Linkname != "" || len(header.PAXRecords) != 0 {
		return fmt.Errorf("unexpected archive member, type, size or metadata for %s", name)
	}
	return nil
}

// Receive writes into an empty, private directory owned by the runtime. It
// ignores archive modes and ownership. Zero data becomes holes in regular
// files; archive-specified sparse maps, links and nested paths are forbidden.
func (a *IncomingArchive) Receive(ctx context.Context, directory string) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	folder, err := root.Open(".")
	if err != nil {
		return err
	}
	names, readErr := folder.Readdirnames(1)
	if err := folder.Close(); err != nil {
		return err
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return readErr
	}
	if len(names) != 0 {
		return fmt.Errorf("artifact staging directory must be empty")
	}
	name, err := a.description.Kind.ManifestName()
	if err != nil {
		return err
	}
	if err := receiveFile(ctx, root, name, bytes.NewReader(a.manifest), int64(len(a.manifest))); err != nil {
		return err
	}
	for _, declared := range a.description.Files {
		header, err := a.reader.Next()
		if err != nil {
			return err
		}
		if err := checkHeader(header, declared.Path, declared.Bytes); err != nil {
			return err
		}
		if err := receiveFile(ctx, root, declared.Path, a.reader, declared.Bytes); err != nil {
			return err
		}
	}
	if _, err := a.reader.Next(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("archive has extra or malformed members")
	}
	trailing, err := io.ReadAll(io.LimitReader(a.source, 1))
	if err != nil {
		return err
	}
	if len(trailing) != 0 {
		return fmt.Errorf("archive has trailing data")
	}
	return nil
}

func receiveFile(ctx context.Context, root *os.Root, name string, source io.Reader, size int64) error {
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	buffer, zero := make([]byte, 256*1024), make([]byte, 256*1024)
	var copied int64
	for copied < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := io.ReadFull(source, buffer[:min(int64(len(buffer)), size-copied)])
		if err != nil {
			return err
		}
		if bytes.Equal(buffer[:n], zero[:n]) {
			if _, err := file.Seek(int64(n), io.SeekCurrent); err != nil {
				return err
			}
		} else if _, err := file.Write(buffer[:n]); err != nil {
			return err
		}
		copied += int64(n)
	}
	if err := file.Truncate(size); err != nil {
		return err
	}
	return file.Sync()
}
