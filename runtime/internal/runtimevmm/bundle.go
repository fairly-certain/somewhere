package runtimevmm

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

type Report struct {
	ManifestSHA256    string `json:"manifest_sha256" yaml:"manifest_sha256"`
	Version           string `json:"version" yaml:"version"`
	Architecture      string `json:"architecture" yaml:"architecture"`
	Publisher         string `json:"publisher" yaml:"publisher"`
	IntegrityVerified bool   `json:"integrity_verified" yaml:"integrity_verified"`
	BootTested        bool   `json:"boot_tested" yaml:"boot_tested"`
}

// Prepare snapshots and checks the compressed archive before reading members.
// It publishes only the pinned files and their canonical manifest. No upstream
// program is executed, and no archive pathname selects a host destination.
func Prepare(ctx context.Context, architecture, archivePath, output string) (Report, error) {
	release, err := Current(architecture)
	if err != nil {
		return Report{}, err
	}
	output, err = filepath.Abs(output)
	if err != nil {
		return Report{}, err
	}
	if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
		return Report{}, fmt.Errorf("VMM output directory must not exist")
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o700); err != nil {
		return Report{}, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(output), ".sw-vmm-")
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	archive := filepath.Join(stage, "release.tgz")
	if archivePath == "" {
		if err := downloadArchive(ctx, release.Archive, archive); err != nil {
			return Report{}, err
		}
	} else {
		source, err := os.Open(archivePath)
		if err != nil {
			return Report{}, err
		}
		file, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			_ = source.Close()
			return Report{}, err
		}
		err = checkBytes(ctx, io.LimitReader(source, release.Archive.Bytes+1), release.Archive.Bytes, release.Archive.SHA256, file)
		if err := errors.Join(err, source.Close(), file.Close()); err != nil {
			return Report{}, err
		}
	}
	if err := extractPinned(ctx, archive, stage, release); err != nil {
		return Report{}, err
	}
	manifest, err := release.Manifest()
	if err != nil {
		return Report{}, err
	}
	if err := os.WriteFile(filepath.Join(stage, "vmm.json"), manifest, 0o600); err != nil { //nolint:forbidigo // ok(files): Prepare syncs vmm.json and the stage before it renames the stage
		return Report{}, err
	}
	report, err := Verify(ctx, stage)
	if err != nil {
		return Report{}, err
	}
	for _, file := range append([]File{{Path: "vmm.json"}}, release.Files...) {
		data, err := os.Open(filepath.Join(stage, file.Path))
		if err != nil {
			return Report{}, err
		}
		if err := errors.Join(data.Sync(), data.Close()); err != nil {
			return Report{}, err
		}
	}
	folder, err := os.Open(stage)
	if err != nil {
		return Report{}, err
	}
	if err := errors.Join(folder.Sync(), folder.Close()); err != nil {
		return Report{}, err
	}
	if err := os.Rename(stage, output); err != nil { //nolint:forbidigo // ok(files): the stage's files and directory are synced before this rename
		return Report{}, err
	}
	parent, err := os.Open(filepath.Dir(output))
	if err != nil {
		return Report{}, err
	}
	if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
		return Report{}, err
	}
	return report, nil
}

func downloadArchive(ctx context.Context, pin Archive, destination string) error {
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(request *http.Request, previous []*http.Request) error {
		if request.URL.Scheme != "https" || len(previous) >= 5 {
			return fmt.Errorf("unexpected VMM download redirect")
		}
		return nil
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, pin.URL, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream VMM download returned HTTP %d", response.StatusCode)
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = checkBytes(ctx, io.LimitReader(response.Body, pin.Bytes+1), pin.Bytes, pin.SHA256, file)
	return errors.Join(err, file.Close())
}

func extractPinned(ctx context.Context, archive, directory string, release Release) error {
	source, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	compressed, err := gzip.NewReader(source)
	if err != nil {
		return err
	}
	defer func() { _ = compressed.Close() }()
	reader := tar.NewReader(io.LimitReader(compressed, 128<<20))
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	wanted := make(map[string]File)
	for _, file := range release.Files {
		if file.ArchivePath != "" {
			wanted[file.ArchivePath] = file
		}
	}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		file, ok := wanted[header.Name]
		if !ok {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size != file.Bytes {
			return fmt.Errorf("pinned VMM archive member has unexpected type or size")
		}
		target, err := root.OpenFile(file.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		err = checkBytes(ctx, reader, file.Bytes, file.SHA256, target)
		if err := errors.Join(err, target.Close()); err != nil {
			return err
		}
		delete(wanted, header.Name)
	}
	if len(wanted) != 0 {
		return fmt.Errorf("pinned VMM archive is missing required members")
	}
	return nil
}

// Verify checks immutable upstream identities and Linux ELF properties. Its
// result says nothing about KVM, jailer setup or application compatibility.
func Verify(ctx context.Context, directory string) (Report, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = root.Close() }()
	manifest, err := openRegular(root, "vmm.json")
	if err != nil {
		return Report{}, err
	}
	data, readErr := io.ReadAll(io.LimitReader(manifest, (1<<20)+1))
	if err := errors.Join(readErr, manifest.Close()); err != nil {
		return Report{}, err
	}
	release, err := ParseManifest(data)
	if err != nil {
		return Report{}, err
	}
	for _, expected := range release.Files {
		file, err := openRegular(root, expected.Path)
		if err != nil {
			return Report{}, err
		}
		err = checkBytes(ctx, file, expected.Bytes, expected.SHA256, nil)
		if err == nil && expected.Executable {
			err = verifyStaticELF(file, release.Architecture)
		}
		if err := errors.Join(err, file.Close()); err != nil {
			return Report{}, fmt.Errorf("%s: %w", expected.Path, err)
		}
	}
	return Report{ManifestSHA256: digest(data), Version: release.Version, Architecture: release.Architecture, Publisher: "embedded-upstream-catalog", IntegrityVerified: true}, nil
}

func verifyStaticELF(source *os.File, architecture string) error {
	image, err := elf.NewFile(source)
	if err != nil {
		return err
	}
	machine := elf.EM_X86_64
	if architecture == "arm64" {
		machine = elf.EM_AARCH64
	}
	if image.Class != elf.ELFCLASS64 || image.Data != elf.ELFDATA2LSB || image.Machine != machine || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
		return fmt.Errorf("VMM executable format or architecture mismatch")
	}
	for _, program := range image.Progs {
		if program.Type == elf.PT_INTERP {
			return fmt.Errorf("VMM host executable requires a dynamic interpreter")
		}
	}
	needed, err := image.DynString(elf.DT_NEEDED)
	if err != nil {
		return err
	}
	if len(needed) != 0 {
		return fmt.Errorf("VMM host executable requires shared libraries")
	}
	return nil
}

func openRegular(root *os.Root, name string) (*os.File, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("VMM member must be a regular file")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, fmt.Errorf("VMM member changed while opening")
	}
	return file, nil
}

func checkBytes(ctx context.Context, source io.Reader, size int64, expected string, mirror io.Writer) error {
	hash := sha256.New()
	var writer io.Writer = hash
	if mirror != nil {
		writer = io.MultiWriter(hash, mirror)
	}
	buffer := make([]byte, 256*1024)
	var count int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := source.Read(buffer)
		if n > 0 {
			count += int64(n)
			if count > size {
				return fmt.Errorf("VMM file exceeds its approved size")
			}
			if _, err := writer.Write(buffer[:n]); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	if count != size || hex.EncodeToString(hash.Sum(nil)) != expected {
		return fmt.Errorf("VMM file differs from its approved size or SHA-256")
	}
	return nil
}
