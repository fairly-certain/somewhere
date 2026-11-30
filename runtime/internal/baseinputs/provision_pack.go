package baseinputs

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/repository"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
	"golang.org/x/sys/unix"
)

const (
	provisionArchiveLimit = 64 << 20
	guestProgramName      = "guest/workload-guest"
	provisionPinDirectory = "etc/somewhere/base-packs"
)

// ProvisionPack is the immutable identity of an approved external recipe.
type ProvisionPack struct {
	ArchiveSHA256 string `json:"archive_sha256" yaml:"archive_sha256"`
	ArchiveBytes  int64  `json:"archive_bytes" yaml:"archive_bytes"`
	GuestSHA256   string `json:"guest_sha256" yaml:"guest_sha256"`
}

func (p ProvisionPack) valid() bool {
	return digestPattern.MatchString(p.ArchiveSHA256) && p.ArchiveBytes > 0 &&
		p.ArchiveBytes <= provisionArchiveLimit && digestPattern.MatchString(p.GuestSHA256)
}

func sameProvisionPack(a, b *ProvisionPack) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// ProvisionSource names the host archive and the bytes frozen at preflight.
// Only its identity travels to the runtime and guest.
type ProvisionSource struct {
	Path string        `json:"path" yaml:"path"`
	Pack ProvisionPack `json:"pack" yaml:"pack"`
}

// LoadProvisionSource reads and checks a plain, bounded Linux provisioning archive.
func LoadProvisionSource(path string) (ProvisionSource, error) {
	raw, err := readProvisionArchive(path)
	if err != nil {
		return ProvisionSource{}, err
	}
	catalog, guest, err := inspectProvision(bytes.NewReader(raw), true)
	if err != nil {
		return ProvisionSource{}, err
	}
	if _, err := parseRepositoryCatalog(catalog); err != nil {
		return ProvisionSource{}, err
	}
	return ProvisionSource{Path: path, Pack: ProvisionPack{ArchiveSHA256: sum(raw), ArchiveBytes: int64(len(raw)), GuestSHA256: guest}}, nil
}

func readProvisionArchive(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("firecracker.base.provision_archive must be a clean absolute path")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > provisionArchiveLimit {
		return nil, errors.New("external provisioning archive must be a regular file no larger than 64 MiB")
	}
	raw, err := io.ReadAll(io.LimitReader(file, provisionArchiveLimit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != info.Size() {
		return nil, errors.New("external provisioning archive size changed while reading")
	}
	return raw, nil
}

func (s ProvisionSource) read() ([]byte, error) {
	raw, err := readProvisionArchive(s.Path)
	if err != nil {
		return nil, err
	}
	if !s.Pack.valid() || s.Pack.ArchiveBytes != int64(len(raw)) || s.Pack.ArchiveSHA256 != sum(raw) {
		return nil, errors.New("external provisioning archive differs from the original application base intent")
	}
	return raw, nil
}

func captureRecipe(source *ProvisionSource) ([]byte, []byte, repository.Manifest, error) {
	if source == nil {
		catalog, parsed, err := loadRepositoryCatalog()
		if err != nil {
			return nil, nil, repository.Manifest{}, err
		}
		raw, err := provisionArchive()
		return raw, catalog, parsed, err
	}
	raw, err := source.read()
	if err != nil {
		return nil, nil, repository.Manifest{}, err
	}
	catalog, guest, err := inspectProvision(bytes.NewReader(raw), true)
	if err != nil {
		return nil, nil, repository.Manifest{}, err
	}
	if guest != source.Pack.GuestSHA256 {
		return nil, nil, repository.Manifest{}, errors.New("workload guest helper differs from the original application base intent")
	}
	parsed, err := parseRepositoryCatalog(catalog)
	return raw, catalog, parsed, err
}

// CheckProvisionPin requires an administrator's approval of the exact recipe.
func CheckProvisionPin(pack ProvisionPack) error {
	if !pack.valid() {
		return errors.New("invalid external provisioning pack identity")
	}
	if err := checkProvisionPin("/", pack.ArchiveSHA256); err != nil {
		return fmt.Errorf("external provisioning archive %s requires a root-approved pin under /%s: %w", pack.ArchiveSHA256, provisionPinDirectory, err)
	}
	return nil
}

func checkProvisionPin(rootPath, digest string) error {
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	var prefix string
	for _, component := range strings.Split(provisionPinDirectory, "/") {
		prefix = filepath.Join(prefix, component)
		if err := checkPinEntry(root, prefix, true); err != nil {
			return err
		}
	}
	return checkPinEntry(root, filepath.Join(provisionPinDirectory, digest), false)
}

func checkPinEntry(root *os.Root, path string, directory bool) error {
	flags := os.O_RDONLY | unix.O_NONBLOCK
	if directory {
		flags |= unix.O_DIRECTORY
	}
	file, err := strictfile.Open(root, path, flags, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 ||
		(directory && !info.IsDir()) ||
		(!directory && (info.Mode() != 0o644 || info.Size() != 0 || stat.Nlink != 1)) {
		return fmt.Errorf("unsafe owner, mode or type for external provisioning pin path %s", path)
	}
	return nil
}

func checkGuestProgram(raw []byte) error {
	program, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("read workload guest ELF: %w", err)
	}
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	if want == elf.EM_NONE || program.Class != elf.ELFCLASS64 || program.Data != elf.ELFDATA2LSB ||
		(program.OSABI != elf.ELFOSABI_NONE && program.OSABI != elf.ELFOSABI_LINUX) ||
		program.Machine != want || (program.Type != elf.ET_EXEC && program.Type != elf.ET_DYN) || program.Entry == 0 {
		return errors.New("workload guest helper must be a native 64-bit Linux executable")
	}
	entryLoaded := false
	for _, segment := range program.Progs {
		if segment.Type == elf.PT_INTERP {
			return errors.New("workload guest helper must be statically linked")
		}
		entryLoaded = entryLoaded || segment.Type == elf.PT_LOAD && segment.Flags&elf.PF_X != 0 &&
			program.Entry >= segment.Vaddr && program.Entry-segment.Vaddr < segment.Filesz
	}
	if !entryLoaded {
		return errors.New("workload guest helper entry point is not in an executable segment")
	}
	libraries, err := program.ImportedLibraries()
	if err != nil || len(libraries) != 0 {
		return errors.Join(errors.New("workload guest helper must have no dynamic dependencies"), err)
	}
	return nil
}
