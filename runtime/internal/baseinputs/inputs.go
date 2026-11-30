// Package baseinputs captures committed application inputs without developer
// working trees, ignored files, Git hooks or host authentication configuration.
package baseinputs

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/runtime/internal/repository"
	"golang.org/x/sys/unix"
)

const manifestName = "inputs.json"
const planName = "input-plan.json"
const provisionName = "provision.tar"
const fileLimit int64 = 8 << 30
const totalLimit int64 = 32 << 30

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var commitPattern = regexp.MustCompile(`^([a-f0-9]{40}|[a-f0-9]{64})$`)
var repositoryPathPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$`)
var branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)

// Revision selects one default-branch commit. The plan, rather than a mutable
// source ref, is authoritative once capture begins.
type Revision struct {
	Path   string `json:"path" yaml:"path"`
	Branch string `json:"branch" yaml:"branch"`
	Commit string `json:"commit" yaml:"commit"`
}

// Delivery names how a builder receives a plan's pinned commits. A schema 1
// plan predates the choice and delivers by bundles.
type Delivery string

const (
	// DeliverMirror captures no repository bytes: the builder fetches each
	// pinned commit without blobs from the host's Git mirror service over the
	// Forge bridge, and fetches blobs from it on demand.
	DeliverMirror Delivery = "mirror"
	// DeliverBundles captures one full-history bundle per repository, for a
	// host whose mirror service does not answer. It is chosen explicitly.
	DeliverBundles Delivery = "bundles"
)

// ParseDelivery reads an operator's choice of delivery.
func ParseDelivery(value string) (Delivery, error) {
	switch Delivery(value) {
	case DeliverMirror, DeliverBundles:
		return Delivery(value), nil
	}
	return "", fmt.Errorf("input delivery must be %s or %s, not %q", DeliverMirror, DeliverBundles, value)
}

// Plan freezes the inputs. Its digest, through the manifest, is a function of
// the pinned commits, the provisioning recipe's digest and the delivery.
type Plan struct {
	Schema             int            `json:"schema" yaml:"schema"`
	GitLabBaseURL      string         `json:"gitlab_base_url" yaml:"gitlab_base_url"`
	RepositoryManifest string         `json:"repository_manifest" yaml:"repository_manifest"`
	ProvisionSHA256    string         `json:"provision_sha256" yaml:"provision_sha256"`
	Delivery           Delivery       `json:"delivery,omitempty" yaml:"delivery,omitempty"`
	MirrorURL          string         `json:"mirror_url,omitempty" yaml:"mirror_url,omitempty"`
	Repositories       []Revision     `json:"repositories" yaml:"repositories"`
	Pack               *ProvisionPack `json:"pack,omitempty" yaml:"pack,omitempty"`
}

// Delivered is the plan's delivery; a schema 1 plan carries bundles.
func (p Plan) Delivered() Delivery {
	if p.Schema == 1 {
		return DeliverBundles
	}
	return p.Delivery
}

// bundles is how many repository bundles the plan's input set carries.
func (p Plan) bundles() int {
	if p.Delivered() == DeliverBundles {
		return len(p.Repositories)
	}
	return 0
}

// remotes are entry's GitLab origin and, for mirror delivery, the mirror the
// builder fetches it from. The mirror is empty for a bundle.
func (p Plan) remotes(entry repository.Entry) (string, string) {
	origin := p.GitLabBaseURL + "/" + entry.GitLabPath + ".git"
	if p.Delivered() != DeliverMirror {
		return origin, ""
	}
	return origin, p.MirrorURL + "/" + entry.GitLabPath + ".git"
}

// MirrorURL is the base URL guests fetch the host's mirrors from: the Forge
// bridge address on the Git protocol's port.
func MirrorURL(bridgeAddress string) string { return "git://" + bridgeAddress }

// ValidateMirrorURL accepts git://<IPv4 address>[:port] and nothing else: the
// mirror service listens on the bridge address, which a builder reaches
// without name resolution.
func ValidateMirrorURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "git" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" || value != "git://"+parsed.Host {
		return fmt.Errorf("the mirror URL must be git://<bridge address>[:port], not %q", value)
	}
	if address, err := netip.ParseAddr(parsed.Hostname()); err != nil || !address.Is4() {
		return fmt.Errorf("the mirror URL must name the bridge's IPv4 address, not %q", parsed.Hostname())
	}
	if port := parsed.Port(); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
			return fmt.Errorf("the mirror URL has an invalid port %q", port)
		}
	}
	return nil
}

// CheckMirrorHost refuses mirror delivery from any host but the builder's: a
// guest reaches the mirror service at its host alias, the bridge address.
func CheckMirrorHost(plan Plan, hostAlias string) error {
	if plan.Delivered() != DeliverMirror {
		return nil
	}
	parsed, err := url.Parse(plan.MirrorURL)
	if err != nil || parsed.Hostname() != hostAlias {
		return fmt.Errorf("the inputs deliver from the mirror at %s, but the builder reaches its host at %s", plan.MirrorURL, hostAlias)
	}
	return nil
}

type File struct {
	Name   string `json:"name" yaml:"name"`
	Bytes  int64  `json:"bytes" yaml:"bytes"`
	SHA256 string `json:"sha256" yaml:"sha256"`
}

type Manifest struct {
	Schema int    `json:"schema" yaml:"schema"`
	Files  []File `json:"files" yaml:"files"`
}

// Checked identifies input bytes only. It certifies no prepared database,
// toolchain installation, workload result or publishable application base.
type Checked struct {
	ManifestSHA256 string `json:"manifest_sha256" yaml:"manifest_sha256"`
	Plan           Plan   `json:"plan" yaml:"plan"`
	Files          []File `json:"files" yaml:"files"`
	TotalBytes     int64  `json:"total_bytes" yaml:"total_bytes"`
}

func sum(data []byte) string      { digest := sha256.Sum256(data); return hex.EncodeToString(digest[:]) }
func bundleName(index int) string { return fmt.Sprintf("repo-%03d.bundle", index) }

// ValidateGitLabSource checks the canonical host source used by input capture.
func ValidateGitLabSource(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "ssh" || parsed.Hostname() == "" || parsed.User == nil || parsed.User.Username() != "git" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawPath != "" || strings.ContainsAny(value, "\x00\r\n\t ") || strings.HasSuffix(value, "/") {
		return errors.New("GitLab base must be a canonical ssh://git@host[:port] URL without credentials")
	}
	if _, present := parsed.User.Password(); present || parsed.Path != "" {
		return errors.New("GitLab base cannot contain a password or repository path")
	}
	return nil
}

func validatePlan(plan Plan) ([]repository.Entry, error) {
	if plan.Schema != 1 && plan.Schema != 2 || ValidateGitLabSource(plan.GitLabBaseURL) != nil || !digestPattern.MatchString(plan.ProvisionSHA256) {
		return nil, errors.New("invalid application input plan")
	}
	if plan.Pack != nil && (plan.Schema != 2 || !plan.Pack.valid() || plan.Pack.ArchiveSHA256 != plan.ProvisionSHA256) {
		return nil, errors.New("invalid external provisioning pack in application input plan")
	}
	switch {
	case plan.Schema == 1 && plan.Delivery == "" && plan.MirrorURL == "":
	case plan.Schema == 2 && plan.Delivery == DeliverBundles && plan.MirrorURL == "":
	case plan.Schema == 2 && plan.Delivery == DeliverMirror:
		if err := ValidateMirrorURL(plan.MirrorURL); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("the input plan must name one delivery: mirror with its URL, or bundles")
	}
	catalog, err := parseRepositoryCatalog([]byte(plan.RepositoryManifest))
	if err != nil {
		return nil, err
	}
	entries := catalog.Entries()
	if len(entries) != len(plan.Repositories) {
		return nil, errors.New("input plan does not cover its repository catalog")
	}
	for i, entry := range entries {
		revision := plan.Repositories[i]
		if entry.Path != revision.Path || !branchPattern.MatchString(revision.Branch) || strings.Contains(revision.Branch, "..") || strings.HasSuffix(revision.Branch, "/") || !commitPattern.MatchString(revision.Commit) {
			return nil, errors.New("invalid repository revision or destination")
		}
	}
	return entries, nil
}

func decode(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("expected one input JSON document")
	}
	return nil
}

func privateDirectory(directory string) (*os.Root, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, errors.New("input directory must be a clean absolute path")
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0o700 || !ok || int64(stat.Uid) != int64(os.Getuid()) {
		return nil, errors.New("input directory must be owned and private, without a symlink")
	}
	return os.OpenRoot(directory)
}

func openFile(root *os.Root, name string, mode os.FileMode) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode().Perm() != mode || !ok || int64(stat.Uid) != int64(os.Getuid()) || stat.Nlink != 1 {
			err = errors.New("input file must be owned, regular and unlinked elsewhere")
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func readSmall(root *os.Root, name string) ([]byte, error) {
	file, err := openFile(root, name, 0o400)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if len(data) > 1<<20 {
		return nil, errors.New("input metadata exceeds its limit")
	}
	return data, err
}

func hashFile(ctx context.Context, root *os.Root, name string) (File, error) {
	file, err := openFile(root, name, 0o400)
	if err != nil {
		return File{}, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return File{}, err
	}
	if info.Size() <= 0 || info.Size() > fileLimit {
		return File{}, errors.New("input file exceeds its size limit")
	}
	hash := sha256.New()
	buffer := make([]byte, 256<<10)
	var copied int64
	for {
		if err := ctx.Err(); err != nil {
			return File{}, err
		}
		n, err := file.Read(buffer)
		if n > 0 {
			_, _ = hash.Write(buffer[:n])
			copied += int64(n)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return File{}, err
		}
	}
	after, err := file.Stat()
	if err != nil || copied != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return File{}, errors.New("input file changed while hashing")
	}
	return File{Name: name, Bytes: copied, SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func syncRoot(root *os.Root) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return file.Sync()
}

// A pending name is reserved scratch for this one file. A process death after
// linking publication can leave two links to the same owned inode; recover it
// before requiring the published file's normal single-link state.
func clearPending(root *os.Root, name string) error {
	pending := name + ".pending"
	info, err := root.Lstat(pending)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || int64(stat.Uid) != int64(os.Getuid()) || stat.Nlink > 2 {
		return errors.New("unexpected pending input file")
	}
	if stat.Nlink == 2 {
		target, err := root.Lstat(name)
		if err != nil || !os.SameFile(info, target) {
			return errors.New("pending input has an unrelated hard link")
		}
	}
	if err := root.Remove(pending); err != nil {
		return err
	}
	return syncRoot(root)
}

func publishFile(root *os.Root, name string, input io.Reader) error {
	if err := clearPending(root, name); err != nil {
		return err
	}
	if _, err := root.Lstat(name); err == nil {
		return errors.New("input file already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pending := name + ".pending"
	file, err := root.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	written, err := io.Copy(file, io.LimitReader(input, fileLimit+1))
	if err != nil {
		return err
	}
	if written <= 0 || written > fileLimit {
		return errors.New("input output exceeds its limit")
	}
	if err := errors.Join(file.Chmod(0o400), file.Sync()); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := root.Link(pending, name); err != nil {
		return err
	}
	if err := root.Remove(pending); err != nil {
		return err
	}
	return syncRoot(root)
}

func saveJSON(root *os.Root, name string, value any) error {
	_, err := saveJSONBytes(root, name, value)
	return err
}

// Return the exact bytes published by the one JSON owner.
func saveJSONBytes(root *os.Root, name string, value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if err := publishFile(root, name, bytes.NewReader(data)); err != nil {
		return nil, err
	}
	return data, nil
}

// lock waits at most lockWait for name and names its holder when it gives up.
func lock(ctx context.Context, root *os.Root, name string) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !ok || int64(stat.Uid) != int64(os.Getuid()) || stat.Nlink != 1 || info.Size() != 0 {
		_ = file.Close()
		return nil, errors.New("invalid input capture lock")
	}
	if err := acquireLock(ctx, file, name, lockWait(), os.Stderr); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

var repositoryManifestBytes = func() ([]byte, error) {
	return append([]byte(nil), assets.RepositoryManifest...), nil
}

// CheckRepositoryCatalog checks the source catalog before reserving a builder.
func CheckRepositoryCatalog() error {
	_, _, err := loadRepositoryCatalog()
	return err
}

func loadRepositoryCatalog() ([]byte, repository.Manifest, error) {
	data, err := repositoryManifestBytes()
	if err != nil {
		return nil, repository.Manifest{}, err
	}
	catalog, err := parseRepositoryCatalog(data)
	if err != nil {
		return nil, repository.Manifest{}, err
	}
	return data, catalog, nil
}

func parseRepositoryCatalog(data []byte) (repository.Manifest, error) {
	catalog, err := repository.ParseManifest(data)
	if err != nil {
		return repository.Manifest{}, err
	}
	if catalog.Len() == 0 {
		return repository.Manifest{}, errors.New("the base refresh runtime has no application repository catalog")
	}
	if catalog.Len() > 256 {
		return repository.Manifest{}, errors.New("application repository catalog exceeds 256 entries")
	}
	entries := catalog.Entries()
	for i, entry := range entries {
		first, _, _ := strings.Cut(entry.Path, "/")
		if !repositoryPathPattern.MatchString(entry.GitLabPath) || strings.Contains(entry.Path, "\\") {
			return repository.Manifest{}, errors.New("invalid repository path")
		}
		for _, segment := range strings.Split(entry.Path, "/") {
			if strings.HasPrefix(segment, ".") {
				return repository.Manifest{}, errors.New("repository destination contains a reserved component")
			}
		}
		if !slices.Contains([]string{"backends", "frontends", "infrastructure"}, first) {
			return repository.Manifest{}, errors.New("invalid repository revision or destination")
		}
		for _, previous := range entries[:i] {
			if strings.HasPrefix(entry.Path, previous.Path+"/") || strings.HasPrefix(previous.Path, entry.Path+"/") {
				return repository.Manifest{}, errors.New("repository destinations overlap")
			}
		}
	}
	return catalog, nil
}

func provisionArchive() ([]byte, error) {
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	err := fs.WalkDir(assets.ProvisionBundle, "provision", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := assets.ProvisionBundle.ReadFile(name)
		if err != nil {
			return err
		}
		mode := int64(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		header := &tar.Header{Name: strings.TrimPrefix(name, "provision/"), Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(data)), Format: tar.FormatGNU}
		if err := writer.WriteHeader(header); err != nil {
			return err
		}
		_, err = writer.Write(data)
		return err
	})
	if err == nil {
		manifest, mErr := repositoryManifestBytes()
		if mErr != nil {
			err = mErr
		} else {
			header := &tar.Header{Name: "guest/repos.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(manifest)), Format: tar.FormatGNU}
			if wErr := writer.WriteHeader(header); wErr != nil {
				err = wErr
			} else {
				_, err = writer.Write(manifest)
			}
		}
	}
	if err := errors.Join(err, writer.Close()); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func checkProvision(root *os.Root, plan Plan) error {
	file, err := openFile(root, provisionName, 0o400)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	catalog, guest, err := inspectProvision(file, plan.Pack != nil)
	if err != nil {
		return err
	}
	if string(catalog) != plan.RepositoryManifest {
		return errors.New("provisioning repository catalog differs from input plan")
	}
	if plan.Pack != nil && guest != plan.Pack.GuestSHA256 {
		return errors.New("workload guest helper differs from input plan")
	}
	return nil
}

func inspectProvision(input io.Reader, external bool) ([]byte, string, error) {
	reader := tar.NewReader(input)
	seen := map[string]bool{}
	var total int64
	var catalog []byte
	var guest string
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", err
		}
		name := header.Name
		first, _, _ := strings.Cut(name, "/")
		if header.Typeflag != tar.TypeReg || header.Format != tar.FormatGNU || header.Uid != 0 || header.Gid != 0 || header.Uname != "" || header.Gname != "" || !slices.Contains([]string{"guest", "docs"}, first) || !fs.ValidPath(name) || path.Clean(name) != name || strings.Contains(name, "\\") || seen[name] || len(seen) > 4096 || header.Size < 0 || header.Size > 16<<20 || header.Linkname != "" || len(header.PAXRecords) != 0 || header.Mode != 0o644 && header.Mode != 0o755 {
			return nil, "", errors.New("unsafe provisioning archive member")
		}
		seen[name] = true
		total += header.Size
		if total > provisionArchiveLimit {
			return nil, "", errors.New("provisioning archive exceeds its limit")
		}
		if name == "guest/repos.txt" {
			if header.Size > 512<<10 {
				return nil, "", errors.New("provisioning repository catalog exceeds its byte limit")
			}
			catalog, err = io.ReadAll(reader)
			if err != nil {
				return nil, "", err
			}
		}
		if external && name == guestProgramName {
			if header.Mode != 0o755 {
				return nil, "", errors.New("workload guest helper must have mode 0755")
			}
			data, err := io.ReadAll(reader)
			if err != nil {
				return nil, "", err
			}
			if err := checkGuestProgram(data); err != nil {
				return nil, "", err
			}
			guest = sum(data)
		}
		if external && name == "guest/toolchains.json" {
			pins, err := assets.ProvisionBundle.ReadFile("provision/guest/toolchains.json")
			if err != nil {
				return nil, "", err
			}
			data, err := io.ReadAll(reader)
			if err != nil {
				return nil, "", err
			}
			if !bytes.Equal(data, pins) {
				return nil, "", errors.New("external provisioning toolchain pins differ from the runtime's version checks")
			}
		}
	}
	if !seen["guest/repos.txt"] || !seen["guest/provision.sh"] ||
		(external && (guest == "" || !seen["guest/toolchains.json"])) {
		return nil, "", errors.New("provisioning inputs are incomplete")
	}
	return catalog, guest, nil
}

func checkCaptureNames(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	names, err := directory.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		base := strings.TrimSuffix(name, ".pending")
		if name == "capture.lock" || base == manifestName || base == planName || base == provisionName {
			continue
		}
		number := strings.TrimSuffix(strings.TrimPrefix(base, "repo-"), ".bundle")
		index, err := strconv.Atoi(number)
		if err != nil || index < 0 || index >= 256 || base != bundleName(index) {
			return errors.New("input capture directory contains unrelated files")
		}
	}
	return nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}

func ordinaryUser() error {
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() {
		return errors.New("application input commands require an ordinary login, without sudo")
	}
	return nil
}
