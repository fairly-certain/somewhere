package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

const (
	ManifestFilename          = "release-manifest.json"
	ManifestSignatureFilename = "release-manifest.sig"
	ManifestSchemaVersion     = 2
	ReleaseNamespace          = "sw-release"
	DevReleaseNamespace       = "sw-dev-release"

	ChannelLocal  = "local"
	ChannelCanary = "canary"
	ChannelBeta   = "beta"
	ChannelStable = "stable"
)

// ReleaseManifest is the Schema v2 release manifest describing a full Forge host release unit.
type ReleaseManifest struct {
	BuildVersion  string                     `json:"build_version,omitempty" yaml:"build_version,omitempty"` // Embedded CLI version, retained on promotion.
	SchemaVersion int                        `json:"schema_version" yaml:"schema_version"`
	Version       string                     `json:"version" yaml:"version"`
	Channel       string                     `json:"channel" yaml:"channel"`
	Commit        string                     `json:"commit" yaml:"commit"`
	Dirty         bool                       `json:"dirty,omitempty" yaml:"dirty,omitempty"`
	BuildDate     string                     `json:"build_date" yaml:"build_date"`
	Protocols     ProtocolRanges             `json:"protocols" yaml:"protocols"`
	Platforms     map[string]PlatformRelease `json:"platforms" yaml:"platforms"`
	Clients       map[string]ClientRelease   `json:"clients,omitempty" yaml:"clients,omitempty"`
}

// ProtocolRanges records the min/max protocol versions spoken by the release unit.
type ProtocolRanges struct {
	DaemonAPI    VersionRange `json:"daemon_api" yaml:"daemon_api"`
	BundleRPC    VersionRange `json:"bundle_rpc" yaml:"bundle_rpc"`
	GuestControl VersionRange `json:"guest_control" yaml:"guest_control"`
	Federation   VersionRange `json:"federation" yaml:"federation"`
}

// VersionRange is an inclusive minimum/maximum protocol version pair.
type VersionRange struct {
	Min int `json:"min" yaml:"min"`
	Max int `json:"max" yaml:"max"`
}

// PlatformRelease holds the components shipped for a single OS/architecture platform.
type PlatformRelease struct {
	Components map[string]ComponentRelease   `json:"components" yaml:"components"`
	Bundles    map[string]BundleReleaseEntry `json:"bundles,omitempty" yaml:"bundles,omitempty"`
}

// BundleReleaseEntry describes an optional staged first-party bundle shipped alongside
// a platform's host components in release-manifest.json.
type BundleReleaseEntry struct {
	Bundle           string `json:"bundle" yaml:"bundle"`
	Version          string `json:"version" yaml:"version"`
	Digest           string `json:"digest" yaml:"digest"` // sha256:... of manifest.json
	Archive          string `json:"archive,omitempty" yaml:"archive,omitempty"`
	ArchiveSHA256    string `json:"archive_sha256,omitempty" yaml:"archive_sha256,omitempty"`
	ExecutableName   string `json:"executable_name,omitempty" yaml:"executable_name,omitempty"`
	ExecutableSHA256 string `json:"executable_sha256,omitempty" yaml:"executable_sha256,omitempty"`
	Size             int64  `json:"size,omitempty" yaml:"size,omitempty"`
}

// ComponentRelease describes a single binary component in a release.
type ComponentRelease struct {
	Archive       string `json:"archive,omitempty" yaml:"archive,omitempty"`
	ArchiveSHA256 string `json:"archive_sha256,omitempty" yaml:"archive_sha256,omitempty"`
	Binary        string `json:"binary" yaml:"binary"`
	BinarySHA256  string `json:"binary_sha256" yaml:"binary_sha256"`
	Size          int64  `json:"size" yaml:"size"`
	Privileged    bool   `json:"privileged" yaml:"privileged"`
}

// ClientRelease describes an optional companion desktop/GUI client artifact.
type ClientRelease struct {
	Version       string `json:"version" yaml:"version"`
	Archive       string `json:"archive" yaml:"archive"`
	ArchiveSHA256 string `json:"archive_sha256" yaml:"archive_sha256"`
	Appcast       string `json:"appcast,omitempty" yaml:"appcast,omitempty"`
	MinDaemonAPI  int    `json:"min_daemon_api,omitempty" yaml:"min_daemon_api,omitempty"`
}

// ComponentSpec defines an expected component in the canonical host release unit inventory.
type ComponentSpec struct {
	Name       string `json:"name" yaml:"name"`
	Privileged bool   `json:"privileged" yaml:"privileged"`
	IsGo       bool   `json:"is_go" yaml:"is_go"`
}

// WriteManifestOptions configures release-manifest.json generation.
type WriteManifestOptions struct {
	Dir        string `json:"dir" yaml:"dir"`
	Layout     string `json:"layout" yaml:"layout"`
	Version    string `json:"version" yaml:"version"`
	Channel    string `json:"channel" yaml:"channel"`
	Commit     string `json:"commit" yaml:"commit"`
	Dirty      bool   `json:"dirty,omitempty" yaml:"dirty,omitempty"`
	BuildDate  string `json:"build_date" yaml:"build_date"`
	Out        string `json:"out" yaml:"out"`
	MacApp     string `json:"mac_app,omitempty" yaml:"mac_app,omitempty"`
	MacAppcast string `json:"mac_appcast,omitempty" yaml:"mac_appcast,omitempty"`
}

// HostComponents returns the canonical host release unit inventory for platform.
func HostComponents(platform string) []ComponentSpec {
	switch platform {
	case "linux-amd64", "linux-arm64":
		return []ComponentSpec{
			{Name: "somewhere", IsGo: true},
			{Name: "sw", IsGo: true},
			{Name: "sw-netd", IsGo: true},
			{Name: "sw-vpnd", IsGo: true},
			{Name: "sw-machined", Privileged: true, IsGo: true},
			{Name: "swd"},
			{Name: "sw-broker"},
			{Name: "sw-conform"},
			{Name: "sw-guestd"},
			{Name: "sw-kind-docker"},
		}
	case "darwin-arm64":
		return []ComponentSpec{
			{Name: "somewhere", IsGo: true},
			{Name: "sw", IsGo: true},
			{Name: "sw-netd", IsGo: true},
			{Name: "sw-vpnd", IsGo: true},
			{Name: "sw-machined", IsGo: true},
			{Name: "swd"},
			{Name: "sw-broker"},
			{Name: "sw-conform"},
		}
	default:
		return nil
	}
}

// IsGoComponent reports whether componentName is a Go binary whose vcs.revision can be read.
func IsGoComponent(componentName string) bool {
	switch componentName {
	case "somewhere", "sw", "sw-netd", "sw-vpnd", "sw-machined":
		return true
	default:
		return false
	}
}

// DefaultProtocols returns the Stage 0 protocol ranges.
func DefaultProtocols() ProtocolRanges {
	return ProtocolRanges{
		DaemonAPI:    VersionRange{Min: 8, Max: 8},
		BundleRPC:    VersionRange{Min: 1, Max: 1},
		GuestControl: VersionRange{Min: 1, Max: 1},
		Federation:   VersionRange{Min: 1, Max: 1},
	}
}

// CanonicalizeManifest returns the RFC 8785 canonical JSON, sha256:<hex> digest, and 12-hex suffix.
func CanonicalizeManifest(raw []byte) ([]byte, string, string, error) {
	canonical, err := kernel.Canonicalize(raw)
	if err != nil {
		return nil, "", "", clierror.New("SW_UPDATE_MANIFEST_INVALID", "release manifest is not valid canonical JSON").WithCause(err)
	}
	digest, err := kernel.DigestOf(canonical)
	if err != nil {
		return nil, "", "", clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot digest release manifest").WithCause(err)
	}
	hexPart := strings.TrimPrefix(string(digest), "sha256:")
	if len(hexPart) < 12 {
		return nil, "", "", clierror.New("SW_UPDATE_MANIFEST_INVALID", "manifest digest is malformed")
	}
	return canonical, string(digest), hexPart[:12], nil
}

// ParseReleaseManifest canonicalizes raw JSON, decodes Schema v2 (ignoring unknown fields
// for N+1 forward compatibility), validates required fields, and returns the manifest,
// canonical JSON bytes, full digest, and 12-hex directory suffix.
func ParseReleaseManifest(raw []byte) (ReleaseManifest, []byte, string, string, error) {
	canonical, digest, digest12, err := CanonicalizeManifest(raw)
	if err != nil {
		return ReleaseManifest{}, nil, "", "", err
	}
	var manifest ReleaseManifest
	if err := json.Unmarshal(canonical, &manifest); err != nil {
		return ReleaseManifest{}, nil, "", "", clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot decode release manifest").WithCause(err)
	}
	if manifest.SchemaVersion != ManifestSchemaVersion {
		return ReleaseManifest{}, nil, "", "", clierror.New("SW_UPDATE_MANIFEST_VERSION", fmt.Sprintf("unsupported release manifest schema version %d (expected %d)", manifest.SchemaVersion, ManifestSchemaVersion))
	}
	if err := validateManifestMetadata(manifest); err != nil {
		return ReleaseManifest{}, nil, "", "", err
	}
	return manifest, canonical, digest, digest12, nil
}

func validateManifestMetadata(manifest ReleaseManifest) error {
	switch manifest.Channel {
	case ChannelLocal, ChannelCanary, ChannelBeta, ChannelStable:
	default:
		return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("invalid release channel %q", manifest.Channel))
	}
	if manifest.Version == "" {
		return clierror.New("SW_UPDATE_MANIFEST_INVALID", "release manifest version is empty")
	}
	if manifest.Channel == ChannelStable && !version.IsStableRelease(manifest.Version) {
		return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("stable release manifest version %q is not a canonical semver tag", manifest.Version))
	}
	if manifest.Channel == ChannelBeta && !version.IsBetaRelease(manifest.Version) {
		return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("beta release manifest version %q is not a vX.Y.Z-beta.N tag", manifest.Version))
	}
	if manifest.Channel == ChannelCanary && !version.IsCanaryRelease(manifest.Version) {
		return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("canary release manifest version %q is not a vX.Y.Z-canary.N.COMMIT tag", manifest.Version))
	}
	if len(manifest.Platforms) == 0 {
		return clierror.New("SW_UPDATE_MANIFEST_INVALID", "release manifest defines no platforms")
	}
	for platform, plat := range manifest.Platforms {
		if len(plat.Components) == 0 {
			return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("platform %s has no components", platform))
		}
		for compName, comp := range plat.Components {
			if comp.Binary == "" || !isValidSHA256Hex(comp.BinarySHA256) || comp.Size <= 0 {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("component %s/%s has invalid binary metadata", platform, compName))
			}
			if manifest.Channel != ChannelLocal && (comp.Archive == "" || !isValidSHA256Hex(comp.ArchiveSHA256)) {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("component %s/%s is missing archive metadata", platform, compName))
			}
		}
		if err := validateBundleReleaseEntries(platform, plat.Bundles); err != nil {
			return err
		}
	}
	return nil
}

var releaseBundleIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func isValidPrefixedSHA256(value string) bool {
	rest, ok := strings.CutPrefix(value, "sha256:")
	return ok && isValidSHA256Hex(rest)
}

func isSafeBundleFilename(name string) bool {
	return name != "" &&
		name != "." &&
		name != ".." &&
		!strings.HasPrefix(name, ".") &&
		!strings.ContainsAny(name, `/\`) &&
		filepath.Base(name) == name
}

func validateBundleReleaseEntries(platform string, bundles map[string]BundleReleaseEntry) error {
	for id, entry := range bundles {
		if !releaseBundleIDPattern.MatchString(id) {
			return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s/%s has invalid bundle ID", platform, id))
		}
		if entry.Bundle != id {
			return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s/%s entry bundle %q does not match key", platform, id, entry.Bundle))
		}
		if strings.TrimSpace(entry.Version) == "" {
			return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s/%s version is empty", platform, id))
		}
		if !isValidPrefixedSHA256(entry.Digest) {
			return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s/%s digest %q must be sha256:<64-hex>", platform, id, entry.Digest))
		}
		if entry.Archive != "" || entry.ArchiveSHA256 != "" {
			if !isSafeBundleFilename(entry.Archive) || !isValidPrefixedSHA256(entry.ArchiveSHA256) {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s/%s has invalid archive metadata", platform, id))
			}
			if entry.Size <= 0 {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s/%s archive size must be positive", platform, id))
			}
		}
		if entry.ExecutableName != "" || entry.ExecutableSHA256 != "" {
			if !isSafeBundleFilename(entry.ExecutableName) || !isValidPrefixedSHA256(entry.ExecutableSHA256) {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s/%s has invalid executable metadata", platform, id))
			}
			if entry.Size <= 0 {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s/%s executable size must be positive", platform, id))
			}
		}
	}
	return nil
}

func isValidSHA256Hex(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// EncodeReleaseManifest encodes m in RFC 8785 canonical JSON.
func EncodeReleaseManifest(m ReleaseManifest) ([]byte, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot encode release manifest").WithCause(err)
	}
	canonical, err := kernel.Canonicalize(raw)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot canonicalize release manifest").WithCause(err)
	}
	return canonical, nil
}

// WriteReleaseManifest scans opts.Dir according to opts.Layout ("dist" or "release-assets"),
// builds a Schema v2 ReleaseManifest, and atomically writes RFC 8785 canonical JSON to opts.Out.
func WriteReleaseManifest(opts WriteManifestOptions) (ReleaseManifest, string, error) {
	if opts.Dir == "" || opts.Out == "" || opts.Version == "" || opts.Commit == "" || opts.BuildDate == "" {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_MANIFEST_INVALID", "write-release-manifest requires --dir, --version, --commit, --build-date, and --out")
	}
	if _, err := time.Parse(time.RFC3339, opts.BuildDate); err != nil {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("invalid --build-date %q", opts.BuildDate)).WithCause(err)
	}
	switch opts.Channel {
	case ChannelLocal, ChannelCanary, ChannelBeta, ChannelStable:
	default:
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("invalid --channel %q", opts.Channel))
	}

	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       opts.Version,
		BuildVersion:  opts.Version,
		Channel:       opts.Channel,
		Commit:        opts.Commit,
		Dirty:         opts.Dirty,
		BuildDate:     opts.BuildDate,
		Protocols:     DefaultProtocols(),
		Platforms:     make(map[string]PlatformRelease),
	}

	switch opts.Layout {
	case "dist":
		if err := scanDistLayout(opts.Dir, manifest.Platforms); err != nil {
			return ReleaseManifest{}, "", err
		}
	case "release-assets":
		if err := scanReleaseAssetsLayout(opts.Dir, manifest.Platforms); err != nil {
			return ReleaseManifest{}, "", err
		}
	default:
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("invalid --layout %q (expected dist or release-assets)", opts.Layout))
	}
	if len(manifest.Platforms) == 0 {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("no release components found under %s", opts.Dir))
	}

	if opts.MacApp != "" {
		macRelease, err := buildMacClientRelease(opts.Version, opts.MacApp, opts.MacAppcast)
		if err != nil {
			return ReleaseManifest{}, "", err
		}
		manifest.Clients = map[string]ClientRelease{"mac-app": macRelease}
	}

	canonical, err := EncodeReleaseManifest(manifest)
	if err != nil {
		return ReleaseManifest{}, "", err
	}
	digest, err := kernel.DigestOf(canonical)
	if err != nil {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot digest release manifest").WithCause(err)
	}
	if err := atomicfile.Write(opts.Out, canonical, 0o644, 0o755); err != nil {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot write release manifest").WithCause(err)
	}
	return manifest, string(digest), nil
}

func scanDistLayout(dir string, out map[string]PlatformRelease) error {
	for _, platform := range platforms {
		comps := make(map[string]ComponentRelease)
		for _, spec := range HostComponents(platform) {
			binPath := filepath.Join(dir, platform, spec.Name)
			info, err := os.Stat(binPath)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot inspect %s", binPath)).WithCause(err)
			}
			if !info.Mode().IsRegular() {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("%s is not a regular file", binPath))
			}
			digest, size, err := fileSHA256AndSize(binPath)
			if err != nil {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot hash %s", binPath)).WithCause(err)
			}
			comps[spec.Name] = ComponentRelease{
				Binary:       spec.Name,
				BinarySHA256: digest,
				Size:         size,
				Privileged:   spec.Privileged,
			}
		}
		if len(comps) > 0 {
			bundles, err := scanDistBundles(filepath.Join(dir, platform, "bundles"))
			if err != nil {
				return err
			}
			out[platform] = PlatformRelease{Components: comps, Bundles: bundles}
		}
	}
	return nil
}

// scanDistBundles discovers optional staged first-party bundles under
// dist/<platform>/bundles/<bundle-id>/ (containing manifest.json and one regular executable).
// Returns nil when the bundles directory is absent so existing manifests remain unchanged.
func scanDistBundles(bundlesDir string) (map[string]BundleReleaseEntry, error) {
	entries, err := os.ReadDir(bundlesDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot read %s", bundlesDir)).WithCause(err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var out map[string]BundleReleaseEntry
	for _, entry := range entries {
		bundleID := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(bundleID, ".") {
			continue
		}
		if !releaseBundleIDPattern.MatchString(bundleID) {
			return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("invalid staged bundle directory name %q under %s", bundleID, bundlesDir))
		}
		bundlePath := filepath.Join(bundlesDir, bundleID)
		manifestPath := filepath.Join(bundlePath, "manifest.json")
		manifestRaw, err := os.ReadFile(filepath.Clean(manifestPath)) // #nosec G304 -- staged dist bundle manifest.
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot read %s", manifestPath)).WithCause(err)
		}
		manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestRaw))
		if err != nil {
			return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot digest %s", manifestPath)).WithCause(err)
		}
		var parsed struct {
			Bundle  string `json:"bundle"`
			Version string `json:"version"`
		}
		if err := json.Unmarshal(manifestRaw, &parsed); err != nil {
			return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot parse %s", manifestPath)).WithCause(err)
		}
		if parsed.Bundle != bundleID {
			return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("%s declares bundle %q, expected %q", manifestPath, parsed.Bundle, bundleID))
		}
		if strings.TrimSpace(parsed.Version) == "" {
			return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("%s is missing version", manifestPath))
		}
		exeName, exePath, err := findSingleBundleExecutable(bundlePath)
		if err != nil {
			return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("staged bundle %s: %s", bundleID, err.Error()))
		}
		exeHex, exeSize, err := fileSHA256AndSize(exePath)
		if err != nil {
			return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot hash %s", exePath)).WithCause(err)
		}
		if out == nil {
			out = make(map[string]BundleReleaseEntry)
		}
		out[bundleID] = BundleReleaseEntry{
			Bundle:           bundleID,
			Version:          parsed.Version,
			Digest:           string(manifestDigest),
			ExecutableName:   exeName,
			ExecutableSHA256: "sha256:" + exeHex,
			Size:             exeSize,
		}
	}
	return out, nil
}

func findSingleBundleExecutable(dir string) (name, path string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", "", err
	}
	var foundName, foundPath string
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, entry.Name()))
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if !isSafeBundleFilename(entry.Name()) {
			return "", "", fmt.Errorf("unsafe executable name %q", entry.Name())
		}
		foundName = entry.Name()
		foundPath = filepath.Join(dir, entry.Name())
		count++
	}
	if count != 1 {
		return "", "", fmt.Errorf("expected exactly 1 executable file, found %d", count)
	}
	return foundName, foundPath, nil
}

func scanReleaseAssetsLayout(dir string, out map[string]PlatformRelease) error {
	for _, platform := range platforms {
		comps := make(map[string]ComponentRelease)
		for _, spec := range HostComponents(platform) {
			archiveName := componentArchiveName(spec.Name, platform)
			archivePath := filepath.Join(dir, archiveName)
			info, err := os.Stat(archivePath)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot inspect %s", archivePath)).WithCause(err)
			}
			if !info.Mode().IsRegular() {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("%s is not a regular file", archivePath))
			}
			archiveDigest, _, err := fileSHA256AndSize(archivePath)
			if err != nil {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot hash %s", archivePath)).WithCause(err)
			}
			binDigest, binSize, err := archiveComponentDigestAndSize(archivePath, spec.Name)
			if err != nil {
				return err
			}
			comps[spec.Name] = ComponentRelease{
				Archive:       archiveName,
				ArchiveSHA256: archiveDigest,
				Binary:        spec.Name,
				BinarySHA256:  binDigest,
				Size:          binSize,
				Privileged:    spec.Privileged,
			}
		}
		if len(comps) > 0 {
			bundles, err := scanReleaseAssetsBundles(dir, platform)
			if err != nil {
				return err
			}
			out[platform] = PlatformRelease{Components: comps, Bundles: bundles}
		}
	}
	return nil
}

// scanReleaseAssetsBundles discovers optional bundle archives in the flat release-assets
// directory matching <bundle-id>_<os>_<arch>.tar.gz (skipping host components), validates
// each archive safely, and populates PlatformRelease.Bundles entries.
func scanReleaseAssetsBundles(dir, platform string) (map[string]BundleReleaseEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot read %s", dir)).WithCause(err)
	}
	hostComps := make(map[string]bool)
	for _, spec := range HostComponents(platform) {
		hostComps[spec.Name] = true
	}
	suffix := "_" + strings.ReplaceAll(platform, "-", "_") + ".tar.gz"
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var out map[string]BundleReleaseEntry
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		bundleID := strings.TrimSuffix(name, suffix)
		if hostComps[bundleID] || !releaseBundleIDPattern.MatchString(bundleID) || !isSafeBundleFilename(name) {
			continue
		}
		archivePath := filepath.Join(dir, name)
		info, statErr := os.Lstat(archivePath)
		if statErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		bundleEntry, ok, inspectErr := inspectReleaseAssetBundleArchive(archivePath, name, bundleID)
		if inspectErr != nil {
			return nil, inspectErr
		}
		if !ok {
			continue
		}
		if out == nil {
			out = make(map[string]BundleReleaseEntry)
		}
		out[bundleID] = bundleEntry
	}
	return out, nil
}

func inspectReleaseAssetBundleArchive(archivePath, archiveName, bundleID string) (BundleReleaseEntry, bool, error) {
	archiveBytes, err := readRegularNoFollowBounded(archivePath, maxBundleArchiveBytes)
	if err != nil {
		return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot read bundle archive %s", archivePath)).WithCause(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("cannot decompress bundle archive %s", archiveName)).WithCause(err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	var manifestRaw []byte
	var exeName string
	var exeBytes []byte
	exeCount := 0
	seen := make(map[string]bool)
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("cannot read bundle archive %s", archiveName)).WithCause(err)
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("refusing symlink or hardlink entry %q in bundle archive %s", hdr.Name, archiveName))
		}
		if hdr.Typeflag != tar.TypeReg {
			return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("refusing non-regular entry %q in bundle archive %s", hdr.Name, archiveName))
		}
		if strings.Contains(hdr.Name, "\\") || strings.Contains(hdr.Name, "..") || filepath.IsAbs(hdr.Name) {
			return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("unsafe entry %q in bundle archive %s", hdr.Name, archiveName))
		}
		name := filepath.Base(hdr.Name)
		if !isSafeBundleFilename(name) || hdr.Name != name {
			return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("unsafe entry %q in bundle archive %s", hdr.Name, archiveName))
		}
		if seen[name] {
			return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("duplicate entry %q in bundle archive %s", name, archiveName))
		}
		seen[name] = true
		if hdr.Size < 0 || total+hdr.Size > maxBundleArchiveBytes {
			return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("bundle archive %s exceeds size limit", archiveName))
		}
		body, readErr := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if readErr != nil || int64(len(body)) != hdr.Size {
			return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("invalid entry %q in bundle archive %s", name, archiveName))
		}
		total += hdr.Size
		if name == "manifest.json" {
			manifestRaw = body
		}
		if hdr.Mode&0o111 != 0 && name != "install.json" {
			exeCount++
			exeName = name
			exeBytes = body
		}
	}
	if len(manifestRaw) == 0 {
		return BundleReleaseEntry{}, false, nil
	}
	manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestRaw))
	if err != nil {
		return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot digest manifest.json in %s", archiveName)).WithCause(err)
	}
	var parsed struct {
		Bundle  string `json:"bundle"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifestRaw, &parsed); err != nil {
		return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot parse manifest.json in %s", archiveName)).WithCause(err)
	}
	if parsed.Bundle != bundleID {
		return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("%s manifest.json declares bundle %q, expected %q", archiveName, parsed.Bundle, bundleID))
	}
	if strings.TrimSpace(parsed.Version) == "" {
		return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("%s manifest.json is missing version", archiveName))
	}
	if exeCount != 1 {
		return BundleReleaseEntry{}, false, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle archive %s must contain exactly 1 executable file, found %d", archiveName, exeCount))
	}
	return BundleReleaseEntry{
		Bundle:           bundleID,
		Version:          parsed.Version,
		Digest:           string(manifestDigest),
		Archive:          archiveName,
		ArchiveSHA256:    "sha256:" + sha256BytesHex(archiveBytes),
		ExecutableName:   exeName,
		ExecutableSHA256: "sha256:" + sha256BytesHex(exeBytes),
		Size:             int64(len(archiveBytes)),
	}, true, nil
}

func buildMacClientRelease(releaseVersion, zipPath, appcastPath string) (ClientRelease, error) {
	digest, _, err := fileSHA256AndSize(zipPath)
	if err != nil {
		return ClientRelease{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot hash mac-app archive %s", zipPath)).WithCause(err)
	}
	client := ClientRelease{
		Version:       strings.TrimPrefix(releaseVersion, "v"),
		Archive:       filepath.Base(zipPath),
		ArchiveSHA256: digest,
		MinDaemonAPI:  DefaultProtocols().DaemonAPI.Min,
	}
	if appcastPath != "" {
		info, err := os.Stat(appcastPath)
		if err != nil || !info.Mode().IsRegular() {
			return ClientRelease{}, clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot inspect mac-appcast %s", appcastPath)).WithCause(err)
		}
		client.Appcast = filepath.Base(appcastPath)
	}
	return client, nil
}

func componentArchiveName(component, platform string) string {
	return component + "_" + strings.ReplaceAll(platform, "-", "_") + ".tar.gz"
}

func fileSHA256AndSize(path string) (string, int64, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- caller supplies release artifact path.
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func archiveComponentDigestAndSize(archivePath, component string) (string, int64, error) {
	f, err := os.Open(filepath.Clean(archivePath)) // #nosec G304 -- caller supplies archive path.
	if err != nil {
		return "", 0, clierror.New("SW_UPDATE_ARCHIVE_INVALID", "cannot open release archive").WithCause(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", 0, clierror.New("SW_UPDATE_ARCHIVE_INVALID", "cannot decompress release archive").WithCause(err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	var digest string
	var size int64
	found := false
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", 0, clierror.New("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").WithCause(err)
		}
		if header.Name != component || !header.FileInfo().Mode().IsRegular() || found {
			return "", 0, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("release archive must contain exactly one %s binary", component))
		}
		if header.Size <= 0 || header.Size > 256<<20 {
			return "", 0, clierror.New("SW_UPDATE_ARCHIVE_INVALID", "release binary has an invalid size")
		}
		h := sha256.New()
		n, err := io.CopyN(h, tr, header.Size)
		if err != nil {
			return "", 0, clierror.New("SW_UPDATE_ARCHIVE_INVALID", "cannot hash archived binary").WithCause(err)
		}
		digest = hex.EncodeToString(h.Sum(nil))
		size = n
		found = true
	}
	if !found {
		return "", 0, clierror.New("SW_UPDATE_ARCHIVE_INVALID", fmt.Sprintf("release archive does not contain %s", component))
	}
	return digest, size, nil
}

// PromoteOptions configures PromoteManifest.
type PromoteOptions struct {
	// In is the source release-manifest.json, as built and signed for its own channel.
	In string `json:"in" yaml:"in"`
	// Dir holds the archives In names, as the release assets were published.
	Dir string `json:"dir" yaml:"dir"`
	// Version is the version the promoted release carries; Channel is beta or stable.
	Version string `json:"version" yaml:"version"`
	Channel string `json:"channel" yaml:"channel"`
	// Out is the promoted release-manifest.json.
	Out string `json:"out" yaml:"out"`
}

// PromoteManifest promotes a release to a more conservative channel without rebuilding
// it. It checks every component archive, and the binary inside it, in opts.Dir against
// opts.In bit for bit, then writes opts.Out as RFC 8785 canonical JSON that differs from
// the source in version and channel alone: every other field, including ones this build
// does not know, is carried over. The result must be signed again, as its digest differs.
func PromoteManifest(opts PromoteOptions) (ReleaseManifest, string, error) {
	if opts.In == "" || opts.Dir == "" || opts.Version == "" || opts.Out == "" {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_PROMOTE_INVALID", "promote-release-manifest requires --in, --dir, --version, --channel and --out")
	}
	switch {
	case opts.Channel == ChannelBeta && version.IsBetaRelease(opts.Version):
	case opts.Channel == ChannelStable && version.IsStableRelease(opts.Version):
	case opts.Channel != ChannelBeta && opts.Channel != ChannelStable:
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_PROMOTE_INVALID", fmt.Sprintf("a release is promoted to beta or stable, not %q", opts.Channel))
	default:
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_PROMOTE_INVALID", fmt.Sprintf("version %q is not a %s release version", opts.Version, opts.Channel))
	}
	raw, err := os.ReadFile(filepath.Clean(opts.In)) // #nosec G304 -- CLI flag path.
	if err != nil {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_MANIFEST_MISSING", fmt.Sprintf("cannot read source release manifest %s", opts.In)).WithCause(err)
	}
	source, canonicalSource, _, _, err := ParseReleaseManifest(raw)
	if err != nil {
		return ReleaseManifest{}, "", err
	}
	if rank(source.Channel) >= rank(opts.Channel) || rank(source.Channel) < rank(ChannelCanary) {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_PROMOTE_INVALID", fmt.Sprintf("a %s release cannot be promoted to %s", source.Channel, opts.Channel)).
			WithHint("Promote a canary to beta or stable, or a beta to stable.")
	}
	if err := verifyPromotionAssets(source, opts.Dir); err != nil {
		return ReleaseManifest{}, "", err
	}

	// The promoted manifest is the source's own JSON with two fields changed, so fields this
	// build does not model are not lost.
	decoder := json.NewDecoder(bytes.NewReader(canonicalSource))
	decoder.UseNumber()
	var generic map[string]any
	if err := decoder.Decode(&generic); err != nil {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot decode the source release manifest").WithCause(err)
	}
	generic["version"], generic["channel"] = opts.Version, opts.Channel
	promotedRaw, err := json.Marshal(generic)
	if err != nil {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_MANIFEST_INVALID", "cannot encode the promoted release manifest").WithCause(err)
	}
	promoted, canonical, digest, _, err := ParseReleaseManifest(promotedRaw)
	if err != nil {
		return ReleaseManifest{}, "", err
	}
	if err := atomicfile.Write(opts.Out, canonical, 0o644, 0o755); err != nil {
		return ReleaseManifest{}, "", clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot write promoted release manifest").WithCause(err)
	}
	return promoted, digest, nil
}

func rank(channel string) int {
	switch channel {
	case ChannelCanary:
		return 1
	case ChannelBeta:
		return 2
	case ChannelStable:
		return 3
	}
	return 0
}

// verifyPromotionAssets checks every archive and its binary against the manifest, in a
// stable order so a failure names the same component each run.
func verifyPromotionAssets(manifest ReleaseManifest, dir string) error {
	platformNames := make([]string, 0, len(manifest.Platforms))
	for name := range manifest.Platforms {
		platformNames = append(platformNames, name)
	}
	sort.Strings(platformNames)
	for _, platform := range platformNames {
		components := manifest.Platforms[platform].Components
		names := make([]string, 0, len(components))
		for name := range components {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			comp := components[name]
			label := platform + "/" + name
			if !plainFileName(comp.Archive) {
				return clierror.New("SW_UPDATE_PROMOTE_INVALID", fmt.Sprintf("component %s names no archive to promote (a local build cannot be promoted)", label))
			}
			archivePath := filepath.Join(dir, comp.Archive)
			if err := verifyFileDigest(archivePath, comp.ArchiveSHA256, comp.Archive); err != nil {
				return err
			}
			binDigest, binSize, err := archiveComponentDigestAndSize(archivePath, comp.Binary)
			if err != nil {
				return err
			}
			if binDigest != comp.BinarySHA256 || binSize != comp.Size {
				return clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("binary verification failed for %s: the archive holds a different binary than the manifest records", label))
			}
		}
		bundles := manifest.Platforms[platform].Bundles
		bundleIDs := make([]string, 0, len(bundles))
		for id := range bundles {
			bundleIDs = append(bundleIDs, id)
		}
		sort.Strings(bundleIDs)
		for _, id := range bundleIDs {
			bundle := bundles[id]
			label := platform + "/bundle/" + id
			if !plainFileName(bundle.Archive) {
				return clierror.New("SW_UPDATE_PROMOTE_INVALID", fmt.Sprintf("bundle %s names no valid archive to promote", label))
			}
			wantHex := strings.TrimPrefix(bundle.ArchiveSHA256, "sha256:")
			if !isValidSHA256Hex(wantHex) {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s has invalid archive_sha256 %q", label, bundle.ArchiveSHA256))
			}
			if bundle.Size <= 0 || bundle.Size > maxBundleArchiveBytes {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("bundle %s has invalid size %d", label, bundle.Size))
			}
			archivePath := filepath.Join(dir, bundle.Archive)
			f, err := openRegularNoFollow(archivePath)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return clierror.New("SW_UPDATE_ASSET_MISSING", fmt.Sprintf("release asset %s is missing", bundle.Archive)).WithCause(err)
				}
				return clierror.New("SW_UPDATE_PROMOTE_INVALID", fmt.Sprintf("bundle archive %s cannot be opened safely", bundle.Archive)).WithCause(err)
			}
			verifyErr := verifyOpenBundleArchive(f, bundle.Size, wantHex, label)
			_ = f.Close()
			if verifyErr != nil {
				return verifyErr
			}
		}
	}
	return nil
}

func verifyOpenBundleArchive(f *os.File, expectedSize int64, wantHex, label string) error {
	info, err := f.Stat()
	if err != nil {
		return clierror.New("SW_UPDATE_PROMOTE_INVALID", fmt.Sprintf("cannot stat bundle archive for %s", label)).WithCause(err)
	}
	if !info.Mode().IsRegular() {
		return clierror.New("SW_UPDATE_PROMOTE_INVALID", fmt.Sprintf("bundle archive for %s is not a regular file", label))
	}
	if info.Size() != expectedSize {
		return clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("size verification failed for %s: got %d bytes, want %d bytes", label, info.Size(), expectedSize))
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, expectedSize+1))
	if err != nil {
		return clierror.New("SW_UPDATE_PROMOTE_INVALID", fmt.Sprintf("cannot hash bundle archive for %s", label)).WithCause(err)
	}
	if n != expectedSize {
		return clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("size verification failed for %s: read %d bytes, want %d bytes", label, n, expectedSize))
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantHex {
		return clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("checksum verification failed for %s: got %s, want %s", label, got, wantHex))
	}
	return nil
}
