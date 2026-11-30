// Package runtimevmm owns the approved upstream host executables. Guest artifact
// approval cannot introduce another host executable into the runtime.
package runtimevmm

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

//go:embed releases.json
var approvedCatalog []byte

type Archive struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type File struct {
	Path        string `json:"path"`
	ArchivePath string `json:"archive_path"`
	SHA256      string `json:"sha256"`
	Bytes       int64  `json:"bytes"`
	Executable  bool   `json:"executable"`
}

type Release struct {
	Schema       int     `json:"schema"`
	Kind         string  `json:"kind"`
	Version      string  `json:"version"`
	Architecture string  `json:"architecture"`
	Archive      Archive `json:"archive"`
	Files        []File  `json:"files"`
}

type catalog struct {
	Schema   int       `json:"schema"`
	Current  string    `json:"current"`
	Releases []Release `json:"releases"`
}

var versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func Current(architecture string) (Release, error) {
	c, err := readCatalog()
	if err != nil {
		return Release{}, err
	}
	return c.find(architecture, c.Current)
}

func Approved(architecture, version string) (Release, error) {
	c, err := readCatalog()
	if err != nil {
		return Release{}, err
	}
	return c.find(architecture, version)
}

func ApprovedManifest(sha string) (Release, error) {
	c, err := readCatalog()
	if err != nil {
		return Release{}, err
	}
	for _, release := range c.Releases {
		digest, err := release.ManifestSHA256()
		if err != nil {
			return Release{}, err
		}
		if digest == sha {
			return release, nil
		}
	}
	return Release{}, fmt.Errorf("host executable manifest is not in the approved catalog")
}

func (c catalog) find(architecture, version string) (Release, error) {
	for _, release := range c.Releases {
		if release.Architecture == architecture && release.Version == version {
			return release, nil
		}
	}
	return Release{}, fmt.Errorf("host release %s for %s is not in the approved Firecracker catalog", version, architecture)
}

func readCatalog() (catalog, error) {
	var c catalog
	if err := decode(approvedCatalog, &c); err != nil {
		return c, err
	}
	if c.Schema != 1 || !versionPattern.MatchString(c.Current) {
		return c, fmt.Errorf("unsupported host executable catalog")
	}
	seen := make(map[string]bool)
	for _, release := range c.Releases {
		if err := release.validate(); err != nil {
			return c, err
		}
		key := release.Architecture + "/" + release.Version
		if seen[key] {
			return c, fmt.Errorf("duplicate approved VMM release")
		}
		seen[key] = true
	}
	for _, architecture := range []string{"amd64", "arm64"} {
		if _, err := c.find(architecture, c.Current); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (r Release) validate() error {
	cpu := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[r.Architecture]
	if r.Schema != 1 || r.Kind != "forge-vmm-release" || !versionPattern.MatchString(r.Version) || cpu == "" || !digestPattern.MatchString(r.Archive.SHA256) || r.Archive.Bytes <= 0 || r.Archive.Bytes > 32<<20 {
		return fmt.Errorf("invalid approved VMM release")
	}
	prefix := "release-v" + r.Version + "-" + cpu + "/"
	url := "https://github.com/firecracker-microvm/firecracker/releases/download/v" + r.Version + "/firecracker-v" + r.Version + "-" + cpu + ".tgz"
	if r.Archive.URL != url {
		return fmt.Errorf("VMM download must use the pinned upstream release URL")
	}
	seen := make(map[string]bool)
	for _, file := range r.Files {
		if !namePattern.MatchString(file.Path) || !digestPattern.MatchString(file.SHA256) || file.Bytes <= 0 || file.Bytes > 32<<20 || seen[file.Path] {
			return fmt.Errorf("invalid approved VMM member")
		}
		seen[file.Path] = true
		executable := file.Path == "firecracker" || file.Path == "jailer"
		if file.Executable != executable {
			return fmt.Errorf("unexpected executable role in VMM catalog")
		}
		expected := prefix + file.Path
		if executable {
			expected = prefix + file.Path + "-v" + r.Version + "-" + cpu
		}
		if file.Path == "release.tgz" {
			if file.ArchivePath != "" || file.SHA256 != r.Archive.SHA256 || file.Bytes != r.Archive.Bytes {
				return fmt.Errorf("VMM archive provenance differs from its source pin")
			}
		} else if file.ArchivePath != expected {
			return fmt.Errorf("VMM member path differs from its release")
		}
	}
	for _, name := range []string{"firecracker", "jailer", "LICENSE", "NOTICE", "THIRD-PARTY", "SHA256SUMS", "release.tgz"} {
		if !seen[name] {
			return fmt.Errorf("required VMM member %s is absent", name)
		}
	}
	return nil
}

// Manifest is canonical. The host accepts exactly these catalog-derived bytes,
// including their executable roles, rather than self-described binary digests.
func (r Release) Manifest() ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func ParseManifest(data []byte) (Release, error) {
	if len(data) > 1<<20 {
		return Release{}, fmt.Errorf("VMM manifest exceeds its size limit")
	}
	var requested Release
	if err := decode(data, &requested); err != nil {
		return Release{}, err
	}
	approved, err := Approved(requested.Architecture, requested.Version)
	if err != nil {
		return Release{}, err
	}
	expected, err := approved.Manifest()
	if err != nil {
		return Release{}, err
	}
	if !bytes.Equal(data, expected) {
		return Release{}, fmt.Errorf("host executable manifest differs from the approved catalog")
	}
	return approved, nil
}

func (r Release) ManifestSHA256() (string, error) {
	data, err := r.Manifest()
	if err != nil {
		return "", err
	}
	return digest(data), nil
}

func (r Release) File(name string) (File, error) {
	for _, file := range r.Files {
		if file.Path == name {
			return file, nil
		}
	}
	return File{}, fmt.Errorf("unknown VMM member %q", name)
}

func decode(data []byte, target any) error {
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("expected one catalog JSON document")
	}
	return nil
}

func digest(data []byte) string { value := sha256.Sum256(data); return hex.EncodeToString(value[:]) }
