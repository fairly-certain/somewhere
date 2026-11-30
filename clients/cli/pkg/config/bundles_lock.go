package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

const (
	// BundlesLockSchemaVersion is the supported schema version of bundles.lock.
	BundlesLockSchemaVersion = 1
	// BundlesLockFilename is the default filename beside forge.yaml.
	BundlesLockFilename = "bundles.lock"
)

// BundlesLock is the canonical v1 lockfile beside forge.yaml recording installed bundle generations.
type BundlesLock struct {
	SchemaVersion int                     `json:"schema_version"`
	Bundles       map[string]LockedBundle `json:"bundles"`
}

// LockedBundle describes one locked bundle generation entry in bundles.lock.
type LockedBundle struct {
	Version           string `json:"version"`
	Registry          string `json:"registry,omitempty"`
	Reference         string `json:"reference,omitempty"`
	Platform          string `json:"platform"`
	Trust             string `json:"trust"`
	Signer            string `json:"signer,omitempty"`
	BundleGeneration  string `json:"bundle_generation"`
	ManifestDigest    string `json:"manifest_digest"`
	SchemasDigest     string `json:"schemas_digest"`
	ExecutableSHA256  string `json:"executable_sha256"`
	ConformanceDigest string `json:"conformance_digest,omitempty"`
}

// NewBundlesLock returns an initialized v1 BundlesLock.
func NewBundlesLock() BundlesLock {
	return BundlesLock{
		SchemaVersion: BundlesLockSchemaVersion,
		Bundles:       map[string]LockedBundle{},
	}
}

// BundlesLockPathBeside returns the canonical bundles.lock path beside configPath.
func BundlesLockPathBeside(configPath string) string {
	dir := filepath.Dir(configPath)
	if dir == "" {
		dir = "."
	}
	return filepath.Join(dir, BundlesLockFilename)
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isSHA256Prefixed(s string) bool {
	rest, ok := strings.CutPrefix(s, "sha256:")
	return ok && isLowerHex64(rest)
}

// Validate verifies schema_version and all locked bundle fields.
func (l BundlesLock) Validate() error {
	if l.SchemaVersion != BundlesLockSchemaVersion {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundles.lock: unsupported schema_version %d (expected %d)", l.SchemaVersion, BundlesLockSchemaVersion))
	}
	for id, entry := range l.Bundles {
		if err := entry.Validate(id); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks canonical field formats for one locked bundle entry.
func (b LockedBundle) Validate(id string) error {
	if strings.TrimSpace(id) == "" || !validBundleConfigID(id) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundles.lock: invalid bundle ID %q", id))
	}
	if strings.TrimSpace(b.Version) == "" {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundles.lock: bundles.%s.version must not be empty", id))
	}
	if strings.TrimSpace(b.Platform) == "" {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundles.lock: bundles.%s.platform must not be empty", id))
	}
	if b.Trust != "trusted" && b.Trust != "untrusted" {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundles.lock: bundles.%s.trust %q must be trusted or untrusted", id, b.Trust))
	}
	for _, field := range []struct {
		name, value string
	}{
		{"bundle_generation", b.BundleGeneration},
		{"manifest_digest", b.ManifestDigest},
		{"schemas_digest", b.SchemasDigest},
	} {
		if !isSHA256Prefixed(field.value) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundles.lock: bundles.%s.%s %q must be sha256:<64-hex>", id, field.name, field.value))
		}
	}
	if !isLowerHex64(b.ExecutableSHA256) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundles.lock: bundles.%s.executable_sha256 %q must be 64 lowercase hex characters", id, b.ExecutableSHA256))
	}
	if b.ConformanceDigest != "" && !isSHA256Prefixed(b.ConformanceDigest) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("bundles.lock: bundles.%s.conformance_digest %q must be sha256:<64-hex>", id, b.ConformanceDigest))
	}
	return nil
}

// ParseBundlesLock parses and validates canonical bundles.lock JSON.
func ParseBundlesLock(data []byte) (BundlesLock, error) {
	var lock BundlesLock
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lock); err != nil {
		return BundlesLock{}, clierror.New("SW_CONFIG_VALIDATION_FAILED", "bundles.lock: invalid JSON").WithCause(err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return BundlesLock{}, clierror.New("SW_CONFIG_VALIDATION_FAILED", "bundles.lock: unexpected trailing data after JSON object")
	}
	if lock.Bundles == nil {
		lock.Bundles = map[string]LockedBundle{}
	}
	if err := lock.Validate(); err != nil {
		return BundlesLock{}, err
	}
	return lock, nil
}

// ReadBundlesLock reads and validates bundles.lock from path.
func ReadBundlesLock(path string) (BundlesLock, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- bundles.lock beside the operator's forge.yaml.
	if err != nil {
		return BundlesLock{}, clierror.New("SW_CONFIG_READ_FAILED", fmt.Sprintf("cannot read %s", path)).WithCause(err)
	}
	return ParseBundlesLock(data)
}

// CanonicalJSON validates l and formats deterministic sorted JSON with a single trailing newline.
func (l BundlesLock) CanonicalJSON() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	normalized := BundlesLock{
		SchemaVersion: l.SchemaVersion,
		Bundles:       l.Bundles,
	}
	if normalized.Bundles == nil {
		normalized.Bundles = map[string]LockedBundle{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(normalized); err != nil {
		return nil, clierror.New("SW_CONFIG_WRITE_FAILED", "bundles.lock encode failed").WithCause(err)
	}
	return buf.Bytes(), nil
}

// WriteBundlesLock atomically writes canonical bundles.lock JSON to path.
func WriteBundlesLock(path string, lock BundlesLock) error {
	data, err := lock.CanonicalJSON()
	if err != nil {
		return err
	}
	if err := atomicfile.Write(path, data, 0o600, 0o750); err != nil {
		return clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot write %s", path)).WithCause(err)
	}
	return nil
}
