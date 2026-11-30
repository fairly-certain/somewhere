package baserefresh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// DatabaseProvenance keeps data age independent of a later code capture.
// A nil LoadedAt means the original QA load time is unknown.
type DatabaseProvenance struct {
	Policy           string     `json:"policy" yaml:"policy"`
	LoadedAt         *time.Time `json:"loaded_at,omitempty" yaml:"loaded_at,omitempty"`
	CapturedAt       time.Time  `json:"captured_at" yaml:"captured_at"`
	SourceGeneration string     `json:"source_generation" yaml:"source_generation"`
	Engine           string     `json:"engine" yaml:"engine"`
	Schema           string     `json:"schema" yaml:"schema"`
}

// Manifest is refresh evidence keyed by a native generation, never a public
// construction approval. Its repository revisions describe inherited code.
type Manifest struct {
	Schema          int                         `json:"schema" yaml:"schema"`
	GenerationID    string                      `json:"generation_id" yaml:"generation_id"`
	Parent          string                      `json:"parent" yaml:"parent"`
	RefreshedAt     time.Time                   `json:"refreshed_at" yaml:"refreshed_at"`
	Repositories    []baseinputs.RemoteRevision `json:"repositories" yaml:"repositories"`
	Builds          []baseinputs.BuildReceipt   `json:"builds" yaml:"builds"`
	CompanionSHA256 string                      `json:"companion_sha256" yaml:"companion_sha256"`
	ProvisionSHA256 string                      `json:"provision_sha256" yaml:"provision_sha256"`
	ToolchainSHA256 string                      `json:"toolchain_sha256" yaml:"toolchain_sha256"`
	SwVersion       string                      `json:"sw_version" yaml:"sw_version"`
	Database        DatabaseProvenance          `json:"database" yaml:"database"`
	SmokeCheck      string                      `json:"smoke_check" yaml:"smoke_check"`
}

type Observation struct {
	LastSuccessfulAt *time.Time                  `json:"last_successful_at,omitempty" yaml:"last_successful_at,omitempty"`
	GenerationID     string                      `json:"generation_id" yaml:"generation_id"`
	ManifestSHA256   string                      `json:"manifest_sha256" yaml:"manifest_sha256"`
	CheckedAt        time.Time                   `json:"checked_at" yaml:"checked_at"`
	Repositories     []baseinputs.RemoteRevision `json:"repositories" yaml:"repositories"`
	Changed          int                         `json:"changed" yaml:"changed"`
	Unavailable      int                         `json:"unavailable" yaml:"unavailable"`
}

type Summary struct {
	OperationID    string       `json:"operation_id,omitempty" yaml:"operation_id,omitempty"`
	RefreshOutcome string       `json:"refresh_outcome,omitempty" yaml:"refresh_outcome,omitempty"`
	GenerationID   string       `json:"generation_id" yaml:"generation_id"`
	SourceKind     string       `json:"source_kind" yaml:"source_kind"`
	State          string       `json:"state" yaml:"state"`
	Manifest       *Manifest    `json:"manifest,omitempty" yaml:"manifest,omitempty"`
	Observation    *Observation `json:"observation,omitempty" yaml:"observation,omitempty"`
	ExpiresAt      *time.Time   `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	// Generations is the runtime's liveness of the published base's source and
	// each configured imported generation, read live by status, never saved.
	Generations      []machined.GenerationLiveness `json:"generations,omitempty" yaml:"generations,omitempty"`
	GenerationsError string                        `json:"generations_error,omitempty" yaml:"generations_error,omitempty"`
}

func metadataPath(home, kind string) string {
	return filepath.Join(home, ".local", "state", "somewhere", "application-base-refresh", kind)
}

func manifestDigest(m Manifest) string {
	raw, _ := json.Marshal(m)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

// SaveManifest publishes immutable evidence. Replays must supply the original
// bytes, including observation and capture timestamps.
func SaveManifest(home string, m Manifest) error {
	if m.Schema != 1 || !idPattern.MatchString(m.GenerationID) || !idPattern.MatchString(m.Parent) || m.RefreshedAt.IsZero() || len(m.Repositories) == 0 {
		return errors.New("invalid retained seed manifest")
	}
	directory := metadataPath(home, "manifests")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	root, err := privateRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	name := m.GenerationID + ".json"
	var old Manifest
	if err := readJSON(root, name, 0o400, &old); err == nil {
		if manifestDigest(old) != manifestDigest(m) {
			return errors.New("generation already has different immutable refresh evidence")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeJSON(root, name, 0o400, m, false)
}

// ReadSummary reads only local metadata. Expired observations cannot claim that
// the recorded revisions are still the current remote heads.
func ReadSummary(home, generation, sourceKind string, expiry time.Duration) (Summary, error) {
	s := Summary{GenerationID: generation, SourceKind: sourceKind, State: "not checked"}
	if !idPattern.MatchString(generation) || expiry <= 0 {
		return s, errors.New("invalid base summary identity or observation expiry")
	}
	root, err := privateRoot(metadataPath(home, "manifests"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	defer func() { _ = root.Close() }()
	var m Manifest
	if err := readJSON(root, generation+".json", 0o400, &m); errors.Is(err, os.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return s, err
	}
	if m.GenerationID != generation || m.Schema != 1 {
		return s, errors.New("base manifest identity differs from its generation")
	}
	s.Manifest = &m
	observations, err := privateRoot(metadataPath(home, "observations"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	defer func() { _ = observations.Close() }()
	var o Observation
	if err := readJSON(observations, generation+".json", 0o600, &o); errors.Is(err, os.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return s, err
	}
	if o.GenerationID != generation || o.ManifestSHA256 != manifestDigest(m) {
		return s, errors.New("remote observation refers to different immutable refresh evidence")
	}
	s.Observation = &o
	expires := o.CheckedAt.Add(expiry)
	s.ExpiresAt = &expires
	if time.Now().After(expires) {
		s.State = "not checked"
	} else if o.Unavailable == len(o.Repositories) {
		s.State = "unavailable"
	} else if o.Unavailable > 0 {
		s.State = "partially checked"
	} else if o.Changed > 0 {
		s.State = "changes available"
	} else {
		s.State = "current"
	}
	return s, nil
}

// CheckRemotes is an explicit bounded host operation. It never opens a guest.
func CheckRemotes(ctx context.Context, home, generation, sourceKind, base string, expiry time.Duration) (Summary, error) {
	w, err := openWorkspace(metadataPath(home, ""))
	if err != nil {
		return Summary{}, err
	}
	defer w.close()
	s, err := ReadSummary(home, generation, sourceKind, expiry)
	if err != nil {
		return s, err
	}
	if s.Manifest == nil {
		return s, errors.New("base has no retained repository manifest to compare; refresh it first")
	}
	bounded, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	revisions, err := baseinputs.ObserveDefaults(bounded, base)
	if err != nil && len(revisions) == 0 {
		return s, err
	}
	o := Observation{GenerationID: generation, ManifestSHA256: manifestDigest(*s.Manifest), CheckedAt: time.Now().UTC(), Repositories: revisions}
	if s.Observation != nil {
		o.LastSuccessfulAt = s.Observation.LastSuccessfulAt
	}
	installed := map[string]baseinputs.Revision{}
	for _, r := range s.Manifest.Repositories {
		installed[r.Path] = r.Revision
	}
	for _, r := range revisions {
		if r.Error != "" || installed[r.Path].Commit == "" {
			o.Unavailable++
		} else if installed[r.Path].Commit != r.Commit || installed[r.Path].Branch != r.Branch {
			o.Changed++
		}
	}
	if o.Unavailable == 0 {
		o.LastSuccessfulAt = &o.CheckedAt
	}
	directory := metadataPath(home, "observations")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return s, err
	}
	root, err := privateRoot(directory)
	if err != nil {
		return s, err
	}
	defer func() { _ = root.Close() }()
	if err := writeJSON(root, generation+".json", 0o600, o, true); err != nil {
		return s, err
	}
	return ReadSummary(home, generation, sourceKind, expiry)
}
