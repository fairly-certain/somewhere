// Package basework describes approved public build work without host paths,
// credentials, caller-selected guest commands or permission to publish a base.
package basework

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
)

const MaxMetadataBytes = 8 << 20
const MaxReceiptBytes = 1 << 20
const BuilderProfile = "reusable-application-v1"

var ErrWork = errors.New("public build work does not match its approved metadata")

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var idPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var userPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)
var bootPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

// Inputs is an opaque, exact approval for the selected executable to inspect.
// Its payload contains public plans and captured file identities, not bundles.
type Inputs struct {
	SHA256  string `json:"sha256" yaml:"sha256"`
	Payload []byte `json:"payload" yaml:"payload"`
}

func (i Inputs) Validate() error {
	if len(i.Payload) == 0 || len(i.Payload) > MaxMetadataBytes || !digestPattern.MatchString(i.SHA256) {
		return ErrWork
	}
	digest := sha256.Sum256(i.Payload)
	if hex.EncodeToString(digest[:]) != i.SHA256 {
		return ErrWork
	}
	return nil
}

// Target binds work to the guest/root identity read through the fixed owner.
type Target struct {
	MachineID      string `json:"machine_id" yaml:"machine_id"`
	RootID         string `json:"root_id" yaml:"root_id"`
	RootGUID       string `json:"root_guid" yaml:"root_guid"`
	GuestUser      string `json:"guest_user" yaml:"guest_user"`
	GuestMachineID string `json:"guest_machine_id" yaml:"guest_machine_id"`
	KernelRelease  string `json:"kernel_release" yaml:"kernel_release"`
	Platform       string `json:"platform" yaml:"platform"`
	URLHost        string `json:"url_host" yaml:"url_host"`
	HostAlias      string `json:"host_alias" yaml:"host_alias"`
}

// File names one fixed receiver input relative to the build's private cache.
// Every receiver uses mode0400; executables come from the pinned runtime owner.
type File struct {
	Name   string `json:"name" yaml:"name"`
	Bytes  int64  `json:"bytes" yaml:"bytes"`
	SHA256 string `json:"sha256" yaml:"sha256"`
}

// Review selects public transfers and fixed build inputs. It grants no guest
// execution or publication authority on its own. The guest must still verify
// Git/provisioning bytes before executing them.
type Review struct {
	Schema          int    `json:"schema" yaml:"schema"`
	InputsSHA256    string `json:"inputs_sha256" yaml:"inputs_sha256"`
	BuildSHA256     string `json:"build_sha256" yaml:"build_sha256"`
	SourceSHA256    string `json:"source_sha256" yaml:"source_sha256"`
	CompanionSHA256 string `json:"companion_sha256" yaml:"companion_sha256"`
	Target          Target `json:"target" yaml:"target"`
	Files           []File `json:"files" yaml:"files"`
	TotalBytes      int64  `json:"total_bytes" yaml:"total_bytes"`
}

func (r Review) Validate() error {
	// A review lists the build plan, the manifest, the source plan and the
	// provisioning recipe, plus one bundle per repository when the plan
	// delivers bundles; a mirror plan delivers none, so four is the floor.
	if r.Schema != 1 || !digestPattern.MatchString(r.InputsSHA256) || !digestPattern.MatchString(r.BuildSHA256) || !digestPattern.MatchString(r.SourceSHA256) || !digestPattern.MatchString(r.CompanionSHA256) || !validTarget(r.Target) {
		return Refused("review schema, digests or target are malformed")
	}
	if len(r.Files) < 4 || len(r.Files) > 260 {
		return Refused(fmt.Sprintf("review lists %d files; between 4 and 260 are expected", len(r.Files)))
	}
	var total int64
	seen := map[string]bool{}
	for _, file := range r.Files {
		if file.Name != path.Clean(file.Name) || strings.ContainsAny(file.Name, "\\\x00\r\n") || !strings.HasPrefix(file.Name, "inputs/") && file.Name != "plan/build-plan.json" || strings.Count(file.Name, "/") != 1 || seen[file.Name] || file.Bytes <= 0 || file.Bytes > 8<<30 || !digestPattern.MatchString(file.SHA256) {
			return Refused("review file " + file.Name + " has an invalid name, size or digest, or repeats")
		}
		seen[file.Name] = true
		total += file.Bytes
	}
	if total != r.TotalBytes || total > 33<<30 || !seen["plan/build-plan.json"] || !seen["inputs/inputs.json"] || !seen["inputs/input-plan.json"] || !seen["inputs/provision.tar"] {
		return Refused("review total bytes differ from its files, or the plan, manifest, source plan or provisioning recipe is missing")
	}
	return nil
}

func validTarget(t Target) bool {
	return idPattern.MatchString(t.MachineID) && idPattern.MatchString(t.RootID) && idPattern.MatchString(t.GuestMachineID) && userPattern.MatchString(t.GuestUser) && t.GuestUser != "root" && t.RootGUID != "" && t.KernelRelease != "" && (t.Platform == "linux-amd64" || t.Platform == "linux-arm64")
}

// Result is produced by the selected companion after actual recipe execution
// or verification of its retained result. Receipt holds exact producer bytes;
// historical records omit it and cannot authorise data preparation. This does
// not certify local SQL data.
type Result struct {
	Schema       int       `json:"schema" yaml:"schema"`
	InputsSHA256 string    `json:"inputs_sha256" yaml:"inputs_sha256"`
	BuildSHA256  string    `json:"build_sha256" yaml:"build_sha256"`
	ResultSHA256 string    `json:"result_sha256" yaml:"result_sha256"`
	Receipt      []byte    `json:"receipt,omitempty" yaml:"receipt,omitempty"`
	GuestBootID  string    `json:"guest_boot_id" yaml:"guest_boot_id"`
	StartedAt    time.Time `json:"started_at" yaml:"started_at"`
	CompletedAt  time.Time `json:"completed_at" yaml:"completed_at"`
}

// Envelope is retained only in the root-owned guest work directory. It names
// no host path and carries no authentication material.
type Envelope struct {
	Schema  int    `json:"schema"`
	BuildID string `json:"build_id"`
	Inputs  Inputs `json:"inputs"`
	Review  Review `json:"review"`
}

func (e Envelope) Validate() error {
	if e.Schema != 1 || !idPattern.MatchString(e.BuildID) || e.Inputs.Validate() != nil || e.Review.Validate() != nil || e.Review.InputsSHA256 != e.Inputs.SHA256 {
		return ErrWork
	}
	return nil
}

func (r Result) Validate(review Review) error {
	if review.Validate() != nil || r.Schema != 1 || r.InputsSHA256 != review.InputsSHA256 || r.BuildSHA256 != review.BuildSHA256 || !digestPattern.MatchString(r.ResultSHA256) || !bootPattern.MatchString(r.GuestBootID) || r.StartedAt.IsZero() || r.CompletedAt.Before(r.StartedAt) {
		return ErrWork
	}
	if len(r.Receipt) > 0 {
		digest := sha256.Sum256(r.Receipt)
		if len(r.Receipt) > MaxReceiptBytes || hex.EncodeToString(digest[:]) != r.ResultSHA256 {
			return ErrWork
		}
	}
	return nil
}

// Refused is ErrWork with the check that refused, so a guest program's one
// sentinel line names its cause. The check text is the code's own condition:
// exact, bounded and free of guest data.
func Refused(check string) error {
	return errors.Join(ErrWork, errors.New("refused check: "+check))
}
