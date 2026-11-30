package basework

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// DataApproval is assembled from the stored public build, never caller success.
// Inputs contains only the canonical public DataPlan.
type DataApproval struct {
	Inputs    Inputs   `json:"inputs"`
	Build     Envelope `json:"build"`
	Completed Result   `json:"completed"`
}

type DataReview struct {
	Schema                  int    `json:"schema" yaml:"schema"`
	InputsSHA256            string `json:"inputs_sha256" yaml:"inputs_sha256"`
	PublicBuildID           string `json:"public_build_id" yaml:"public_build_id"`
	PublicBuildInputsSHA256 string `json:"public_build_inputs_sha256" yaml:"public_build_inputs_sha256"`
	BuildSHA256             string `json:"build_sha256" yaml:"build_sha256"`
	BuildResultSHA256       string `json:"build_result_sha256" yaml:"build_result_sha256"`
	SourceSHA256            string `json:"source_sha256" yaml:"source_sha256"`
	CompanionSHA256         string `json:"companion_sha256" yaml:"companion_sha256"`
	Target                  Target `json:"target" yaml:"target"`
}

func (r DataReview) Validate() error {
	if r.Schema != 1 || !idPattern.MatchString(r.PublicBuildID) || !digestPattern.MatchString(r.InputsSHA256) || !digestPattern.MatchString(r.PublicBuildInputsSHA256) || !digestPattern.MatchString(r.BuildSHA256) || !digestPattern.MatchString(r.BuildResultSHA256) || !digestPattern.MatchString(r.SourceSHA256) || !digestPattern.MatchString(r.CompanionSHA256) || !validTarget(r.Target) {
		return ErrWork
	}
	return nil
}

type DataEnvelope struct {
	Schema   int          `json:"schema"`
	DataID   string       `json:"data_id"`
	Approval DataApproval `json:"approval"`
	Review   DataReview   `json:"review"`
}

func (e DataEnvelope) Validate() error {
	a, r := e.Approval, e.Review
	if e.Schema != 1 || !idPattern.MatchString(e.DataID) || a.Inputs.Validate() != nil || a.Build.Validate() != nil || a.Completed.Validate(a.Build.Review) != nil || len(a.Completed.Receipt) == 0 || r.Validate() != nil || r.InputsSHA256 != a.Inputs.SHA256 || r.PublicBuildID != a.Build.BuildID || r.PublicBuildInputsSHA256 != a.Build.Inputs.SHA256 || r.BuildSHA256 != a.Build.Review.BuildSHA256 || r.BuildResultSHA256 != a.Completed.ResultSHA256 || r.SourceSHA256 != a.Build.Review.SourceSHA256 || r.CompanionSHA256 != a.Build.Review.CompanionSHA256 || r.Target != a.Build.Review.Target {
		return ErrWork
	}
	return nil
}

type DataResult struct {
	Schema       int       `json:"schema" yaml:"schema"`
	InputsSHA256 string    `json:"inputs_sha256" yaml:"inputs_sha256"`
	ResultSHA256 string    `json:"result_sha256" yaml:"result_sha256"`
	Receipt      []byte    `json:"receipt" yaml:"receipt"`
	GuestBootID  string    `json:"guest_boot_id" yaml:"guest_boot_id"`
	StartedAt    time.Time `json:"started_at" yaml:"started_at"`
	CompletedAt  time.Time `json:"completed_at" yaml:"completed_at"`
}

func (r DataResult) Validate(review DataReview) error {
	digest := sha256.Sum256(r.Receipt)
	if review.Validate() != nil || r.Schema != 1 || r.InputsSHA256 != review.InputsSHA256 || len(r.Receipt) == 0 || len(r.Receipt) > MaxReceiptBytes || hex.EncodeToString(digest[:]) != r.ResultSHA256 || !bootPattern.MatchString(r.GuestBootID) || r.StartedAt.IsZero() || r.CompletedAt.Before(r.StartedAt) {
		return ErrWork
	}
	return nil
}

func ValidDataPhase(phase string) bool {
	return phase == "schema" || phase == "fetch" || phase == "configure" || phase == "verify"
}
