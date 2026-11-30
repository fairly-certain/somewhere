package baseverify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

// ProbeClone binds a challenge to one independent persistent root.
type ProbeClone struct {
	MachineID string `json:"machine_id" yaml:"machine_id"`
	RootID    string `json:"root_id" yaml:"root_id"`
	RootGUID  string `json:"root_guid" yaml:"root_guid"`
	Nonce     string `json:"nonce" yaml:"nonce"`
}
type Challenge struct {
	Schema        int          `json:"schema" yaml:"schema"`
	PlanID        string       `json:"plan_id" yaml:"plan_id"`
	GenerationID  string       `json:"generation_id" yaml:"generation_id"`
	SealingSHA256 string       `json:"sealing_sha256" yaml:"sealing_sha256"`
	Clones        []ProbeClone `json:"clones" yaml:"clones"`
}
type ProbeSpec struct {
	VolumePolicy string    `json:"volume_policy,omitempty" yaml:"volume_policy,omitempty"`
	Challenge    Challenge `json:"challenge" yaml:"challenge"`
	Phase        string    `json:"phase" yaml:"phase"`
	WriteStepID  string    `json:"write_step_id" yaml:"write_step_id"`
}

// RepositoryProbeReceipt records only fixed Git inspection, never SQL or campaign success.
type RepositoryProbeReceipt struct {
	Schema             int       `json:"schema" yaml:"schema"`
	Binding            Binding   `json:"binding" yaml:"binding"`
	SpecSHA256         string    `json:"spec_sha256" yaml:"spec_sha256"`
	RepositoriesSHA256 string    `json:"repositories_sha256" yaml:"repositories_sha256"`
	CheckedAt          time.Time `json:"checked_at" yaml:"checked_at"`
}

// Validate accepts one clone, for a local gate plan, or two independent clones,
// for a complete campaign. The plan that owns the challenge fixes which.
func (c Challenge) Validate() error {
	if c.Schema != 1 || !idPattern.MatchString(c.PlanID) || !idPattern.MatchString(c.GenerationID) || !digestPattern.MatchString(c.SealingSHA256) || len(c.Clones) < 1 || len(c.Clones) > 2 {
		return ErrInspection
	}
	for _, v := range c.Clones {
		guid, err := strconv.ParseUint(v.RootGUID, 10, 64)
		if err != nil || guid == 0 || strconv.FormatUint(guid, 10) != v.RootGUID {
			return ErrInspection
		}
		if !idPattern.MatchString(v.MachineID) || !idPattern.MatchString(v.RootID) || !idPattern.MatchString(v.Nonce) || v.RootGUID == "" {
			return ErrInspection
		}
	}
	if len(c.Clones) == 1 {
		return nil
	}
	a, b := c.Clones[0], c.Clones[1]
	if a.MachineID == b.MachineID || a.RootID == b.RootID || a.RootGUID == b.RootGUID || a.Nonce == b.Nonce {
		return ErrInspection
	}
	return nil
}
func (c Challenge) Clone(machine string) (ProbeClone, error) {
	if c.Validate() != nil {
		return ProbeClone{}, ErrInspection
	}
	for _, v := range c.Clones {
		if v.MachineID == machine {
			return v, nil
		}
	}
	return ProbeClone{}, ErrInspection
}
func (p ProbeSpec) Validate(e Envelope) error {
	if p.VolumePolicy != "" && (p.VolumePolicy != CompleteVolumePolicy || e.Binding.Storage == nil) || e.Validate() != nil || p.Challenge.Validate() != nil || (p.Phase != "write" && p.Phase != "persist") || !idPattern.MatchString(p.WriteStepID) || p.Challenge.PlanID != e.Binding.PlanID || p.Challenge.GenerationID != e.Binding.GenerationID || p.Challenge.SealingSHA256 != e.Inputs.SHA256 {
		return ErrInspection
	}
	own, err := p.Challenge.Clone(e.Binding.Current.MachineID)
	if err != nil || own.RootID != e.Binding.Current.RootID || own.RootGUID != e.Binding.Current.RootGUID {
		return ErrInspection
	}
	if (p.Phase == "write") != (p.WriteStepID == e.Binding.StepID) {
		return ErrInspection
	}
	return nil
}
func (p ProbeSpec) SHA256() string {
	raw, _ := json.Marshal(p)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}
func (r RepositoryProbeReceipt) Validate(e Envelope, p ProbeSpec) error {
	if p.Validate(e) != nil || r.Schema != 1 || !equalBinding(r.Binding, e.Binding) || r.SpecSHA256 != p.SHA256() || !digestPattern.MatchString(r.RepositoriesSHA256) || r.CheckedAt.IsZero() {
		return ErrInspection
	}
	return nil
}
