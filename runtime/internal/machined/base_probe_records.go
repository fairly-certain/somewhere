package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

const baseProbeColumns = "id,boot_id,plan_id,machine_id,inspection_id,predecessor_id,actor_uid,phase,stage,record"
const verificationReleaseColumns = "id,boot_id,probe_id,actor_uid,record"

type BaseProbeChallenge struct {
	Challenge baseverify.Challenge `json:"challenge" yaml:"challenge"`
	ActorUID  uint32               `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt time.Time            `json:"created_at" yaml:"created_at"`
}
type BaseProbe struct {
	ID            string                   `json:"id" yaml:"id"`
	BootID        string                   `json:"boot_id" yaml:"boot_id"`
	InspectionID  string                   `json:"inspection_id,omitempty" yaml:"inspection_id,omitempty"`
	PredecessorID string                   `json:"predecessor_id,omitempty" yaml:"predecessor_id,omitempty"`
	ActorUID      uint32                   `json:"actor_uid" yaml:"actor_uid"`
	Envelope      baseverify.Envelope      `json:"envelope" yaml:"envelope"`
	Spec          baseverify.ProbeSpec     `json:"spec" yaml:"spec"`
	Stage         string                   `json:"stage" yaml:"stage"`
	Receipt       *baseverify.ProbeReceipt `json:"receipt,omitempty" yaml:"receipt,omitempty"`
	ErrorCode     string                   `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt     time.Time                `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time                `json:"updated_at" yaml:"updated_at"`
}
type BaseVerificationRelease struct {
	ID        string    `json:"id" yaml:"id"`
	BootID    string    `json:"boot_id" yaml:"boot_id"`
	ProbeID   string    `json:"probe_id" yaml:"probe_id"`
	ActorUID  uint32    `json:"actor_uid" yaml:"actor_uid"`
	AttemptID string    `json:"attempt_id" yaml:"attempt_id"`
	RootGUID  string    `json:"root_guid" yaml:"root_guid"`
	CheckedAt time.Time `json:"checked_at" yaml:"checked_at"`
}

func validateBaseProbe(s BaseProbe) error {
	if !importIDPattern.MatchString(s.ID) || !importIDPattern.MatchString(s.BootID) || s.Spec.Validate(s.Envelope) != nil || s.Envelope.Binding.StepID != s.ID || s.Envelope.Binding.Current.ReservationID != s.BootID || s.CreatedAt.IsZero() || s.UpdatedAt.Before(s.CreatedAt) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: !importIDPattern.MatchString(s.ID) || !importIDPattern.MatchString(s.BootID) || s.Spec.Validate(s.Envelope) != nil || s.Envelope.Binding.StepID != s.ID || s.Envelope.Binding.Current.ReservationID != s.BootID || s.Created"))
	}
	if s.Spec.Phase == "write" {
		if !importIDPattern.MatchString(s.InspectionID) || s.PredecessorID != "" {
			return errors.Join(baseverify.ErrInspection, errors.New("refused check: !importIDPattern.MatchString(s.InspectionID) || s.PredecessorID != \"\""))
		}
	} else if s.InspectionID != "" || !importIDPattern.MatchString(s.PredecessorID) || s.Spec.WriteStepID != s.PredecessorID {
		return baseverify.ErrInspection
	}
	if s.Stage == "planned" && s.Receipt == nil {
		return nil
	}
	if s.Stage != "checked" || s.Receipt == nil || s.Receipt.Validate(s.Envelope, s.Spec) != nil || s.ErrorCode != "" {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: s.Stage != \"checked\" || s.Receipt == nil || s.Receipt.Validate(s.Envelope, s.Spec) != nil || s.ErrorCode != \"\""))
	}
	return nil
}
func scanBaseProbe(row interface{ Scan(...any) error }) (BaseProbe, error) {
	var s BaseProbe
	var id, boot, plan, machine, phase, stage string
	var inspection, prior sql.NullString
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &boot, &plan, &machine, &inspection, &prior, &actor, &phase, &stage, &raw); err != nil {
		return s, err
	}
	if json.Unmarshal(raw, &s) != nil || validateBaseProbe(s) != nil || s.ID != id || s.BootID != boot || s.Envelope.Binding.PlanID != plan || s.Envelope.Binding.Current.MachineID != machine || s.InspectionID != inspection.String || s.PredecessorID != prior.String || s.ActorUID != actor || s.Spec.Phase != phase || s.Stage != stage {
		return s, errors.Join(baseverify.ErrInspection, errors.New("refused check: json.Unmarshal(raw, &s) != nil || validateBaseProbe(s) != nil || s.ID != id || s.BootID != boot || s.Envelope.Binding.PlanID != plan || s.Envelope.Binding.Current.MachineID != machine || s.InspectionID != inspection.Stri"))
	}
	return s, nil
}
func (r *Registry) baseProbe(ctx context.Context, boot string) (BaseProbe, error) {
	return scanBaseProbe(r.db.QueryRowContext(ctx, "SELECT "+baseProbeColumns+" FROM base_probes WHERE boot_id=?", boot))
}
func (r *Registry) probeByID(ctx context.Context, id string) (BaseProbe, error) {
	return scanBaseProbe(r.db.QueryRowContext(ctx, "SELECT "+baseProbeColumns+" FROM base_probes WHERE id=?", id))
}
func (r *Registry) probeChallenge(ctx context.Context, plan string) (BaseProbeChallenge, error) {
	var c BaseProbeChallenge
	var actor uint32
	var raw []byte
	if err := r.db.QueryRowContext(ctx, "SELECT actor_uid,record FROM base_probe_challenges WHERE plan_id=?", plan).Scan(&actor, &raw); err != nil {
		return c, err
	}
	if json.Unmarshal(raw, &c) != nil || c.Challenge.Validate() != nil || c.Challenge.PlanID != plan || c.ActorUID != actor || c.CreatedAt.IsZero() {
		return c, errors.Join(baseverify.ErrInspection, errors.New("refused check: json.Unmarshal(raw, &c) != nil || c.Challenge.Validate() != nil || c.Challenge.PlanID != plan || c.ActorUID != actor || c.CreatedAt.IsZero()"))
	}
	p, err := r.verificationPlan(ctx, plan)
	if err != nil || p.ActorUID != actor || c.Challenge.GenerationID != p.Source.ID || c.Challenge.SealingSHA256 != p.SealingSHA256 || len(c.Challenge.Clones) != len(p.Clones) {
		return c, errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || p.ActorUID != actor || c.Challenge.GenerationID != p.Source.ID || c.Challenge.SealingSHA256 != p.SealingSHA256 || len(c.Challenge.Clones) != len(p.Clones)"), err)
	}
	for i, clone := range p.Clones {
		v := c.Challenge.Clones[i]
		if v.MachineID != clone.Machine.ID || v.RootID != clone.Root.ID || v.RootGUID != clone.Root.GUID {
			return c, errors.Join(baseverify.ErrInspection, errors.New("refused check: v.MachineID != clone.Machine.ID || v.RootID != clone.Root.ID || v.RootGUID != clone.Root.GUID"))
		}
	}
	return c, nil
}

// Called only under storage admission, before any guest effect.
func (r *Registry) prepareProbeChallenge(ctx context.Context, p BaseVerificationPlan) (BaseProbeChallenge, error) {
	c, err := r.probeChallenge(ctx, p.ID)
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return c, err
	}
	c = BaseProbeChallenge{Challenge: baseverify.Challenge{Schema: 1, PlanID: p.ID, GenerationID: p.Source.ID, SealingSHA256: p.SealingSHA256}, ActorUID: p.ActorUID, CreatedAt: time.Now().UTC()}
	for _, clone := range p.Clones {
		nonce, err := newResourceID()
		if err != nil {
			return c, err
		}
		c.Challenge.Clones = append(c.Challenge.Clones, baseverify.ProbeClone{MachineID: clone.Machine.ID, RootID: clone.Root.ID, RootGUID: clone.Root.GUID, Nonce: nonce})
	}
	if c.Challenge.Validate() != nil {
		return c, errors.Join(baseverify.ErrInspection, errors.New("refused check: c.Challenge.Validate() != nil"))
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return c, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO base_probe_challenges(plan_id,actor_uid,record) VALUES(?,?,?)", p.ID, p.ActorUID, raw)
	return c, err
}
func (r *Registry) probeParent(ctx context.Context, s BaseProbe) error {
	ctx = r.retainedPreparationContext(ctx)
	// Reuse the original source/binding relation without interpreting it as an
	// initial inspection receipt. This path is observational and has no effects.
	if err := r.verificationEnvelopeParent(ctx, s.BootID, s.ActorUID, s.ID, s.Envelope); err != nil {
		return err
	}
	c, err := r.probeChallenge(ctx, s.Envelope.Binding.PlanID)
	if err != nil || !reflect.DeepEqual(c.Challenge, s.Spec.Challenge) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || !reflect.DeepEqual(c.Challenge, s.Spec.Challenge)"), err)
	}
	if s.Spec.Phase == "write" {
		initial, err := r.baseInspection(ctx, s.BootID)
		if err != nil || initial.ID != s.InspectionID || initial.Stage != "checked" || initial.ActorUID != s.ActorUID {
			return errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || initial.ID != s.InspectionID || initial.Stage != \"checked\" || initial.ActorUID != s.ActorUID"), err)
		}
		return r.inspectionParent(ctx, initial)
	}
	prior, err := r.probeByID(ctx, s.PredecessorID)
	if err != nil || prior.Spec.Phase != "write" || prior.Spec.VolumePolicy != s.Spec.VolumePolicy || prior.Stage != "checked" || prior.ActorUID != s.ActorUID || !reflect.DeepEqual(prior.Spec.Challenge, s.Spec.Challenge) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || prior.Spec.Phase != \"write\" || prior.Spec.VolumePolicy != s.Spec.VolumePolicy || prior.Stage != \"checked\" || prior.ActorUID != s.ActorUID || !reflect.DeepEqual(prior.Spec.Challenge, s.Spec.Challenge)"), err)
	}
	a, b := prior.Envelope.Binding, s.Envelope.Binding
	if a.Current.MachineID != b.Current.MachineID || a.Current.RootID != b.Current.RootID || a.Current.RootGUID != b.Current.RootGUID || a.Current.GuestBootID == b.Current.GuestBootID || a.GuestMachineID != b.GuestMachineID || a.Name != b.Name || !reflect.DeepEqual(a.PublicKeys, b.PublicKeys) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: a.Current.MachineID != b.Current.MachineID || a.Current.RootID != b.Current.RootID || a.Current.RootGUID != b.Current.RootGUID || a.Current.GuestBootID == b.Current.GuestBootID || a.GuestMachineID != b.GuestMachineID || "))
	}
	if err := r.probeParent(ctx, prior); err != nil {
		return err
	}
	boot, err := scanVerificationBoot(r.db.QueryRowContext(ctx, "SELECT "+verificationBootColumns+" FROM base_verification_boots WHERE id=?", prior.BootID))
	if err != nil || boot.Stage != "released" {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || boot.Stage != \"released\""), err)
	}
	release, err := r.verificationRelease(ctx, boot.ReleaseID)
	if err != nil || release.ProbeID != prior.ID || !releaseMatchesBoot(release, boot) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || release.ProbeID != prior.ID || !releaseMatchesBoot(release, boot)"), err)
	}
	if s.Stage == "checked" && !matchingProbeEffects(*s.Receipt, *prior.Receipt) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: s.Stage == \"checked\" && !matchingProbeEffects(*s.Receipt, *prior.Receipt)"))
	}
	return nil
}
func matchingProbeEffects(a, b baseverify.ProbeReceipt) bool {
	return reflect.DeepEqual(a.Volumes, b.Volumes) && a.RepositoriesSHA256 == b.RepositoriesSHA256 && a.DatabaseOID == b.DatabaseOID && a.DatabaseSHA256 == b.DatabaseSHA256
}
func (r *Registry) BaseProbes(ctx context.Context) ([]BaseProbe, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+baseProbeColumns+" FROM base_probes ORDER BY id")
	if err != nil {
		return nil, err
	}
	items := []BaseProbe{}
	for rows.Next() {
		s, err := scanBaseProbe(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		items = append(items, s)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for _, s := range items {
		if err := r.probeParent(ctx, s); err != nil {
			return nil, err
		}
	}
	return items, nil
}
func (r *Registry) BaseProbeChallenges(ctx context.Context) ([]BaseProbeChallenge, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT plan_id FROM base_probe_challenges ORDER BY plan_id")
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	items := []BaseProbeChallenge{}
	for _, id := range ids {
		c, err := r.probeChallenge(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, nil
}
