package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"reflect"
	"time"
)

const baseInspectionColumns = "id,boot_id,actor_uid,stage,record"
const baseInspectionTimeout = 30 * time.Minute

// BaseInspection retains one fixed initial inspection, not campaign success.
type BaseInspection struct {
	ID        string              `json:"id" yaml:"id"`
	BootID    string              `json:"boot_id" yaml:"boot_id"`
	ActorUID  uint32              `json:"actor_uid" yaml:"actor_uid"`
	Envelope  baseverify.Envelope `json:"envelope" yaml:"envelope"`
	Stage     string              `json:"stage" yaml:"stage"`
	Receipt   *baseverify.Receipt `json:"receipt,omitempty" yaml:"receipt,omitempty"`
	ErrorCode string              `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt time.Time           `json:"created_at" yaml:"created_at"`
	UpdatedAt time.Time           `json:"updated_at" yaml:"updated_at"`
}

func validateBaseInspection(s BaseInspection) error {
	if !importIDPattern.MatchString(s.ID) || !importIDPattern.MatchString(s.BootID) || s.Envelope.Validate() != nil || s.Envelope.Binding.StepID != s.ID || s.Envelope.Binding.Current.ReservationID != s.BootID || s.CreatedAt.IsZero() || s.UpdatedAt.Before(s.CreatedAt) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: !importIDPattern.MatchString(s.ID) || !importIDPattern.MatchString(s.BootID) || s.Envelope.Validate() != nil || s.Envelope.Binding.StepID != s.ID || s.Envelope.Binding.Current.ReservationID != s.BootID || s.CreatedAt.IsZ"))
	}
	if s.Stage == "planned" && s.Receipt == nil {
		return nil
	}
	if s.Stage != "checked" || s.Receipt == nil || s.Receipt.Validate(s.Envelope) != nil || s.ErrorCode != "" {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: s.Stage != \"checked\" || s.Receipt == nil || s.Receipt.Validate(s.Envelope) != nil || s.ErrorCode != \"\""))
	}
	return nil
}
func scanBaseInspection(row interface{ Scan(...any) error }) (BaseInspection, error) {
	var s BaseInspection
	var id, boot, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &boot, &actor, &stage, &raw); err != nil {
		return s, err
	}
	if json.Unmarshal(raw, &s) != nil || validateBaseInspection(s) != nil || s.ID != id || s.BootID != boot || s.ActorUID != actor || s.Stage != stage {
		return s, errors.Join(baseverify.ErrInspection, errors.New("refused check: json.Unmarshal(raw, &s) != nil || validateBaseInspection(s) != nil || s.ID != id || s.BootID != boot || s.ActorUID != actor || s.Stage != stage"))
	}
	return s, nil
}
func (r *Registry) baseInspection(ctx context.Context, boot string) (BaseInspection, error) {
	return scanBaseInspection(r.db.QueryRowContext(ctx, "SELECT "+baseInspectionColumns+" FROM base_inspections WHERE boot_id=?", boot))
}
func (r *Registry) inspectionParent(ctx context.Context, s BaseInspection) error {
	return r.verificationEnvelopeParent(ctx, s.BootID, s.ActorUID, s.ID, s.Envelope)
}
func (r *Registry) verificationEnvelopeParent(ctx context.Context, bootID string, actor uint32, id string, envelope baseverify.Envelope) error {
	b, err := scanVerificationBoot(r.db.QueryRowContext(ctx, "SELECT "+verificationBootColumns+" FROM base_verification_boots WHERE id=?", bootID))
	if err != nil {
		return err
	}
	binding := inspectionBinding(b, id, envelope.Recipe)
	if b.ActorUID != actor || !reflect.DeepEqual(binding, envelope.Binding) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: b.ActorUID != actor || !reflect.DeepEqual(binding, envelope.Binding)"))
	}
	p, err := r.verificationPlan(ctx, b.PlanID)
	if err != nil || p.ActorUID != actor || !verificationMember(p, b.Clone) || envelope.Recipe.Data.MachineID != p.SourceMachine.ID || envelope.Inputs.SHA256 != p.SealingSHA256 || envelope.Recipe.Data.DataResultSHA256 != p.DataResultSHA256 {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || p.ActorUID != actor || !verificationMember(p, b.Clone) || envelope.Recipe.Data.MachineID != p.SourceMachine.ID || envelope.Inputs.SHA256 != p.SealingSHA256 || envelope.Recipe.Data.DataResultSHA256 != p.Data"), err)
	}
	prepared, err := r.builderPreparation(ctx, p.Source.CaptureID)
	if err != nil || prepared.Application == nil || prepared.Application.Review.Data != envelope.Recipe.Data || prepared.Application.Inputs.SHA256 != envelope.Inputs.SHA256 || !bytes.Equal(prepared.Application.Inputs.Payload, envelope.Inputs.Payload) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || prepared.Application == nil || prepared.Application.Review.Data != envelope.Recipe.Data || prepared.Application.Inputs.SHA256 != envelope.Inputs.SHA256 || !bytes.Equal(prepared.Application.Inputs.Payload, e"), err)
	}
	return nil
}
func (r *Registry) BaseInspections(ctx context.Context) ([]BaseInspection, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+baseInspectionColumns+" FROM base_inspections ORDER BY id")
	if err != nil {
		return nil, err
	}
	items := []BaseInspection{}
	for rows.Next() {
		s, err := scanBaseInspection(rows)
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
		if err := r.inspectionParent(ctx, s); err != nil {
			return nil, err
		}
	}
	return items, nil
}
func inspectionBinding(b BaseVerificationBoot, id string, recipe baseverify.Recipe) baseverify.Binding {
	return baseverify.Binding{Storage: b.Storage, Current: baseseal.Binding{Schema: 1, ReservationID: b.ID, MachineID: b.Clone.Machine.ID, RootID: b.Clone.Root.ID, RootGUID: b.Clone.Root.GUID, GuestBootID: b.GuestBootID, GuestUser: b.Clone.Machine.GuestUser, SealingSHA256: recipe.Data.SealingSHA256, VerifierSHA256: recipe.VerifierSHA256}, StepID: id, PlanID: b.PlanID, GenerationID: b.Clone.Root.GenerationID, Name: b.Clone.Machine.Spec.Name, GuestMachineID: b.Identity.GuestMachineID, PublicKeys: b.Identity.PublicKeys, RecipeSHA256: recipe.RecipeSHA256}
}
func (r *Registry) saveBaseInspection(ctx context.Context, s BaseInspection, insert bool) error {
	if validateBaseInspection(s) != nil {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: validateBaseInspection(s) != nil"))
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if insert {
		_, err = r.db.ExecContext(ctx, "INSERT INTO base_inspections("+baseInspectionColumns+") VALUES(?,?,?,?,?)", s.ID, s.BootID, s.ActorUID, s.Stage, raw)
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE base_inspections SET stage=?,record=? WHERE id=? AND stage='planned'", s.Stage, raw, s.ID)
	return diskJournalResult(result, err)
}
func (r *Registry) prepareBaseInspection(ctx context.Context, bootID string, actor uint32) (BaseInspection, LaunchAttempt, *applicationVerifier, error) {
	var a LaunchAttempt
	if !importIDPattern.MatchString(bootID) {
		return BaseInspection{}, a, nil, errors.Join(baseverify.ErrInspection, errors.New("refused check: !importIDPattern.MatchString(bootID)"))
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	s, priorErr := r.baseInspection(ctx, bootID)
	if priorErr == nil {
		if s.ActorUID != actor {
			return s, a, nil, errors.Join(baseverify.ErrInspection, errors.New("refused check: s.ActorUID != actor"))
		}
		if err := r.inspectionParent(ctx, s); err != nil {
			return s, a, nil, err
		}
		if s.Stage == "checked" {
			return s, a, nil, nil
		}
	} else if !errors.Is(priorErr, sql.ErrNoRows) {
		return s, a, nil, priorErr
	}
	b, err := scanVerificationBoot(r.db.QueryRowContext(ctx, "SELECT "+verificationBootColumns+" FROM base_verification_boots WHERE id=?", bootID))
	if err != nil || b.ActorUID != actor || b.Stage != "held" {
		return s, a, nil, errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || b.ActorUID != actor || b.Stage != \"held\""), err)
	}
	p, err := r.verificationPlan(ctx, b.PlanID)
	if err != nil || p.Stage != "planned" || p.ActorUID != actor || !verificationMember(p, b.Clone) {
		return s, a, nil, errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil || p.Stage != \"planned\" || p.ActorUID != actor || !verificationMember(p, b.Clone)"), err)
	}
	if err := r.verificationSource(ctx, p); err != nil {
		return s, a, nil, err
	}
	if err := r.recheckVerificationBootStorage(ctx, b, p); err != nil {
		return s, a, nil, err
	}
	retained := ""
	if priorErr == nil {
		retained = s.Envelope.Recipe.VerifierSHA256
	}
	verifier, err := selectApplicationVerifier(ctx, r.launcher, retained)
	if err != nil {
		return s, a, nil, err
	}
	fail := func(err error) (BaseInspection, LaunchAttempt, *applicationVerifier, error) {
		_ = verifier.file.Close()
		return s, a, nil, err
	}
	if priorErr != nil {
		prepared, err := r.builderPreparation(ctx, p.Source.CaptureID)
		if err != nil || prepared.Application == nil {
			return fail(errors.Join(baseverify.ErrInspection, err))
		}
		recipe, err := verifier.inspectClone(ctx, prepared.Application.Inputs)
		if err != nil {
			return fail(err)
		}
		if recipe.Data != prepared.Application.Review.Data {
			return fail(baseverify.ErrInspection)
		}
		id, err := newResourceID()
		if err != nil {
			return fail(err)
		}
		now := time.Now().UTC()
		s = BaseInspection{ID: id, BootID: b.ID, ActorUID: actor, Envelope: baseverify.Envelope{Binding: inspectionBinding(b, id, recipe), Inputs: prepared.Application.Inputs, Recipe: recipe}, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	} else {
		recipe, err := verifier.inspectClone(ctx, s.Envelope.Inputs)
		if err != nil || recipe != s.Envelope.Recipe {
			return fail(errors.Join(baseverify.ErrInspection, err))
		}
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	a, err = r.launchAttempt(ctx, b.AttemptID)
	if err != nil || a.Stage != "running" || a.Desired != "running" || a.Plan.Root != b.Clone.Root || a.Plan.Spec != b.Clone.Machine.Spec || a.HostBootID != b.HostBootID || a.Process.GuestBootID != b.GuestBootID || a.Process.InvocationID != b.InvocationID || !a.Process.ControlReady || r.guestStreams[b.Clone.Machine.ID] != 0 {
		return fail(errors.Join(baseverify.ErrInspection, err))
	}
	if priorErr != nil {
		if err := r.saveBaseInspection(ctx, s, true); err != nil {
			return fail(err)
		}
	}
	if r.guestStreams == nil {
		r.guestStreams = make(map[string]uint32)
	}
	r.guestStreams[b.Clone.Machine.ID]++
	return s, a, verifier, nil
}

// InspectBaseVerificationBoot journals selection before guest contact. The held
// boot remains reserved after a checked initial receipt; later campaign steps
// and publication have their own completion gates.
func (r *Registry) InspectBaseVerificationBoot(ctx context.Context, id string, actor uint32) (BaseInspection, error) {
	ctx, cancel := context.WithTimeout(ctx, baseInspectionTimeout)
	defer cancel()
	s, a, verifier, err := r.prepareBaseInspection(ctx, id, actor)
	if err != nil {
		return s, err
	}
	if verifier == nil {
		return s, nil
	}
	defer func() { _ = verifier.file.Close(); r.releaseGuestControl(a.MachineID) }()
	fail := func(cause error) (BaseInspection, error) {
		s.ErrorCode = "clone-inspection-incomplete"
		s.UpdatedAt = time.Now().UTC()
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		return s, errors.Join(baseverify.ErrInspection, cause, r.saveBaseInspection(cleanup, s, false))
	}
	if err := r.deliverBaseInspection(ctx, a, s, verifier); err != nil {
		return fail(err)
	}
	receipt, err := r.executeBaseInspection(ctx, a, s)
	if err != nil {
		return fail(err)
	}
	s.Stage, s.Receipt, s.ErrorCode, s.UpdatedAt = "checked", &receipt, "", time.Now().UTC()
	if err := r.saveBaseInspection(ctx, s, false); err != nil {
		return s, errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil"), err)
	}
	return s, nil
}
