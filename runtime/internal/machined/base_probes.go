package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

func (r *Registry) saveBaseProbe(ctx context.Context, s BaseProbe, insert bool) error {
	if validateBaseProbe(s) != nil {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: validateBaseProbe(s) != nil"))
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if insert {
		var initial, prior any
		if s.InspectionID != "" {
			initial = s.InspectionID
		}
		if s.PredecessorID != "" {
			prior = s.PredecessorID
		}
		_, err = r.db.ExecContext(ctx, "INSERT INTO base_probes("+baseProbeColumns+") VALUES(?,?,?,?,?,?,?,?,?,?)", s.ID, s.BootID, s.Envelope.Binding.PlanID, s.Envelope.Binding.Current.MachineID, initial, prior, s.ActorUID, s.Spec.Phase, s.Stage, raw)
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE base_probes SET stage=?,record=? WHERE id=? AND stage='planned'", s.Stage, raw, s.ID)
	return diskJournalResult(result, err)
}
func (r *Registry) prepareBaseProbe(ctx context.Context, bootID string, actor uint32) (BaseProbe, LaunchAttempt, *applicationVerifier, error) {
	var a LaunchAttempt
	if !importIDPattern.MatchString(bootID) {
		return BaseProbe{}, a, nil, errors.Join(baseverify.ErrInspection, errors.New("refused check: !importIDPattern.MatchString(bootID)"))
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	s, priorErr := r.baseProbe(ctx, bootID)
	if priorErr == nil {
		if s.ActorUID != actor {
			return s, a, nil, errors.Join(baseverify.ErrInspection, errors.New("refused check: s.ActorUID != actor"))
		}
		if err := r.probeParent(ctx, s); err != nil {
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
	fail := func(err error) (BaseProbe, LaunchAttempt, *applicationVerifier, error) {
		_ = verifier.file.Close()
		return s, a, nil, err
	}
	if priorErr != nil {
		// Infer phase from retained history, never caller phase/receipt claims.
		previous, previousErr := scanBaseProbe(r.db.QueryRowContext(ctx, "SELECT "+baseProbeColumns+" FROM base_probes WHERE plan_id=? AND machine_id=? AND phase='write'", p.ID, b.Clone.Machine.ID))
		var initialID string
		if errors.Is(previousErr, sql.ErrNoRows) {
			initial, err := r.baseInspection(ctx, b.ID)
			if err != nil || initial.Stage != "checked" || initial.ActorUID != actor {
				return fail(errors.Join(baseverify.ErrInspection, err))
			}
			if err := r.inspectionParent(ctx, initial); err != nil {
				return fail(err)
			}
			initialID = initial.ID
		} else {
			if previousErr == nil && p.Gate.Effective() == LocalGate {
				return fail(failedAt(verificationStepPhase, errors.Join(baseverify.ErrInspection, fmt.Errorf("local gate plan %s has no cold persistence probe; clone %s already wrote %s", p.ID, b.Clone.Machine.ID, previous.ID))))
			}
			if previousErr != nil || previous.Stage != "checked" {
				return fail(errors.Join(baseverify.ErrInspection, previousErr))
			}
			if err := r.probeParent(ctx, previous); err != nil {
				return fail(err)
			}
			old, err := scanVerificationBoot(r.db.QueryRowContext(ctx, "SELECT "+verificationBootColumns+" FROM base_verification_boots WHERE id=?", previous.BootID))
			if err != nil || old.Stage != "released" || old.GuestBootID == b.GuestBootID {
				return fail(errors.Join(baseverify.ErrInspection, err))
			}
			if _, err := r.checkedVerificationRelease(ctx, old); err != nil {
				return fail(err)
			}
		}
		prepared, err := r.builderPreparation(ctx, p.Source.CaptureID)
		if err != nil || prepared.Application == nil {
			return fail(errors.Join(baseverify.ErrInspection, err))
		}
		recipe, err := verifier.inspectProbe(ctx, prepared.Application.Inputs)
		if err != nil || recipe.Data != prepared.Application.Review.Data {
			return fail(errors.Join(baseverify.ErrInspection, err))
		}
		id, err := newResourceID()
		if err != nil {
			return fail(err)
		}
		c, err := r.prepareProbeChallenge(ctx, p)
		if err != nil {
			return fail(err)
		}
		now := time.Now().UTC()
		s = BaseProbe{ID: id, BootID: b.ID, InspectionID: initialID, ActorUID: actor, Envelope: baseverify.Envelope{Binding: inspectionBinding(b, id, recipe), Inputs: prepared.Application.Inputs, Recipe: recipe}, Spec: baseverify.ProbeSpec{Challenge: c.Challenge, Phase: "write", WriteStepID: id}, Stage: "planned", CreatedAt: now, UpdatedAt: now}
		if p.StorageLayoutID != "" {
			s.Spec.VolumePolicy = baseverify.CompleteVolumePolicy
		}
		if initialID == "" {
			s.PredecessorID = previous.ID
			s.Spec.Phase = "persist"
			s.Spec.WriteStepID = previous.ID
			s.Spec.VolumePolicy = previous.Spec.VolumePolicy
		}
	} else {
		recipe, err := verifier.inspectProbe(ctx, s.Envelope.Inputs)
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
		if err := r.saveBaseProbe(ctx, s, true); err != nil {
			return fail(err)
		}
	}
	if r.guestStreams == nil {
		r.guestStreams = make(map[string]uint32)
	}
	r.guestStreams[b.Clone.Machine.ID]++
	return s, a, verifier, nil
}
func (r *Registry) ProbeBaseVerificationBoot(ctx context.Context, id string, actor uint32) (BaseProbe, error) {
	ctx, cancel := context.WithTimeout(ctx, baseInspectionTimeout)
	defer cancel()
	s, a, v, err := r.prepareBaseProbe(ctx, id, actor)
	if err != nil {
		return s, err
	}
	if v == nil {
		return s, nil
	}
	defer func() { _ = v.file.Close(); r.releaseGuestControl(a.MachineID) }()
	fail := func(cause error) (BaseProbe, error) {
		s.ErrorCode = "clone-probe-incomplete"
		s.UpdatedAt = time.Now().UTC()
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		return s, errors.Join(baseverify.ErrInspection, cause, r.saveBaseProbe(cleanup, s, false))
	}
	if err := r.deliverBaseProbe(ctx, a, s, v); err != nil {
		return fail(err)
	}
	receipt, err := r.executeBaseProbe(ctx, a, s)
	if err != nil {
		return fail(err)
	}
	checked := s
	checked.Stage, checked.Receipt, checked.ErrorCode, checked.UpdatedAt = "checked", &receipt, "", time.Now().UTC()
	if err := r.probeParent(ctx, checked); err != nil {
		return fail(err)
	}
	s = checked
	if err := r.saveBaseProbe(ctx, s, false); err != nil {
		return s, errors.Join(baseverify.ErrInspection, errors.New("refused check: err != nil"), err)
	}
	return s, nil
}
