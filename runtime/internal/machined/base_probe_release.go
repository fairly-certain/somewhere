package machined

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

func validVerificationRelease(s BaseVerificationRelease) bool {
	return importIDPattern.MatchString(s.ID) && importIDPattern.MatchString(s.BootID) && importIDPattern.MatchString(s.ProbeID) && importIDPattern.MatchString(s.AttemptID) && validDiskGUID(s.RootGUID) && !s.CheckedAt.IsZero()
}
func (r *Registry) verificationRelease(ctx context.Context, id string) (BaseVerificationRelease, error) {
	var s BaseVerificationRelease
	var key, boot, probe string
	var actor uint32
	var raw []byte
	if err := r.db.QueryRowContext(ctx, "SELECT "+verificationReleaseColumns+" FROM base_verification_releases WHERE id=?", id).Scan(&key, &boot, &probe, &actor, &raw); err != nil {
		return s, err
	}
	if json.Unmarshal(raw, &s) != nil || !validVerificationRelease(s) || s.ID != key || s.BootID != boot || s.ProbeID != probe || s.ActorUID != actor {
		return s, ErrBaseVerification
	}
	return s, nil
}
func releaseMatchesBoot(s BaseVerificationRelease, b BaseVerificationBoot) bool {
	return s.ID == b.ReleaseID && s.BootID == b.ID && s.ActorUID == b.ActorUID && s.AttemptID == b.AttemptID && s.RootGUID == b.Clone.Root.GUID
}
func (r *Registry) checkedVerificationRelease(ctx context.Context, b BaseVerificationBoot) (BaseVerificationRelease, error) {
	s, err := r.verificationRelease(ctx, b.ReleaseID)
	if err != nil || b.Stage != "released" || !releaseMatchesBoot(s, b) {
		return s, errors.Join(ErrBaseVerification, err)
	}
	probe, err := r.probeByID(ctx, s.ProbeID)
	if err != nil || probe.BootID != b.ID || probe.ActorUID != b.ActorUID || probe.Stage != "checked" || s.CheckedAt.Before(probe.UpdatedAt) {
		return s, errors.Join(ErrBaseVerification, err)
	}
	return s, r.probeParent(ctx, probe)
}
func (r *Registry) BaseVerificationReleases(ctx context.Context) ([]BaseVerificationRelease, error) {
	boots, err := r.BaseVerificationBoots(ctx)
	if err != nil {
		return nil, err
	}
	items := []BaseVerificationRelease{}
	for _, b := range boots {
		if b.Stage == "released" {
			s, err := r.checkedVerificationRelease(ctx, b)
			if err != nil {
				return nil, err
			}
			items = append(items, s)
		}
	}
	return items, nil
}

// ReleaseBaseVerificationBoot retains checked probe and inactivity evidence.
// It permits the next cold step, never publication or caller-authored success.
func (r *Registry) ReleaseBaseVerificationBoot(ctx context.Context, id string, actor uint32) (BaseVerificationRelease, error) {
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	var result BaseVerificationRelease
	if !importIDPattern.MatchString(id) {
		return result, ErrBaseVerification
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	b, err := scanVerificationBoot(r.db.QueryRowContext(ctx, "SELECT "+verificationBootColumns+" FROM base_verification_boots WHERE id=?", id))
	if err != nil || b.ActorUID != actor {
		return result, errors.Join(ErrBaseVerification, err)
	}
	if b.Stage == "released" {
		return r.checkedVerificationRelease(ctx, b)
	}
	if b.Stage != "held" {
		return result, ErrBaseVerification
	}
	p, err := r.verificationPlan(ctx, b.PlanID)
	if err != nil || p.Stage != "planned" || p.ActorUID != actor || !verificationMember(p, b.Clone) {
		return result, errors.Join(ErrBaseVerification, err)
	}
	step, err := r.baseProbe(ctx, b.ID)
	if err != nil || step.Stage != "checked" || step.ActorUID != actor {
		return result, errors.Join(ErrBaseVerification, err)
	}
	if err := r.probeParent(ctx, step); err != nil {
		return result, err
	}
	if err := r.verificationCloneCurrent(ctx, b.Clone); err != nil {
		return result, err
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	a, err := r.launchAttempt(ctx, b.AttemptID)
	if err != nil || a.MachineID != b.Clone.Machine.ID || a.Plan.Root != b.Clone.Root || a.Plan.Spec != b.Clone.Machine.Spec || a.HostBootID != b.HostBootID || a.Process.GuestBootID != b.GuestBootID || a.Process.InvocationID != b.InvocationID || !launchTerminal(a.Stage) || r.guestStreams[b.Clone.Machine.ID] != 0 {
		return result, errors.Join(ErrBaseVerification, err)
	}
	observed, err := r.launcher.Observe(ctx, a)
	if err != nil || !observed.Inactive {
		return result, errors.Join(ErrBaseVerification, err)
	}
	key, err := newResourceID()
	if err != nil {
		return result, err
	}
	now := time.Now().UTC()
	result = BaseVerificationRelease{ID: key, BootID: id, ProbeID: step.ID, ActorUID: actor, AttemptID: a.ID, RootGUID: b.Clone.Root.GUID, CheckedAt: now}
	b.Stage, b.ReleaseID, b.UpdatedAt = "released", key, now
	raw, err := json.Marshal(result)
	if err != nil {
		return result, err
	}
	bootRaw, err := json.Marshal(b)
	if err != nil {
		return result, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "INSERT INTO base_verification_releases("+verificationReleaseColumns+") VALUES(?,?,?,?,?)", key, id, step.ID, actor, raw); err != nil {
		return result, err
	}
	updated, err := tx.ExecContext(ctx, "UPDATE base_verification_boots SET stage='released',release_id=?,record=? WHERE id=? AND stage='held'", key, bootRaw, id)
	if err := diskJournalResult(updated, err); err != nil {
		return result, err
	}
	return result, tx.Commit()
}
