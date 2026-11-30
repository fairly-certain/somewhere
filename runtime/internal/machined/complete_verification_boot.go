package machined

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type BaseVerificationStartRequest struct {
	PlanID          string `json:"plan_id,omitempty" yaml:"plan_id,omitempty"`
	MachineID       string `json:"machine_id" yaml:"machine_id"`
	StorageLayoutID string `json:"storage_layout_id" yaml:"storage_layout_id"`
}

func completeVerificationBootRequest(p BaseVerificationPlan, c BaseVerificationClone) string {
	return portableBootRequest(p.ID, "application:"+c.Machine.ID)
}

// The plan is the durable boot authority. A caller cannot choose a launch key
// or use this authority for another clone, layout or ordinary networked boot.
func (r *Registry) StartBaseVerificationClone(ctx context.Context, q BaseVerificationStartRequest, actor uint32) (LaunchAttempt, error) {
	if !importIDPattern.MatchString(q.PlanID) || !importIDPattern.MatchString(q.MachineID) || !importIDPattern.MatchString(q.StorageLayoutID) {
		return LaunchAttempt{}, ErrBaseVerification
	}
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	finish, err := r.beginMachineState(ctx, q.MachineID)
	if err != nil {
		return LaunchAttempt{}, err
	}
	defer finish()
	r.storageMu.Lock()
	p, c, err := r.completeVerificationStartSource(ctx, q, actor)
	phase := ""
	if err == nil {
		phase, err = r.completeVerificationBootPhase(ctx, p, c)
	}
	r.storageMu.Unlock()
	if err != nil {
		return LaunchAttempt{}, err
	}
	a, err := r.startIsolatedBoot(ctx, c.Machine, actor, p.ID, phase+":"+c.Machine.ID)
	if err != nil {
		return a, err
	}
	if err := r.activateGuestBoot(ctx, a); err != nil {
		return a, err
	}
	a, err = r.waitLaunch(ctx, a, "running")
	if err != nil {
		return a, err
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	current, err := r.verificationPlan(ctx, p.ID)
	if err != nil || current.Stage != "planned" || !verificationMember(current, c) {
		return a, errors.Join(ErrBaseVerification, err)
	}
	a, err = r.launchAttempt(ctx, a.ID)
	if err != nil || a.Stage != "running" || a.Desired != "running" || !completeVerificationAttempt(p, c, a) {
		return a, errors.Join(ErrBaseVerification, err)
	}
	return a, nil
}

func (r *Registry) completeVerificationStartSource(ctx context.Context, q BaseVerificationStartRequest, actor uint32) (BaseVerificationPlan, BaseVerificationClone, error) {
	p, err := r.verificationPlan(ctx, q.PlanID)
	var c BaseVerificationClone
	if err != nil || p.StorageLayoutID == "" || p.StorageLayoutID != q.StorageLayoutID || p.Stage != "planned" || p.ActorUID != actor {
		return p, c, errors.Join(ErrBaseVerification, err)
	}
	for _, item := range p.Clones {
		if item.Machine.ID == q.MachineID {
			c = item
		}
	}
	if c.Machine.ID == "" {
		return p, c, ErrBaseVerification
	}
	if err := r.completeVerificationSource(ctx, p); err != nil {
		return p, c, err
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if r.guestStreams[c.Machine.ID] != 0 {
		return p, c, ErrBaseVerification
	}
	return p, c, r.verificationCloneAdmission(ctx, p, c)
}

func completeVerificationAttempt(p BaseVerificationPlan, c BaseVerificationClone, a LaunchAttempt) bool {
	return p.StorageLayoutID != "" && c.Storage != nil && a.ActorUID == p.ActorUID && a.MachineID == c.Machine.ID && a.Mode == portableRestoreMode && (a.RequestID == completeVerificationBootRequest(p, c) || a.RequestID == portableBootRequest(p.ID, "persistence:"+c.Machine.ID)) && a.Plan.Spec == c.Machine.Spec && a.Plan.Root == c.Root && a.Plan.Network == nil && layoutDigest(a.Plan.StorageLayout) == layoutDigest(&c.Storage.Layout)
}

func (r *Registry) completeVerificationBootAdmission(ctx context.Context, machine, request string, actor uint32) error {
	items, err := r.readVerificationPlans(ctx, machine, actor)
	if err != nil {
		return err
	}
	for _, p := range items {
		if p.StorageLayoutID == "" || p.ActorUID != actor || p.Stage != "planned" {
			continue
		}
		for _, c := range p.Clones {
			if c.Machine.ID == machine {
				phase, err := r.completeVerificationBootPhase(ctx, p, c)
				if err != nil {
					return err
				}
				if request == portableBootRequest(p.ID, phase+":"+c.Machine.ID) {
					return r.verificationCloneAdmission(ctx, p, c)
				}
			}
		}
	}
	return ErrBaseVerification
}

func (r *Registry) completeVerificationStartingAttempt(ctx context.Context, a LaunchAttempt) bool {
	items, err := r.readVerificationPlans(ctx, a.MachineID, a.ActorUID)
	if err != nil || a.Stage != "starting" || a.Desired != "running" {
		return false
	}
	for _, p := range items {
		for _, c := range p.Clones {
			if completeVerificationAttempt(p, c, a) {
				return true
			}
		}
	}
	return false
}

// A held application boot can be stopped through its exact plan without
// releasing its inspection/probe fence or granting ordinary clone admission.
func (r *Registry) StopBaseVerificationClone(ctx context.Context, q BaseVerificationStartRequest, actor uint32) (LaunchAttempt, error) {
	if !importIDPattern.MatchString(q.PlanID) || !importIDPattern.MatchString(q.MachineID) || !importIDPattern.MatchString(q.StorageLayoutID) {
		return LaunchAttempt{}, ErrBaseVerification
	}
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	finish, err := r.beginMachineState(ctx, q.MachineID)
	if err != nil {
		return LaunchAttempt{}, err
	}
	defer finish()
	p, err := r.verificationPlan(ctx, q.PlanID)
	if err != nil || p.ActorUID != actor || p.StorageLayoutID != q.StorageLayoutID {
		return LaunchAttempt{}, errors.Join(ErrBaseVerification, err)
	}
	for _, c := range p.Clones {
		if c.Machine.ID != q.MachineID {
			continue
		}
		var id string
		if err := r.db.QueryRowContext(ctx, "SELECT id FROM launch_attempts WHERE actor_uid=? AND request_id IN (?,?) ORDER BY rowid DESC LIMIT 1", actor, completeVerificationBootRequest(p, c), portableBootRequest(p.ID, "persistence:"+c.Machine.ID)).Scan(&id); err != nil {
			return LaunchAttempt{}, err
		}
		a, err := r.launchAttempt(ctx, id)
		if err != nil || !completeVerificationAttempt(p, c, a) {
			return a, errors.Join(ErrBaseVerification, err)
		}
		if err := r.stopIsolatedBoot(ctx, c.Machine.ID, actor, a.ID); err != nil {
			return a, err
		}
		return r.launchAttempt(ctx, id)
	}
	return LaunchAttempt{}, ErrBaseVerification
}

// A second cold boot is authorised by the retained checked write and its
// positively inactive release. Caller phase or success claims are never used.
func (r *Registry) completeVerificationBootPhase(ctx context.Context, p BaseVerificationPlan, c BaseVerificationClone) (string, error) {
	prior, err := scanBaseProbe(r.db.QueryRowContext(ctx, "SELECT "+baseProbeColumns+" FROM base_probes WHERE plan_id=? AND machine_id=? AND phase='write'", p.ID, c.Machine.ID))
	if errors.Is(err, sql.ErrNoRows) {
		return "application", nil
	}
	if err != nil {
		return "", err
	}
	if err := r.probeParent(ctx, prior); err != nil {
		return "", err
	}
	if prior.Stage != "checked" {
		return "application", nil
	}
	b, err := scanVerificationBoot(r.db.QueryRowContext(ctx, "SELECT "+verificationBootColumns+" FROM base_verification_boots WHERE id=?", prior.BootID))
	if err != nil {
		return "", err
	}
	if b.Stage == "held" {
		return "application", nil
	}
	if b.Stage != "released" {
		return "", ErrBaseVerification
	}
	if _, err := r.checkedVerificationRelease(ctx, b); err != nil {
		return "", err
	}
	if p.Gate.Effective() == LocalGate {
		return "", failedAt(verificationStepPhase, errors.Join(ErrBaseVerification, fmt.Errorf("local gate plan %s boots clone %s once; its write proof is already released, so certify the plan instead", p.ID, c.Machine.ID)))
	}
	return "persistence", nil
}
