package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"io"
	"reflect"
	"time"
)

var ErrBaseVerification = errors.New("base verification reservation requires inspection; retain its source, clones and bound boot")

const verificationPlanColumns = "id,generation_id,first_machine_id,first_root_id,second_machine_id,second_root_id,actor_uid,request_id,stage,record,storage_layout_id"
const verificationBootColumns = "id,plan_id,machine_id,root_id,attempt_id,actor_uid,request_id,stage,release_id,record,storage_sha256"

// BaseVerificationPlan retains eligible source/clone identities, never success claims.
type BaseVerificationPlan struct {
	// Gate is empty on plans made before gates existed; those are complete campaigns.
	Gate             BaseVerificationGate    `json:"gate,omitempty" yaml:"gate,omitempty"`
	StorageLayoutID  string                  `json:"storage_layout_id,omitempty" yaml:"storage_layout_id,omitempty"`
	ID               string                  `json:"id" yaml:"id"`
	Source           BaseGeneration          `json:"source" yaml:"source"`
	SourceMachine    Machine                 `json:"source_machine" yaml:"source_machine"`
	SealingSHA256    string                  `json:"sealing_sha256" yaml:"sealing_sha256"`
	DataResultSHA256 string                  `json:"data_result_sha256" yaml:"data_result_sha256"`
	Clones           []BaseVerificationClone `json:"clones" yaml:"clones"`
	ActorUID         uint32                  `json:"actor_uid" yaml:"actor_uid"`
	RequestID        string                  `json:"request_id" yaml:"request_id"`
	Stage            string                  `json:"stage" yaml:"stage"`
	CreatedAt        time.Time               `json:"created_at" yaml:"created_at"`
	UpdatedAt        time.Time               `json:"updated_at" yaml:"updated_at"`
}

type BaseVerificationClone struct {
	Storage *VerificationCloneStorage `json:"storage,omitempty" yaml:"storage,omitempty"`
	Machine Machine                   `json:"machine" yaml:"machine"`
	Root    RootDisk                  `json:"root" yaml:"root"`
}

// BaseVerificationRequest names the plan's clones. A local gate plan names one
// clone and leaves SecondMachineID empty; an empty Gate asks for the complete campaign.
type BaseVerificationRequest struct {
	Gate            BaseVerificationGate `json:"gate,omitempty" yaml:"gate,omitempty"`
	StorageLayoutID string               `json:"storage_layout_id,omitempty" yaml:"storage_layout_id,omitempty"`
	GenerationID    string               `json:"generation_id" yaml:"generation_id"`
	FirstMachineID  string               `json:"first_machine_id" yaml:"first_machine_id"`
	SecondMachineID string               `json:"second_machine_id" yaml:"second_machine_id"`
	RequestID       string               `json:"request_id" yaml:"request_id"`
}

// BaseVerificationBoot reserves one running boot for later fixed guest checks.
// A checked inactive release permits cold verification, never publication.
type BaseVerificationBoot struct {
	Storage      *baseverify.Storage   `json:"storage,omitempty" yaml:"storage,omitempty"`
	ReleaseID    string                `json:"release_id,omitempty" yaml:"release_id,omitempty"`
	ID           string                `json:"id" yaml:"id"`
	PlanID       string                `json:"plan_id" yaml:"plan_id"`
	Clone        BaseVerificationClone `json:"clone" yaml:"clone"`
	AttemptID    string                `json:"attempt_id" yaml:"attempt_id"`
	HostBootID   string                `json:"host_boot_id" yaml:"host_boot_id"`
	GuestBootID  string                `json:"guest_boot_id" yaml:"guest_boot_id"`
	InvocationID string                `json:"invocation_id" yaml:"invocation_id"`
	Identity     GuestInstanceIdentity `json:"identity" yaml:"identity"`
	ActorUID     uint32                `json:"actor_uid" yaml:"actor_uid"`
	RequestID    string                `json:"request_id" yaml:"request_id"`
	Stage        string                `json:"stage" yaml:"stage"`
	CreatedAt    time.Time             `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time             `json:"updated_at" yaml:"updated_at"`
}

type BaseVerificationBootRequest struct {
	StorageLayoutID string `json:"storage_layout_id,omitempty" yaml:"storage_layout_id,omitempty"`
	PlanID          string `json:"plan_id" yaml:"plan_id"`
	MachineID       string `json:"machine_id" yaml:"machine_id"`
	RequestID       string `json:"request_id" yaml:"request_id"`
}

func validateVerificationPlan(p BaseVerificationPlan) error {
	if (p.Source.DiskGenerationID != "") != (p.StorageLayoutID != "") || p.StorageLayoutID != "" && !importIDPattern.MatchString(p.StorageLayoutID) || !importIDPattern.MatchString(p.ID) || validateGeneration(p.Source) != nil || !importIDPattern.MatchString(p.RequestID) || !artifactDigestPattern.MatchString(p.SealingSHA256) || !artifactDigestPattern.MatchString(p.DataResultSHA256) || !p.Gate.Valid() || p.Gate.Effective() == LocalGate && p.StorageLayoutID == "" || len(p.Clones) != p.Gate.Clones() || (p.Stage != "planned" && p.Stage != "abandoned") || !importIDPattern.MatchString(p.SourceMachine.ID) || p.SourceMachine.Spec.Purpose != BaseBuilderPurpose || p.CreatedAt.IsZero() || p.UpdatedAt.Before(p.CreatedAt) {
		return ErrBaseVerification
	}
	for _, c := range p.Clones {
		m, d := c.Machine, c.Root
		s := p.SourceMachine
		if !importIDPattern.MatchString(m.ID) || m.OwnerUID != p.ActorUID || m.Spec.Purpose != BaseVerificationPurpose || m.Spec.GenerationID != p.Source.ID || m.Spec.GuestIdentity != 1 || m.Spec.ImageSHA256 != s.Spec.ImageSHA256 || m.Spec.KernelSHA256 != s.Spec.KernelSHA256 || m.Spec.VMMSHA256 != s.Spec.VMMSHA256 || m.GuestUser != s.GuestUser || m.GuestProtocol != s.GuestProtocol || m.RuntimeVersion != s.RuntimeVersion || m.Architecture != s.Architecture || m.KernelRelease != s.KernelRelease || !importIDPattern.MatchString(d.ID) || d.MachineID != m.ID || d.GenerationID != p.Source.ID || !verificationCloneSourceValid(c, p.Source) || d.Stage != "ready" || !validDiskGUID(d.GUID) || d.CapacityBytes != int64(m.Spec.DiskGiB)<<30 {
			return ErrBaseVerification
		}
	}
	if len(p.Clones) == 1 {
		return nil
	}
	a, b := p.Clones[0], p.Clones[1]
	if a.Machine.ID == b.Machine.ID || a.Root.ID == b.Root.ID || a.Root.GUID == b.Root.GUID || a.Machine.MAC == b.Machine.MAC || a.Machine.VSockCID == b.Machine.VSockCID {
		return ErrBaseVerification
	}
	return nil
}

func scanVerificationPlan(row interface{ Scan(...any) error }) (BaseVerificationPlan, error) {
	var p BaseVerificationPlan
	var id, g, m1, r1, request, stage string
	var actor uint32
	var raw []byte
	var m2, r2, layout sql.NullString
	if err := row.Scan(&id, &g, &m1, &r1, &m2, &r2, &actor, &request, &stage, &raw, &layout); err != nil {
		return p, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&p) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || p.StorageLayoutID != layout.String || layout.Valid != (p.StorageLayoutID != "") || validateVerificationPlan(p) != nil || p.ID != id || p.Source.ID != g || p.Clones[0].Machine.ID != m1 || p.Clones[0].Root.ID != r1 || !planSecondMatches(p, m2, r2) || p.ActorUID != actor || p.RequestID != request || p.Stage != stage {
		return p, ErrBaseVerification
	}
	return p, nil
}

// planSecondMatches checks the second clone columns: present for a complete
// campaign, absent for a local gate plan.
func planSecondMatches(p BaseVerificationPlan, machine, root sql.NullString) bool {
	if len(p.Clones) < 2 {
		return !machine.Valid && !root.Valid
	}
	return machine.Valid && root.Valid && p.Clones[1].Machine.ID == machine.String && p.Clones[1].Root.ID == root.String
}

// planSecondColumns returns the second clone's column values, NULL for a local gate plan.
func planSecondColumns(p BaseVerificationPlan) (any, any) {
	if len(p.Clones) < 2 {
		return nil, nil
	}
	return p.Clones[1].Machine.ID, p.Clones[1].Root.ID
}

// validateVerificationRequest names what a plan request lacks for its gate.
func validateVerificationRequest(q BaseVerificationRequest) error {
	if !q.Gate.Valid() {
		return failedAt(verificationStepGate, fmt.Errorf("unknown verification gate %q; use %s or %s", q.Gate, CompleteCampaignGate, LocalGate))
	}
	if q.StorageLayoutID != "" && !importIDPattern.MatchString(q.StorageLayoutID) || !importIDPattern.MatchString(q.GenerationID) || !importIDPattern.MatchString(q.FirstMachineID) || !importIDPattern.MatchString(q.RequestID) {
		return failedAt(verificationStepRequest, errors.New("request needs a generation ID, a first machine ID and a request ID, each 32 hexadecimal characters"))
	}
	switch q.Gate.Effective() {
	case LocalGate:
		if q.StorageLayoutID == "" || q.SecondMachineID != "" {
			return failedAt(verificationStepGate, errors.New("a local gate plan verifies one clone of a complete storage layout: name the storage layout and no second machine"))
		}
	case CompleteCampaignGate:
		if !importIDPattern.MatchString(q.SecondMachineID) || q.FirstMachineID == q.SecondMachineID {
			return failedAt(verificationStepGate, errors.New("a complete campaign verifies two independent clones: name a second machine that differs from the first"))
		}
	}
	return nil
}

// sameVerificationRequest reports whether a retained plan answers this request.
func sameVerificationRequest(p BaseVerificationPlan, q BaseVerificationRequest) bool {
	if p.Gate.Effective() != q.Gate.Effective() || p.StorageLayoutID != q.StorageLayoutID || p.Source.ID != q.GenerationID || len(p.Clones) != q.Gate.Clones() || p.Clones[0].Machine.ID != q.FirstMachineID {
		return false
	}
	return len(p.Clones) == 1 || p.Clones[1].Machine.ID == q.SecondMachineID
}
func (r *Registry) verificationPlan(ctx context.Context, id string) (BaseVerificationPlan, error) {
	p, err := scanVerificationPlan(r.db.QueryRowContext(ctx, "SELECT "+verificationPlanColumns+" FROM base_verifications WHERE id=?", id))
	if err == nil && p.StorageLayoutID != "" {
		err = r.completeVerificationRecords(ctx, p)
	}
	return p, err
}
func (r *Registry) BaseVerificationPlans(ctx context.Context) ([]BaseVerificationPlan, error) {
	return r.readVerificationPlans(ctx, "", 0)
}

func (r *Registry) readVerificationPlans(ctx context.Context, machine string, actor uint32) ([]BaseVerificationPlan, error) {
	query := "SELECT id FROM base_verifications ORDER BY id"
	var args []any
	if machine != "" {
		query = "SELECT id FROM base_verifications WHERE actor_uid=? AND storage_layout_id IS NOT NULL AND (first_machine_id=? OR second_machine_id=?) ORDER BY id"
		args = []any{actor, machine, machine}
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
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
	items := []BaseVerificationPlan{}
	for _, id := range ids {
		p, err := r.verificationPlan(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, nil
}

func (r *Registry) verificationSource(ctx context.Context, p BaseVerificationPlan) error {
	if p.StorageLayoutID != "" {
		return r.completeVerificationSource(ctx, p)
	}
	generation, err := r.baseGeneration(ctx, p.Source.ID)
	if err != nil || generation != p.Source {
		return errors.Join(ErrBaseVerification, err)
	}
	cp, err := r.generationCheckpoint(ctx, generation)
	if err != nil || cp.Machine != p.SourceMachine {
		return errors.Join(ErrBaseVerification, err)
	}
	prep, err := r.builderPreparation(ctx, generation.CaptureID)
	if err != nil || prep.Application == nil || prep.Application.Inputs.SHA256 != p.SealingSHA256 || prep.Application.Review.Data.DataResultSHA256 != p.DataResultSHA256 {
		return errors.Join(ErrBaseVerification, err)
	}
	for _, c := range p.Clones {
		if err := r.verificationCloneCurrent(ctx, c); err != nil {
			return err
		}
	}
	return nil
}
func (r *Registry) verificationCloneCurrent(ctx context.Context, c BaseVerificationClone) error {
	if c.Storage != nil {
		return r.completeVerificationCloneCurrent(ctx, c)
	}
	m, err := r.Machine(ctx, c.Machine.ID)
	if err != nil || m != c.Machine {
		return errors.Join(ErrBaseVerification, err)
	}
	root, err := r.rootDisk(ctx, m.ID)
	if err != nil || root == nil || *root != c.Root {
		return errors.Join(ErrBaseVerification, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != root.StoreID {
		return errors.Join(ErrBaseVerification, err)
	}
	_, err = r.inspectRootLineage(ctx, m, *store, *root)
	return err
}

func (r *Registry) PrepareBaseVerification(ctx context.Context, request BaseVerificationRequest, actor uint32) (BaseVerificationPlan, error) {
	if err := validateVerificationRequest(request); err != nil {
		return BaseVerificationPlan{}, errors.Join(ErrBaseVerification, err)
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	previous, err := scanVerificationPlan(r.db.QueryRowContext(ctx, "SELECT "+verificationPlanColumns+" FROM base_verifications WHERE actor_uid=? AND request_id=?", actor, request.RequestID))
	if err == nil {
		if !sameVerificationRequest(previous, request) {
			return previous, failedAt(verificationStepReplay, errors.Join(ErrBaseVerification, fmt.Errorf("request %s already planned gate %s for other clones or another source", request.RequestID, previous.Gate.Effective())))
		}
		return previous, failedAt(verificationStepSource, r.verificationSource(ctx, previous))
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return previous, err
	}
	if request.StorageLayoutID != "" {
		return r.prepareCompleteVerification(ctx, request, actor)
	}
	g, err := r.baseGeneration(ctx, request.GenerationID)
	if err != nil {
		return previous, err
	}
	cp, err := r.generationCheckpoint(ctx, g)
	if err != nil {
		return previous, err
	}
	prep, err := r.builderPreparation(ctx, g.CaptureID)
	if err != nil || prep.Application == nil {
		return previous, errors.Join(ErrBaseVerification, err)
	}
	id, err := newResourceID()
	if err != nil {
		return previous, err
	}
	now := time.Now().UTC()
	p := BaseVerificationPlan{ID: id, Gate: CompleteCampaignGate, Source: g, SourceMachine: cp.Machine, SealingSHA256: prep.Application.Inputs.SHA256, DataResultSHA256: prep.Application.Review.Data.DataResultSHA256, ActorUID: actor, RequestID: request.RequestID, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	for _, machineID := range []string{request.FirstMachineID, request.SecondMachineID} {
		m, err := r.Machine(ctx, machineID)
		if err != nil {
			return p, err
		}
		d, err := r.rootDisk(ctx, machineID)
		if err != nil || d == nil {
			return p, errors.Join(ErrBaseVerification, err)
		}
		p.Clones = append(p.Clones, BaseVerificationClone{Machine: m, Root: *d})
	}
	if validateVerificationPlan(p) != nil {
		return p, ErrBaseVerification
	}
	if err := r.verificationSource(ctx, p); err != nil {
		return p, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO base_verifications("+verificationPlanColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?)", p.ID, g.ID, p.Clones[0].Machine.ID, p.Clones[0].Root.ID, p.Clones[1].Machine.ID, p.Clones[1].Root.ID, actor, p.RequestID, p.Stage, raw, nil)
	return p, err
}

func validateVerificationBoot(b BaseVerificationBoot) error {
	c := b.Clone
	if !verificationBootStorageValid(b) || !importIDPattern.MatchString(b.ID) || !importIDPattern.MatchString(b.PlanID) || !importIDPattern.MatchString(b.RequestID) || !importIDPattern.MatchString(b.AttemptID) || !bootIDPattern.MatchString(b.HostBootID) || !bootIDPattern.MatchString(b.GuestBootID) || !importIDPattern.MatchString(b.InvocationID) || c.Machine.Spec.Purpose != BaseVerificationPurpose || c.Root.MachineID != c.Machine.ID || c.Root.Stage != "ready" || !validDiskGUID(c.Root.GUID) || validateInstanceIdentity(b.Identity) != nil || b.Identity.Binding.MachineID != c.Machine.ID || b.Identity.Binding.RootID != c.Root.ID || b.Identity.Binding.RootGUID != c.Root.GUID || b.Identity.Binding.Name != c.Machine.Spec.Name || (b.Stage != "held" && b.Stage != "abandoned" && b.Stage != "released") || (b.Stage == "released") != importIDPattern.MatchString(b.ReleaseID) || b.Stage != "released" && b.ReleaseID != "" || b.CreatedAt.IsZero() || b.UpdatedAt.Before(b.CreatedAt) {
		return ErrBaseVerification
	}
	return nil
}
func scanVerificationBoot(row interface{ Scan(...any) error }) (BaseVerificationBoot, error) {
	var b BaseVerificationBoot
	var id, p, m, d, a, request, stage string
	var actor uint32
	var release, storageSHA sql.NullString
	var raw []byte
	if err := row.Scan(&id, &p, &m, &d, &a, &actor, &request, &stage, &release, &raw, &storageSHA); err != nil {
		return b, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&b) != nil || storageSHA.Valid != (b.Storage != nil) || storageSHA.Valid && storageSHA.String != sealingDigest(b.Storage) || !errors.Is(decoder.Decode(new(any)), io.EOF) || validateVerificationBoot(b) != nil || b.ID != id || b.PlanID != p || b.Clone.Machine.ID != m || b.Clone.Root.ID != d || b.AttemptID != a || b.ActorUID != actor || b.RequestID != request || b.Stage != stage || b.ReleaseID != release.String {
		return b, ErrBaseVerification
	}
	return b, nil
}
func (r *Registry) readVerificationBoots(ctx context.Context, machineID string) ([]BaseVerificationBoot, error) {
	query := "SELECT " + verificationBootColumns + " FROM base_verification_boots ORDER BY id"
	var args []any
	if machineID != "" {
		query = "SELECT " + verificationBootColumns + " FROM base_verification_boots WHERE machine_id=? ORDER BY id"
		args = []any{machineID}
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	items := []BaseVerificationBoot{}
	for rows.Next() {
		b, readErr := scanVerificationBoot(rows)
		if readErr != nil {
			_ = rows.Close()
			return nil, readErr
		}
		items = append(items, b)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for _, b := range items {
		p, err := r.verificationPlan(ctx, b.PlanID)
		if err != nil || p.ActorUID != b.ActorUID || b.Stage == "held" && p.Stage != "planned" || !verificationMember(p, b.Clone) {
			return nil, errors.Join(ErrBaseVerification, err)
		}
		if b.Stage == "released" {
			if _, err := r.checkedVerificationRelease(ctx, b); err != nil {
				return nil, err
			}
		}
	}
	return items, nil
}
func verificationMember(p BaseVerificationPlan, c BaseVerificationClone) bool {
	if len(p.Clones) != p.Gate.Clones() {
		return false
	}
	for _, member := range p.Clones {
		if reflect.DeepEqual(member, c) {
			return true
		}
	}
	return false
}
func (r *Registry) BaseVerificationBoots(ctx context.Context) ([]BaseVerificationBoot, error) {
	return r.readVerificationBoots(ctx, "")
}
func (r *Registry) baseVerificationBusy(ctx context.Context, id string) error {
	items, err := r.readVerificationBoots(ctx, id)
	if err != nil {
		return errors.Join(ErrBaseVerification, err)
	}
	for _, b := range items {
		if b.Stage == "held" {
			return ErrBaseVerification
		}
	}
	return nil
}

func (r *Registry) ReserveBaseVerificationBoot(ctx context.Context, request BaseVerificationBootRequest, actor uint32) (BaseVerificationBoot, error) {
	if !importIDPattern.MatchString(request.PlanID) || !importIDPattern.MatchString(request.MachineID) || !importIDPattern.MatchString(request.RequestID) {
		return BaseVerificationBoot{}, ErrBaseVerification
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	previous, err := scanVerificationBoot(r.db.QueryRowContext(ctx, "SELECT "+verificationBootColumns+" FROM base_verification_boots WHERE actor_uid=? AND request_id=?", actor, request.RequestID))
	if err == nil {
		if previous.Clone.Storage == nil && request.StorageLayoutID != "" || previous.Clone.Storage != nil && (previous.Storage == nil || request.StorageLayoutID == "") || previous.PlanID != request.PlanID || previous.Clone.Machine.ID != request.MachineID {
			return previous, ErrBaseVerification
		}
		p, err := r.verificationPlan(ctx, previous.PlanID)
		if err != nil || p.ActorUID != previous.ActorUID || p.StorageLayoutID != request.StorageLayoutID || !verificationMember(p, previous.Clone) || previous.Stage == "held" && p.Stage != "planned" {
			return previous, errors.Join(ErrBaseVerification, err)
		}
		if previous.Stage == "released" {
			_, err := r.checkedVerificationRelease(ctx, previous)
			return previous, err
		}
		return previous, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return previous, err
	}
	p, err := r.verificationPlan(ctx, request.PlanID)
	if err != nil || p.Stage != "planned" || p.ActorUID != actor || p.StorageLayoutID != request.StorageLayoutID {
		return previous, errors.Join(ErrBaseVerification, err)
	}
	if err := r.verificationSource(ctx, p); err != nil {
		return previous, err
	}
	var c BaseVerificationClone
	for _, candidate := range p.Clones {
		if candidate.Machine.ID == request.MachineID {
			c = candidate
		}
	}
	if c.Machine.ID == "" {
		return previous, ErrBaseVerification
	}
	storage, err := r.verificationBootStorage(ctx, p, c)
	if err != nil {
		return previous, err
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if err := r.baseVerificationBusy(ctx, c.Machine.ID); err != nil {
		return previous, err
	}
	if err := r.verificationCloneAdmission(ctx, p, c); err != nil {
		return previous, err
	}
	if err := r.rootCheckpointBusy(ctx, c.Machine.ID); err != nil {
		return previous, err
	}
	if r.guestStreams[c.Machine.ID] != 0 {
		return previous, ErrBaseVerification
	}
	var attemptID string
	if err := r.db.QueryRowContext(ctx, "SELECT id FROM launch_attempts WHERE machine_id=? AND stage NOT IN ('stopped','exited','failed')", c.Machine.ID).Scan(&attemptID); err != nil {
		return previous, errors.Join(ErrBaseVerification, err)
	}
	a, err := r.launchAttempt(ctx, attemptID)
	if err != nil || a.Stage != "running" || a.Desired != "running" || a.Plan.Root != c.Root || a.Plan.Spec != c.Machine.Spec || storage != nil && !completeVerificationAttempt(p, c, a) || !a.Process.ControlReady {
		return previous, errors.Join(ErrBaseVerification, err)
	}
	ready, err := r.identityBootReady(ctx, a)
	if err != nil || !ready {
		return previous, errors.Join(ErrBaseVerification, err)
	}
	identity, err := scanInstanceIdentity(r.db.QueryRowContext(ctx, "SELECT machine_id,root_id,guest_machine_id,ed25519_digest,record FROM guest_instance_identities WHERE machine_id=?", c.Machine.ID))
	if err != nil {
		return previous, err
	}
	id, err := newResourceID()
	if err != nil {
		return previous, err
	}
	now := time.Now().UTC()
	b := BaseVerificationBoot{Storage: storage, ID: id, PlanID: p.ID, Clone: c, AttemptID: a.ID, HostBootID: a.HostBootID, GuestBootID: a.Process.GuestBootID, InvocationID: a.Process.InvocationID, Identity: identity, ActorUID: actor, RequestID: request.RequestID, Stage: "held", CreatedAt: now, UpdatedAt: now}
	if validateVerificationBoot(b) != nil {
		return b, ErrBaseVerification
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return b, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO base_verification_boots("+verificationBootColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?)", id, p.ID, c.Machine.ID, c.Root.ID, a.ID, actor, request.RequestID, b.Stage, nil, raw, sql.NullString{String: sealingDigest(b.Storage), Valid: b.Storage != nil})
	return b, err
}

func (r *Registry) AbandonBaseVerificationBoot(ctx context.Context, id string, actor uint32) (BaseVerificationBoot, error) {
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	if !importIDPattern.MatchString(id) {
		return BaseVerificationBoot{}, ErrBaseVerification
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	b, err := scanVerificationBoot(r.db.QueryRowContext(ctx, "SELECT "+verificationBootColumns+" FROM base_verification_boots WHERE id=?", id))
	if err != nil || b.ActorUID != actor {
		return b, errors.Join(ErrBaseVerification, err)
	}
	if b.Stage == "abandoned" {
		return b, nil
	}
	if b.Stage == "released" {
		return b, ErrBaseVerification
	}
	p, err := r.verificationPlan(ctx, b.PlanID)
	if err != nil || !verificationMember(p, b.Clone) {
		return b, errors.Join(ErrBaseVerification, err)
	}
	a, err := r.launchAttempt(ctx, b.AttemptID)
	if err != nil || a.MachineID != b.Clone.Machine.ID || a.Plan.Root != b.Clone.Root || a.HostBootID != b.HostBootID || a.Process.GuestBootID != b.GuestBootID || a.Process.InvocationID != b.InvocationID || !launchTerminal(a.Stage) {
		return b, errors.Join(ErrBaseVerification, err)
	}
	observed, err := r.launcher.Observe(ctx, a)
	if err != nil || !observed.Inactive {
		return b, errors.Join(ErrBaseVerification, err)
	}
	if err := r.verificationCloneCurrent(ctx, b.Clone); err != nil {
		return b, err
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if r.guestStreams[b.Clone.Machine.ID] != 0 {
		return b, ErrBaseVerification
	}
	b.Stage, b.UpdatedAt = "abandoned", time.Now().UTC()
	raw, err := json.Marshal(b)
	if err != nil {
		return b, err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE base_verification_boots SET stage=?,record=? WHERE id=? AND stage='held'", b.Stage, raw, id)
	return b, diskJournalResult(result, err)
}

func (r *Registry) AbandonBaseVerification(ctx context.Context, id string, actor uint32) (BaseVerificationPlan, error) {
	if !importIDPattern.MatchString(id) {
		return BaseVerificationPlan{}, ErrBaseVerification
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	p, err := r.verificationPlan(ctx, id)
	if err != nil || p.ActorUID != actor {
		return p, errors.Join(ErrBaseVerification, err)
	}
	if p.Stage == "abandoned" {
		return p, nil
	}
	var count int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM base_verification_boots WHERE plan_id=? AND stage='held'", id).Scan(&count); err != nil || count != 0 {
		return p, errors.Join(ErrBaseVerification, err)
	}
	p.Stage, p.UpdatedAt = "abandoned", time.Now().UTC()
	raw, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE base_verifications SET stage=?,record=? WHERE id=? AND stage='planned'", p.Stage, raw, id)
	return p, diskJournalResult(result, err)
}
