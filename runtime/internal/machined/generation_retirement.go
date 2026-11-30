package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

const generationRetirementCapability = "disk-generation-retirement"
const generationRetirementColumns = "id,generation_id,machine_id,actor_uid,request_id,stage,record"

var ErrGenerationRetirement = errors.New("disk generation remains retained: inspect references, ownership and the original retirement request")

type GenerationRetirementPlan struct {
	Generation DiskGeneration         `json:"generation" yaml:"generation"`
	Store      StoragePool            `json:"store" yaml:"store"`
	Objects    []StorageCleanupObject `json:"objects" yaml:"objects"`
}

type GenerationRetirementReview struct {
	Plan   GenerationRetirementPlan `json:"plan" yaml:"plan"`
	SHA256 string                   `json:"sha256" yaml:"sha256"`
}

type GenerationRetirementRequest struct {
	RequestID    string `json:"request_id" yaml:"request_id"`
	ReviewSHA256 string `json:"review_sha256" yaml:"review_sha256"`
}

// Retirement retains capture history while permanently revoking new readers.
// Only ready proves that the complete reviewed native snapshot set is absent.
type GenerationRetirement struct {
	CancelRequestID string                      `json:"cancel_request_id,omitempty" yaml:"cancel_request_id,omitempty"`
	ID              string                      `json:"id" yaml:"id"`
	ActorUID        uint32                      `json:"actor_uid" yaml:"actor_uid"`
	Request         GenerationRetirementRequest `json:"request" yaml:"request"`
	Plan            GenerationRetirementPlan    `json:"plan" yaml:"plan"`
	Stage           string                      `json:"stage" yaml:"stage"`
	ErrorCode       string                      `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt       time.Time                   `json:"created_at" yaml:"created_at"`
	UpdatedAt       time.Time                   `json:"updated_at" yaml:"updated_at"`
}

func generationRetirementObjects(pool zfsPoolName, g DiskGeneration) ([]StorageCleanupObject, error) {
	if !pool.valid() || validateDiskGeneration(g) != nil || g.Stage != "ready" || g.SealID != "" || g.SuspensionID != "" {
		return nil, ErrGenerationRetirement
	}
	objects := make([]StorageCleanupObject, 0, len(g.Snapshots))
	for i, snapshot := range g.Snapshots {
		name, err := storageSnapshotName(pool, g, i)
		if err != nil {
			return nil, err
		}
		objects = append(objects, StorageCleanupObject{ID: snapshot.ID, Name: name, Role: "volume-checkpoint", GUID: snapshot.GUID, Bytes: g.Layout.Storage.Volumes[i].Bytes})
	}
	return objects, nil
}

func validateGenerationRetirementPlan(p GenerationRetirementPlan) error {
	objects, err := generationRetirementObjects(p.Store.PoolName, p.Generation)
	if err != nil || p.Store.Stage != "ready" || !importIDPattern.MatchString(p.Store.ID) || !validDiskGUID(p.Store.GUID) || !reflect.DeepEqual(objects, p.Objects) {
		return ErrGenerationRetirement
	}
	for _, v := range p.Generation.Layout.Storage.Volumes {
		if v.StoreID != p.Store.ID {
			return ErrGenerationRetirement
		}
	}
	return nil
}

func generationRetirementSHA(p GenerationRetirementPlan) (string, error) {
	if err := validateGenerationRetirementPlan(p); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	return digest(raw), err
}

func validateGenerationRetirement(q GenerationRetirement) error {
	sha, err := generationRetirementSHA(q.Plan)
	if err != nil || !importIDPattern.MatchString(q.ID) || !importIDPattern.MatchString(q.Request.RequestID) || !artifactDigestPattern.MatchString(q.Request.ReviewSHA256) || sha != q.Request.ReviewSHA256 || q.Stage != "reviewing" && q.Stage != "removing" && q.Stage != "ready" && q.Stage != "cancelled" || q.CreatedAt.IsZero() || q.UpdatedAt.Before(q.CreatedAt) || q.ErrorCode != "" && q.ErrorCode != "generation-retirement-incomplete" || (q.Stage == "ready" || q.Stage == "cancelled") && q.ErrorCode != "" {
		return ErrGenerationRetirement
	}
	if (q.Stage == "cancelled") != (q.CancelRequestID != "") || q.CancelRequestID != "" && !importIDPattern.MatchString(q.CancelRequestID) {
		return ErrGenerationRetirement
	}
	return nil
}

func scanGenerationRetirement(row interface{ Scan(...any) error }) (GenerationRetirement, error) {
	var p GenerationRetirement
	var id, generation, machine, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &generation, &machine, &actor, &request, &stage, &raw); err != nil {
		return p, err
	}
	if json.Unmarshal(raw, &p) != nil || validateGenerationRetirement(p) != nil || p.ID != id || p.Plan.Generation.ID != generation || p.Plan.Generation.Machine.ID != machine || p.ActorUID != actor || p.Request.RequestID != request || p.Stage != stage {
		return GenerationRetirement{}, ErrGenerationRetirement
	}
	return p, nil
}

func (r *Registry) generationRetirementAvailable(ctx context.Context, id string) error {
	_, err := scanGenerationRetirement(r.db.QueryRowContext(ctx, "SELECT "+generationRetirementColumns+" FROM disk_generation_retirements WHERE generation_id=? AND stage<>'cancelled'", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrGenerationRetirement
}

func (r *Registry) generationRetirementBusy(ctx context.Context, machine string) error {
	var count int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM disk_generation_retirements WHERE machine_id=? AND stage NOT IN ('ready','cancelled')", machine).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return ErrGenerationRetirement
	}
	return nil
}

func (r *Registry) GenerationRetirements(ctx context.Context) ([]GenerationRetirement, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+generationRetirementColumns+" FROM disk_generation_retirements ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []GenerationRetirement{}
	for rows.Next() {
		item, err := scanGenerationRetirement(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Registry) generationRetirementPlan(ctx context.Context, id string) (GenerationRetirementPlan, error) {
	if !importIDPattern.MatchString(id) {
		return GenerationRetirementPlan{}, ErrGenerationRetirement
	}
	g, err := r.diskGeneration(ctx, id)
	if err != nil {
		return GenerationRetirementPlan{}, err
	}
	if err := r.generationRetirementAvailable(ctx, id); err != nil {
		return GenerationRetirementPlan{}, err
	}
	if err := r.destructionBusy(ctx, g.Machine.ID); err != nil {
		return GenerationRetirementPlan{}, err
	}
	if err := r.generationRetirementReferences(ctx, id); err != nil {
		return GenerationRetirementPlan{}, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil {
		return GenerationRetirementPlan{}, errors.Join(ErrGenerationRetirement, err)
	}
	objects, err := generationRetirementObjects(store.PoolName, g)
	if err != nil {
		return GenerationRetirementPlan{}, err
	}
	p := GenerationRetirementPlan{Generation: g, Store: *store, Objects: objects}
	return p, validateGenerationRetirementPlan(p)
}

// ReviewGenerationRetirement performs observations only. No intent or deletion
// authority is published until the caller submits its exact fingerprint.
func (r *Registry) ReviewGenerationRetirement(ctx context.Context, id string) (GenerationRetirementReview, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	p, err := r.generationRetirementPlan(ctx, id)
	if err != nil {
		return GenerationRetirementReview{}, err
	}
	objects, err := r.diskHost.ReviewGenerationRetirement(ctx, p)
	if err != nil || !reflect.DeepEqual(objects, p.Objects) {
		return GenerationRetirementReview{}, errors.Join(ErrGenerationRetirement, err)
	}
	sha, err := generationRetirementSHA(p)
	return GenerationRetirementReview{Plan: p, SHA256: sha}, err
}

func (r *Registry) reserveGenerationRetirement(ctx context.Context, id string, q GenerationRetirementRequest, actor uint32) (GenerationRetirement, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	previous, err := scanGenerationRetirement(r.db.QueryRowContext(ctx, "SELECT "+generationRetirementColumns+" FROM disk_generation_retirements WHERE actor_uid=? AND request_id=?", actor, q.RequestID))
	if err == nil {
		if previous.Plan.Generation.ID != id || previous.Request != q {
			return previous, ErrGenerationRetirement
		}
		return previous, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return previous, err
	}
	p, err := r.generationRetirementPlan(ctx, id)
	if err != nil {
		return previous, err
	}
	sha, err := generationRetirementSHA(p)
	if err != nil || sha != q.ReviewSHA256 {
		return previous, errors.Join(ErrGenerationRetirement, err)
	}
	operation, err := newResourceID()
	if err != nil {
		return previous, err
	}
	now := time.Now().UTC()
	item := GenerationRetirement{ID: operation, ActorUID: actor, Request: q, Plan: p, Stage: "reviewing", CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	_, err = r.db.ExecContext(ctx, `INSERT INTO disk_generation_retirements(id,generation_id,machine_id,actor_uid,request_id,stage,record)VALUES(?,?,?,?,?,?,?)`, item.ID, id, p.Generation.Machine.ID, actor, q.RequestID, item.Stage, raw)
	return item, err
}

func (r *Registry) saveGenerationRetirement(ctx context.Context, p GenerationRetirement) error {
	if err := validateGenerationRetirement(p); err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, `UPDATE disk_generation_retirements SET stage=?,record=? WHERE id=? AND generation_id=? AND machine_id=? AND actor_uid=? AND request_id=?`, p.Stage, raw, p.ID, p.Plan.Generation.ID, p.Plan.Generation.Machine.ID, p.ActorUID, p.Request.RequestID)
	return diskJournalResult(result, err)
}

func (r *Registry) RetireDiskGeneration(ctx context.Context, id string, q GenerationRetirementRequest, actor uint32) (GenerationRetirement, error) {
	if !importIDPattern.MatchString(q.RequestID) || !artifactDigestPattern.MatchString(q.ReviewSHA256) {
		return GenerationRetirement{}, ErrGenerationRetirement
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	p, err := r.reserveGenerationRetirement(ctx, id, q, actor)
	if err == nil && p.Stage == "cancelled" {
		return p, ErrGenerationRetirement
	}
	if err != nil || p.Stage == "ready" {
		return p, err
	}
	fail := func(cause error) (GenerationRetirement, error) {
		p.ErrorCode = "generation-retirement-incomplete"
		p.UpdatedAt = time.Now().UTC()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return p, errors.Join(ErrGenerationRetirement, cause, r.saveGenerationRetirement(cleanup, p))
	}
	if err := r.generationRetirementReferences(ctx, id); err != nil {
		return fail(err)
	}
	if p.Stage == "reviewing" {
		objects, err := r.diskHost.ReviewGenerationRetirement(ctx, p.Plan)
		if err != nil || !reflect.DeepEqual(objects, p.Plan.Objects) {
			return fail(errors.Join(ErrGenerationRetirement, err))
		}
		p.Stage = "removing"
		p.ErrorCode = ""
		p.UpdatedAt = time.Now().UTC()
		if err := r.saveGenerationRetirement(ctx, p); err != nil {
			return p, err
		}
	}
	if err := r.diskHost.RemoveGenerationRetirement(ctx, p.Plan); err != nil {
		return fail(err)
	}
	objects, err := r.diskHost.ReviewGenerationRetirement(ctx, p.Plan)
	if err != nil || len(objects) != 0 {
		return fail(errors.Join(ErrGenerationRetirement, err))
	}
	p.Stage = "ready"
	p.ErrorCode = ""
	p.UpdatedAt = time.Now().UTC()
	return p, r.saveGenerationRetirement(ctx, p)
}

// Cancellation is possible only before removal authority was published. Once
// removing, even a missing acknowledgement must finish its exact deletion set.
func (r *Registry) CancelGenerationRetirement(ctx context.Context, id, request string, actor uint32) (GenerationRetirement, error) {
	if !importIDPattern.MatchString(id) || !importIDPattern.MatchString(request) {
		return GenerationRetirement{}, ErrGenerationRetirement
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	p, err := scanGenerationRetirement(r.db.QueryRowContext(ctx, "SELECT "+generationRetirementColumns+" FROM disk_generation_retirements WHERE id=?", id))
	if err != nil || p.ActorUID != actor {
		return p, errors.Join(ErrGenerationRetirement, err)
	}
	if p.Stage == "cancelled" {
		if p.CancelRequestID != request {
			return p, ErrGenerationRetirement
		}
		return p, nil
	}
	if p.Stage != "reviewing" {
		return p, ErrGenerationRetirement
	}
	p.Stage = "cancelled"
	p.CancelRequestID = request
	p.ErrorCode = ""
	p.UpdatedAt = time.Now().UTC()
	return p, r.saveGenerationRetirement(ctx, p)
}
