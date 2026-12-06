package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// captureCapability names the machine capture owner: a named, sealed capture of
// a stopped machine's complete storage, its listing by request, its restore in
// place and its retirement. A clone of a capture is an ordinary generation
// clone of the capture's disk generation.
const captureCapability = "machine-captures"

const (
	captureColumns        = "id,machine_id,actor_uid,request_id,name,generation_id,stage,record"
	captureRestoreColumns = "id,capture_id,machine_id,actor_uid,request_id,stage,record"
)

// ErrCapture is the generic refusal of the capture owner. A typed refusal names
// its own code.
var ErrCapture = errors.New("machine capture is retained; retry the unchanged request or inspect the capture")

var captureNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,127}$`)

// CaptureRefusal is a capture request refused before any effect, or refused
// because the retained records forbid it. Code is stable for clients.
type CaptureRefusal struct {
	Code    string
	Message string
}

func (e *CaptureRefusal) Error() string { return e.Code + ": " + e.Message }

func captureRefused(code, format string, args ...any) error {
	return &CaptureRefusal{Code: code, Message: fmt.Sprintf(format, args...)}
}

// MachineCapture is a complete stopped disk generation of one machine under a
// name. The record is written before any effect and is never deleted. Once
// ready its binding is sealed: only its retirement moves it.
type MachineCapture struct {
	ID              string             `json:"id" yaml:"id"`
	RequestID       string             `json:"request_id" yaml:"request_id"`
	ActorUID        uint32             `json:"actor_uid" yaml:"actor_uid"`
	Name            string             `json:"name" yaml:"name"`
	MachineID       string             `json:"machine_id" yaml:"machine_id"`
	LayoutID        string             `json:"layout_id,omitempty" yaml:"layout_id,omitempty"`
	GenerationID    string             `json:"generation_id,omitempty" yaml:"generation_id,omitempty"`
	Snapshots       []VolumeCheckpoint `json:"snapshots,omitempty" yaml:"snapshots,omitempty"`
	Stage           string             `json:"stage" yaml:"stage"`
	RetireRequestID string             `json:"retire_request_id,omitempty" yaml:"retire_request_id,omitempty"`
	ReviewSHA256    string             `json:"review_sha256,omitempty" yaml:"review_sha256,omitempty"`
	ErrorCode       string             `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt       time.Time          `json:"created_at" yaml:"created_at"`
	UpdatedAt       time.Time          `json:"updated_at" yaml:"updated_at"`
}

// CaptureRequest asks for one capture of a stopped machine under a name.
type CaptureRequest struct {
	RequestID string `json:"request_id" yaml:"request_id"`
	Name      string `json:"name" yaml:"name"`
}

// CaptureRestoreRequest asks for a machine to be put back to its capture.
type CaptureRestoreRequest struct {
	RequestID string `json:"request_id" yaml:"request_id"`
	MachineID string `json:"machine_id" yaml:"machine_id"`
}

// CaptureRetireRequest asks for a capture's snapshots to be removed.
type CaptureRetireRequest struct {
	RequestID string `json:"request_id" yaml:"request_id"`
}

// CaptureRestore puts a stopped machine's volumes back to a capture of the same
// machine with the storage's own rollback. The record is written before the
// first rollback and fences starts until it is ready.
type CaptureRestore struct {
	ID           string    `json:"id" yaml:"id"`
	RequestID    string    `json:"request_id" yaml:"request_id"`
	ActorUID     uint32    `json:"actor_uid" yaml:"actor_uid"`
	CaptureID    string    `json:"capture_id" yaml:"capture_id"`
	MachineID    string    `json:"machine_id" yaml:"machine_id"`
	GenerationID string    `json:"generation_id" yaml:"generation_id"`
	Stage        string    `json:"stage" yaml:"stage"`
	RolledBack   int       `json:"rolled_back" yaml:"rolled_back"`
	ErrorCode    string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt    time.Time `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time `json:"updated_at" yaml:"updated_at"`
}

// CaptureRestoreOperation is the newest capture restore of a machine as an
// observation shows it.
type CaptureRestoreOperation struct {
	ID        string    `json:"id" yaml:"id"`
	CaptureID string    `json:"capture_id" yaml:"capture_id"`
	Stage     string    `json:"stage" yaml:"stage"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`
}

// captureStorageHost is the native rollback the capture owner needs. Hosts that
// cannot roll back refuse restores in place before any effect.
type captureStorageHost interface {
	NewestStorageSnapshot(context.Context, StoragePool, DiskGeneration, int) (string, error)
	RollbackStorageSnapshot(context.Context, StoragePool, DiskGeneration, int) error
}

func validateCaptureRequest(q CaptureRequest) error {
	if !importIDPattern.MatchString(q.RequestID) || !captureNamePattern.MatchString(q.Name) || strings.Contains(q.Name, "..") {
		return captureRefused("capture-invalid", "a capture needs a 32-character request ID and a name of lowercase letters, digits and . _ : / -")
	}
	return nil
}

func validateCapture(c MachineCapture) error {
	if !importIDPattern.MatchString(c.ID) || !importIDPattern.MatchString(c.MachineID) || validateCaptureRequest(CaptureRequest{RequestID: c.RequestID, Name: c.Name}) != nil || c.CreatedAt.IsZero() || c.UpdatedAt.Before(c.CreatedAt) {
		return ErrCapture
	}
	if c.LayoutID != "" && !importIDPattern.MatchString(c.LayoutID) || c.GenerationID != "" && !importIDPattern.MatchString(c.GenerationID) {
		return ErrCapture
	}
	switch c.Stage {
	case "planned":
		if c.RetireRequestID != "" {
			return ErrCapture
		}
	case "ready", "retiring", "retired":
		if c.GenerationID == "" || c.LayoutID == "" || len(c.Snapshots) == 0 || c.ErrorCode != "" {
			return ErrCapture
		}
	default:
		return ErrCapture
	}
	if (c.Stage == "retiring" || c.Stage == "retired") != (c.RetireRequestID != "") || c.RetireRequestID != "" && (!importIDPattern.MatchString(c.RetireRequestID) || !artifactDigestPattern.MatchString(c.ReviewSHA256)) {
		return ErrCapture
	}
	return nil
}

func validateCaptureRestore(p CaptureRestore) error {
	if !importIDPattern.MatchString(p.ID) || !importIDPattern.MatchString(p.RequestID) || !importIDPattern.MatchString(p.CaptureID) || !importIDPattern.MatchString(p.MachineID) || !importIDPattern.MatchString(p.GenerationID) || p.RolledBack < 0 || p.CreatedAt.IsZero() || p.UpdatedAt.Before(p.CreatedAt) {
		return ErrCapture
	}
	if p.Stage != "rolling-back" && p.Stage != "ready" || p.Stage == "ready" && p.ErrorCode != "" {
		return ErrCapture
	}
	return nil
}

// RegistryIdentity is written once when the registry reaches schema 72 and kept
// across upgrades. A client that pins it knows that a lookup's absence was read
// from the same registry, not from a replaced or restored one.
func (r *Registry) RegistryIdentity(ctx context.Context) (string, error) {
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT id FROM registry_identity WHERE singleton=1").Scan(&id)
	return id, err
}

func scanCapture(row interface{ Scan(...any) error }) (MachineCapture, error) {
	var c MachineCapture
	var id, machine, request, name, stage string
	var generation sql.NullString
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &machine, &actor, &request, &name, &generation, &stage, &raw); err != nil {
		return c, err
	}
	if json.Unmarshal(raw, &c) != nil || validateCapture(c) != nil || c.ID != id || c.MachineID != machine || c.ActorUID != actor || c.RequestID != request || c.Name != name || c.Stage != stage || c.GenerationID != generation.String || generation.Valid != (c.GenerationID != "") {
		return MachineCapture{}, ErrCapture
	}
	return c, nil
}

func scanCaptureRestore(row interface{ Scan(...any) error }) (CaptureRestore, error) {
	var p CaptureRestore
	var id, capture, machine, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &capture, &machine, &actor, &request, &stage, &raw); err != nil {
		return p, err
	}
	if json.Unmarshal(raw, &p) != nil || validateCaptureRestore(p) != nil || p.ID != id || p.CaptureID != capture || p.MachineID != machine || p.ActorUID != actor || p.RequestID != request || p.Stage != stage {
		return CaptureRestore{}, ErrCapture
	}
	return p, nil
}

func (r *Registry) capture(ctx context.Context, id string) (MachineCapture, error) {
	return scanCapture(r.db.QueryRowContext(ctx, "SELECT "+captureColumns+" FROM machine_captures WHERE id=?", id))
}

// Captures lists every capture the actor made, retired ones included, oldest
// first. Rows are never deleted, so a request ID that no row names was never
// captured in this registry.
func (r *Registry) Captures(ctx context.Context, actor uint32) ([]MachineCapture, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+captureColumns+" FROM machine_captures WHERE actor_uid=? ORDER BY rowid", actor)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineCapture{}
	for rows.Next() {
		c, err := scanCapture(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, rows.Err()
}

// CaptureRestores lists every restore in place the actor asked for.
func (r *Registry) CaptureRestores(ctx context.Context, actor uint32) ([]CaptureRestore, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+captureRestoreColumns+" FROM capture_restores WHERE actor_uid=? ORDER BY rowid", actor)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []CaptureRestore{}
	for rows.Next() {
		p, err := scanCaptureRestore(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, rows.Err()
}

func (r *Registry) saveCapture(ctx context.Context, c MachineCapture) error {
	if err := validateCapture(c); err != nil {
		return err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE machine_captures SET generation_id=?,stage=?,record=? WHERE id=? AND machine_id=? AND actor_uid=? AND request_id=? AND name=?", sql.NullString{String: c.GenerationID, Valid: c.GenerationID != ""}, c.Stage, raw, c.ID, c.MachineID, c.ActorUID, c.RequestID, c.Name)
	return diskJournalResult(result, err)
}

func (r *Registry) saveCaptureRestore(ctx context.Context, p CaptureRestore) error {
	if err := validateCaptureRestore(p); err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE capture_restores SET stage=?,record=? WHERE id=? AND capture_id=? AND machine_id=? AND actor_uid=? AND request_id=?", p.Stage, raw, p.ID, p.CaptureID, p.MachineID, p.ActorUID, p.RequestID)
	return diskJournalResult(result, err)
}

// captureRestoreBusy fences preparation while a restore in place is not ready:
// a guest must never boot from a half-rolled-back volume set.
func (r *Registry) captureRestoreBusy(ctx context.Context, machine string) error {
	var count int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM capture_restores WHERE machine_id=? AND stage<>'ready'", machine).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return captureRefused("capture-restore-pending", "machine %s has a restore in place that has not finished; retry its unchanged request", machine)
	}
	return nil
}

// captureMachineStopped refuses a machine with an open launch attempt before
// any record, so a running machine leaves nothing behind.
func (r *Registry) captureMachineStopped(ctx context.Context, machine string) error {
	attempts, err := r.Launches(ctx)
	if err != nil {
		return err
	}
	for _, a := range attempts {
		if a.MachineID == machine && !launchTerminal(a.Stage) {
			return captureRefused("capture-machine-running", "machine %s is not stopped; stop it before a capture or a restore", machine)
		}
	}
	return nil
}

func derivedRequestID(purpose, id string) string {
	return digest([]byte("forge-capture\x00" + purpose + "\x00" + id))[:32]
}

// CaptureMachine captures a stopped machine's complete storage under a name.
// The capture record is committed before any effect. A machine with no
// selected storage layout first publishes its current single root and data
// volumes as one. Both steps are keyed by request IDs derived from the capture,
// so a retry after a lost answer resumes the same effects.
func (r *Registry) CaptureMachine(ctx context.Context, machine string, q CaptureRequest, actor uint32) (MachineCapture, error) {
	if !importIDPattern.MatchString(machine) {
		return MachineCapture{}, captureRefused("capture-invalid", "machine IDs are 32 lowercase hexadecimal digits")
	}
	if err := validateCaptureRequest(q); err != nil {
		return MachineCapture{}, err
	}
	r.captureMu.Lock()
	defer r.captureMu.Unlock()
	c, err := scanCapture(r.db.QueryRowContext(ctx, "SELECT "+captureColumns+" FROM machine_captures WHERE actor_uid=? AND request_id=?", actor, q.RequestID))
	switch {
	case err == nil:
		if c.MachineID != machine || c.Name != q.Name {
			return c, captureRefused("capture-conflict", "request %s already captured machine %s as %s", q.RequestID, c.MachineID, c.Name)
		}
		if c.Stage != "planned" {
			return c, nil
		}
	case errors.Is(err, sql.ErrNoRows):
		definition, err := r.Machine(ctx, machine)
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrMachineNotFound) {
			return MachineCapture{}, captureRefused("capture-unknown-machine", "this runtime holds no machine %s", machine)
		}
		if err != nil {
			return MachineCapture{}, err
		}
		if !storagePurposeEligible(definition.Spec) {
			return MachineCapture{}, captureRefused("capture-ineligible", "machine %s has purpose %q, which a capture does not take", machine, definition.Spec.Purpose)
		}
		if err := r.destructionBusy(ctx, machine); err != nil {
			return MachineCapture{}, captureRefused("capture-ineligible", "machine %s is being destroyed", machine)
		}
		if err := r.captureMachineStopped(ctx, machine); err != nil {
			return MachineCapture{}, err
		}
		id, err := newResourceID()
		if err != nil {
			return MachineCapture{}, err
		}
		now := time.Now().UTC()
		c = MachineCapture{ID: id, RequestID: q.RequestID, ActorUID: actor, Name: q.Name, MachineID: machine, Stage: "planned", CreatedAt: now, UpdatedAt: now}
		raw, err := json.Marshal(c)
		if err != nil {
			return c, err
		}
		if _, err := r.db.ExecContext(ctx, "INSERT INTO machine_captures(id,machine_id,actor_uid,request_id,name,generation_id,stage,record) VALUES(?,?,?,?,?,NULL,'planned',?)", c.ID, c.MachineID, actor, c.RequestID, c.Name, raw); err != nil {
			return c, err
		}
	default:
		return c, err
	}
	fail := func(cause error) (MachineCapture, error) {
		c.ErrorCode, c.UpdatedAt = "capture-incomplete", time.Now().UTC()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return c, errors.Join(ErrCapture, cause, r.saveCapture(cleanup, c))
	}
	if c.LayoutID == "" {
		head, err := r.StorageHead(ctx, machine)
		if err != nil {
			return fail(err)
		}
		layout := head.Layout
		if layout == nil {
			volumes, err := r.dataVolumes(ctx, machine)
			if err != nil {
				return fail(err)
			}
			ids := []string{}
			for _, v := range volumes {
				ids = append(ids, v.ID)
			}
			published, err := r.PublishStorageLayout(ctx, machine, StorageLayoutRequest{RequestID: derivedRequestID("layout", c.ID), DataVolumeIDs: ids}, actor)
			if err != nil {
				return fail(err)
			}
			layout = &published
		}
		c.LayoutID, c.ErrorCode, c.UpdatedAt = layout.ID, "", time.Now().UTC()
		if err := r.saveCapture(ctx, c); err != nil {
			return c, err
		}
	}
	g, err := r.CheckpointStorage(ctx, machine, DiskGenerationRequest{RequestID: derivedRequestID("generation", c.ID), LayoutID: c.LayoutID}, actor)
	if err != nil {
		if stopped := r.captureMachineStopped(ctx, machine); stopped != nil {
			return fail(stopped)
		}
		return fail(err)
	}
	c.GenerationID, c.Snapshots, c.Stage, c.ErrorCode, c.UpdatedAt = g.ID, g.Snapshots, "ready", "", time.Now().UTC()
	if err := r.saveCapture(ctx, c); err != nil {
		return c, err
	}
	return c, nil
}

// captureDependents names every machine cloned from the capture that is not
// retired. A capture that one depends on is never retired.
func (r *Registry) captureDependents(ctx context.Context, generation string) ([]string, error) {
	clones, err := r.generationClones(ctx, nil)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, c := range clones {
		if c.Source.ID != generation {
			continue
		}
		retired, err := r.machineRetired(ctx, c.Machine.ID)
		if err != nil {
			return nil, err
		}
		if !retired {
			names = append(names, c.Machine.Spec.Name)
		}
	}
	return names, nil
}

// RetireCapture removes a capture's snapshots through generation retirement.
// It is refused while any machine cloned from the capture stands. The retire
// request and the reviewed plan are recorded before the first removal, and a
// retry resumes the same retirement.
func (r *Registry) RetireCapture(ctx context.Context, id string, q CaptureRetireRequest, actor uint32) (MachineCapture, error) {
	if !importIDPattern.MatchString(id) || !importIDPattern.MatchString(q.RequestID) {
		return MachineCapture{}, captureRefused("capture-invalid", "capture and request IDs are 32 lowercase hexadecimal digits")
	}
	r.captureMu.Lock()
	defer r.captureMu.Unlock()
	c, err := r.capture(ctx, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && c.ActorUID != actor {
		return MachineCapture{}, captureRefused("capture-unknown", "this runtime holds no capture %s of this user", id)
	}
	if err != nil {
		return c, err
	}
	switch c.Stage {
	case "planned":
		return c, captureRefused("capture-incomplete", "capture %s never finished; retry its own request first", id)
	case "retired":
		if c.RetireRequestID != q.RequestID {
			return c, captureRefused("capture-retired", "capture %s was retired by request %s", id, c.RetireRequestID)
		}
		return c, nil
	case "retiring":
		if c.RetireRequestID != q.RequestID {
			return c, captureRefused("capture-conflict", "capture %s is being retired by request %s", id, c.RetireRequestID)
		}
	case "ready":
		var pending int
		if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM capture_restores WHERE capture_id=? AND stage<>'ready'", id).Scan(&pending); err != nil {
			return c, err
		}
		if pending != 0 {
			return c, captureRefused("capture-retained", "capture %s has a restore in place that has not finished", id)
		}
		dependents, err := r.captureDependents(ctx, c.GenerationID)
		if err != nil {
			return c, err
		}
		if len(dependents) != 0 {
			return c, captureRefused("capture-retained-by-machine", "capture %s is the origin of %s; delete those machines first", id, strings.Join(dependents, ", "))
		}
		review, err := r.ReviewGenerationRetirement(ctx, c.GenerationID)
		if err != nil {
			return c, captureRefused("capture-retained", "capture %s cannot be retired yet: %s", id, flattenRefusal(err, ErrGenerationRetirement, ErrDiskGeneration))
		}
		c.Stage, c.RetireRequestID, c.ReviewSHA256, c.UpdatedAt = "retiring", q.RequestID, review.SHA256, time.Now().UTC()
		if err := r.saveCapture(ctx, c); err != nil {
			return c, err
		}
	}
	retirement, err := r.RetireDiskGeneration(ctx, c.GenerationID, GenerationRetirementRequest{RequestID: derivedRequestID("retire", c.ID+q.RequestID), ReviewSHA256: c.ReviewSHA256}, actor)
	if err != nil || retirement.Stage != "ready" {
		return c, errors.Join(ErrCapture, err)
	}
	c.Stage, c.UpdatedAt = "retired", time.Now().UTC()
	return c, r.saveCapture(ctx, c)
}

// RestoreCapture puts a stopped machine back to a capture of itself. Every
// volume rolls back to its capture snapshot with the storage's own rollback, so
// nothing is copied and the volumes keep their identities. The storage rolls
// back only to a volume's newest snapshot, so a capture that a later snapshot
// supersedes is refused before any effect, naming it.
func (r *Registry) RestoreCapture(ctx context.Context, captureID string, q CaptureRestoreRequest, actor uint32) (CaptureRestore, error) {
	if !importIDPattern.MatchString(captureID) || !importIDPattern.MatchString(q.RequestID) || !importIDPattern.MatchString(q.MachineID) {
		return CaptureRestore{}, captureRefused("capture-invalid", "capture, machine and request IDs are 32 lowercase hexadecimal digits")
	}
	r.captureMu.Lock()
	defer r.captureMu.Unlock()
	p, err := scanCaptureRestore(r.db.QueryRowContext(ctx, "SELECT "+captureRestoreColumns+" FROM capture_restores WHERE actor_uid=? AND request_id=?", actor, q.RequestID))
	if err == nil {
		if p.CaptureID != captureID || p.MachineID != q.MachineID {
			return p, captureRefused("capture-conflict", "request %s already restored capture %s into machine %s", q.RequestID, p.CaptureID, p.MachineID)
		}
		if p.Stage == "ready" {
			return p, nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return p, err
	}
	c, err := r.capture(ctx, captureID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && c.ActorUID != actor {
		return p, captureRefused("capture-unknown", "this runtime holds no capture %s of this user", captureID)
	}
	if err != nil {
		return p, err
	}
	if p.ID == "" && c.Stage != "ready" {
		return p, captureRefused("capture-retired", "capture %s is %s, so nothing restores from it", captureID, c.Stage)
	}
	if c.MachineID != q.MachineID {
		return p, captureRefused("capture-foreign", "capture %s is of machine %s, not %s", captureID, c.MachineID, q.MachineID)
	}
	host, ok := r.diskHost.(captureStorageHost)
	if !ok {
		return p, captureRefused("capture-restore-unsupported", "this runtime's storage cannot roll a volume back")
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if p.ID == "" {
		if err := r.captureMachineStopped(ctx, q.MachineID); err != nil {
			return p, err
		}
	}
	_, store, _, err := r.stoppedStorageInputs(ctx, q.MachineID, "", "")
	if err != nil {
		return p, errors.Join(ErrCapture, err)
	}
	g, err := r.diskGeneration(ctx, c.GenerationID)
	if err != nil {
		return p, errors.Join(ErrCapture, err)
	}
	head, err := r.StorageHead(ctx, q.MachineID)
	if err != nil || head.Layout == nil || !reflect.DeepEqual(head.Layout.Storage.Volumes, g.Layout.Storage.Volumes) {
		return p, errors.Join(captureRefused("capture-layout-changed", "machine %s no longer has the volumes capture %s holds", q.MachineID, captureID), err)
	}
	if err := r.verifyDiskGeneration(ctx, store, g); err != nil {
		return p, errors.Join(ErrCapture, err)
	}
	for i := range g.Snapshots {
		name, err := storageSnapshotName(store.PoolName, g, i)
		if err != nil {
			return p, err
		}
		newest, err := host.NewestStorageSnapshot(ctx, store, g, i)
		if err != nil {
			return p, errors.Join(ErrCapture, err)
		}
		if newest != name {
			return p, captureRefused("capture-superseded", "snapshot %s is newer than capture %s on the same volume; retire the newer capture, or make a new machine from this one", newest, captureID)
		}
	}
	if p.ID == "" {
		id, err := newResourceID()
		if err != nil {
			return p, err
		}
		now := time.Now().UTC()
		p = CaptureRestore{ID: id, RequestID: q.RequestID, ActorUID: actor, CaptureID: c.ID, MachineID: q.MachineID, GenerationID: g.ID, Stage: "rolling-back", CreatedAt: now, UpdatedAt: now}
		raw, err := json.Marshal(p)
		if err != nil {
			return p, err
		}
		if _, err := r.db.ExecContext(ctx, "INSERT INTO capture_restores(id,capture_id,machine_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,'rolling-back',?)", p.ID, p.CaptureID, p.MachineID, actor, p.RequestID, raw); err != nil {
			return p, err
		}
	}
	fail := func(cause error) (CaptureRestore, error) {
		p.ErrorCode, p.UpdatedAt = "capture-restore-incomplete", time.Now().UTC()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return p, errors.Join(ErrCapture, cause, r.saveCaptureRestore(cleanup, p))
	}
	// A rollback to the newest snapshot discards only writes the fence keeps
	// out, so each volume is rolled back again on a retry.
	for i := range g.Snapshots {
		if err := host.RollbackStorageSnapshot(ctx, store, g, i); err != nil {
			return fail(err)
		}
		p.RolledBack, p.ErrorCode, p.UpdatedAt = i+1, "", time.Now().UTC()
		if err := r.saveCaptureRestore(ctx, p); err != nil {
			return p, err
		}
	}
	if err := r.verifyDiskGeneration(ctx, store, g); err != nil {
		return fail(err)
	}
	p.Stage, p.ErrorCode, p.UpdatedAt = "ready", "", time.Now().UTC()
	return p, r.saveCaptureRestore(ctx, p)
}

// withCaptureRestores names each machine's newest capture restore in its
// observation, so a client's view of the machine changes when it is restored,
// and the broker channel the machine is bound to.
func (r *Registry) withCaptureRestores(ctx context.Context, result MachineObservations) (MachineObservations, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+captureRestoreColumns+" FROM capture_restores ORDER BY rowid")
	if err != nil {
		return result, err
	}
	defer func() { _ = rows.Close() }()
	newest := map[string]CaptureRestore{}
	for rows.Next() {
		p, err := scanCaptureRestore(rows)
		if err != nil {
			return result, err
		}
		newest[p.MachineID] = p
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	channels, err := r.brokerChannels(ctx)
	if err != nil {
		return result, err
	}
	for i := range result.Machines {
		if p, ok := newest[result.Machines[i].Machine.ID]; ok {
			result.Machines[i].CaptureRestore = &CaptureRestoreOperation{ID: p.ID, CaptureID: p.CaptureID, Stage: p.Stage, UpdatedAt: p.UpdatedAt}
		}
		if c, ok := channels[result.Machines[i].Machine.ID]; ok {
			result.Machines[i].BrokerChannel = c.Directory
		}
	}
	return r.withAdmittedRestores(ctx, result)
}
