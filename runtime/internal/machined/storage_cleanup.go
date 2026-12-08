package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"
)

type StorageCleanupPlan struct {
	DiskGenerations  []DiskGeneration `json:"disk_generations,omitempty" yaml:"disk_generations,omitempty"`
	DataVolumes      []DataVolume     `json:"data_volumes,omitempty" yaml:"data_volumes,omitempty"`
	Machine          Machine          `json:"machine" yaml:"machine"`
	Store            *StoragePool     `json:"store,omitempty" yaml:"store,omitempty"`
	Root             *RootDisk        `json:"root,omitempty" yaml:"root,omitempty"`
	Template         *ImageTemplate   `json:"template,omitempty" yaml:"template,omitempty"`
	OriginCheckpoint *RootCheckpoint  `json:"origin_checkpoint,omitempty" yaml:"origin_checkpoint,omitempty"`
	Checkpoints      []RootCheckpoint `json:"checkpoints" yaml:"checkpoints"`
}

type StorageCleanupObject struct {
	ID    string `json:"id" yaml:"id"`
	Name  string `json:"name" yaml:"name"`
	Role  string `json:"role" yaml:"role"`
	GUID  string `json:"guid" yaml:"guid"`
	Bytes int64  `json:"bytes" yaml:"bytes"`
}

type MachineStorageCleanup struct {
	ID               string                 `json:"id" yaml:"id"`
	NetworkCleanupID string                 `json:"network_cleanup_id" yaml:"network_cleanup_id"`
	MachineID        string                 `json:"machine_id" yaml:"machine_id"`
	ActorUID         uint32                 `json:"actor_uid" yaml:"actor_uid"`
	RequestID        string                 `json:"request_id" yaml:"request_id"`
	Stage            string                 `json:"stage" yaml:"stage"`
	Plan             StorageCleanupPlan     `json:"plan" yaml:"plan"`
	Objects          []StorageCleanupObject `json:"objects" yaml:"objects"`
	ErrorCode        string                 `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt        time.Time              `json:"created_at" yaml:"created_at"`
	UpdatedAt        time.Time              `json:"updated_at" yaml:"updated_at"`
}

const storageCleanupTimeout = diskPrepareTimeout
const storageCleanupColumns = "id,network_cleanup_id,machine_id,actor_uid,request_id,stage,record"

func validateStorageCleanupPlan(p StorageCleanupPlan) error {
	if !importIDPattern.MatchString(p.Machine.ID) {
		return ErrMachineDestruction
	}
	if err := validateMachineDataVolumes(p.Machine.ID, p.Root, p.DataVolumes); err != nil {
		return err
	}
	if err := validateMachineDiskGenerations(p.Machine, p.Root, p.DataVolumes, p.DiskGenerations); err != nil {
		return err
	}
	if p.Store != nil && (!p.Store.PoolName.valid() || !importIDPattern.MatchString(p.Store.ID) || !validDiskGUID(p.Store.GUID) || p.Store.Stage != "ready") {
		return ErrMachineDestruction
	}
	if p.Root != nil {
		if p.Store == nil || p.Template == nil || p.Root.MachineID != p.Machine.ID || !importIDPattern.MatchString(p.Root.ID) || p.Root.StoreID != p.Store.ID || p.Root.CapacityBytes != int64(p.Machine.Spec.DiskGiB)<<30 || p.Root.GUID != "" && !validDiskGUID(p.Root.GUID) {
			return ErrMachineDestruction
		}
		origin := p.origin()
		if checkResolvedRoot(p.Machine, *p.Store, origin, *p.Root) != nil || p.Root.Stage != "planned" && p.Root.Stage != "cloned" && p.Root.Stage != "ready" {
			return ErrMachineDestruction
		}
	} else if p.Template != nil || p.OriginCheckpoint != nil || len(p.Checkpoints) != 0 {
		return ErrMachineDestruction
	}
	for i, cp := range p.Checkpoints {
		if validateCheckpoint(cp) != nil || cp.Stage != "ready" || p.Root == nil || cp.Root.ID != p.Root.ID || cp.Root.GUID != p.Root.GUID || cp.Machine.ID != p.Machine.ID || i > 0 && p.Checkpoints[i-1].ID >= cp.ID {
			return ErrMachineDestruction
		}
	}
	return nil
}

func (p StorageCleanupPlan) origin() diskOrigin {
	if p.Root == nil || p.Template == nil {
		return diskOrigin{}
	}
	return diskOrigin{ImageTemplate: *p.Template, GenerationID: p.Root.GenerationID, Checkpoint: p.OriginCheckpoint, CloneSource: p.Root.CloneSource}
}
func (p StorageCleanupPlan) poolName() zfsPoolName {
	if p.Store == nil {
		return ""
	}
	return p.Store.PoolName
}

func (p StorageCleanupPlan) objectNames() (map[string]string, error) {
	names := map[string]string{}
	if p.Root != nil {
		name, err := rootVolumeName(p.poolName(), *p.Root)
		if err != nil {
			return nil, err
		}
		names[name] = p.Root.ID
	}
	for _, cp := range p.Checkpoints {
		name, err := checkpointName(p.poolName(), cp)
		if err != nil {
			return nil, err
		}
		names[name] = cp.ID
	}
	for _, v := range p.DataVolumes {
		name, err := dataVolumeName(p.poolName(), v)
		if err != nil || names[name] != "" {
			return nil, errors.Join(ErrMachineDestruction, err)
		}
		names[name] = v.ID
	}

	for _, g := range p.DiskGenerations {
		for i, s := range g.Snapshots {
			name, err := storageSnapshotName(p.poolName(), g, i)
			if err != nil || names[name] != "" {
				return nil, errors.Join(ErrMachineDestruction, err)
			}
			names[name] = s.ID
		}
	}
	return names, nil
}
func validateStorageCleanup(item MachineStorageCleanup) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.NetworkCleanupID) || !importIDPattern.MatchString(item.MachineID) || !importIDPattern.MatchString(item.RequestID) || item.Stage != "reviewing" && item.Stage != "removing" && item.Stage != "ready" || item.ErrorCode != "" && item.ErrorCode != "machine-storage-cleanup-incomplete" || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) || item.Plan.Machine.ID != item.MachineID || validateStorageCleanupPlan(item.Plan) != nil {
		return ErrMachineDestruction
	}
	names, err := item.Plan.objectNames()
	if err != nil {
		return err
	}
	for i, o := range item.Objects {
		if names[o.Name] != o.ID || !validDiskGUID(o.GUID) || o.Bytes < 0 || o.Role != "root" && o.Role != "checkpoint" && o.Role != "data" && o.Role != "volume-checkpoint" || i > 0 && item.Objects[i-1].Name >= o.Name {
			return ErrMachineDestruction
		}
		if o.Role == "volume-checkpoint" && !item.Plan.generationCheckpoint(o.ID) || o.Role == "root" && (item.Plan.Root == nil || o.ID != item.Plan.Root.ID) || o.Role == "checkpoint" && !slices.ContainsFunc(item.Plan.Checkpoints, func(cp RootCheckpoint) bool { return cp.ID == o.ID }) || o.Role == "data" && !slices.ContainsFunc(item.Plan.DataVolumes, func(v DataVolume) bool { return v.ID == o.ID }) {
			return ErrMachineDestruction
		}
	}
	if item.Stage == "reviewing" && len(item.Objects) != 0 {
		return ErrMachineDestruction
	}
	return nil
}
func scanStorageCleanup(row interface{ Scan(...any) error }) (MachineStorageCleanup, error) {
	var item MachineStorageCleanup
	var id, network, machine, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &network, &machine, &actor, &request, &stage, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateStorageCleanup(item) != nil || item.ID != id || item.NetworkCleanupID != network || item.MachineID != machine || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrMachineDestruction
	}
	return item, nil
}
func (r *Registry) StorageCleanups(ctx context.Context) ([]MachineStorageCleanup, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+storageCleanupColumns+" FROM machine_storage_cleanups ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineStorageCleanup{}
	for rows.Next() {
		item, err := scanStorageCleanup(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (r *Registry) saveStorageCleanup(ctx context.Context, item MachineStorageCleanup) error {
	if err := validateStorageCleanup(item); err != nil {
		return err
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE machine_storage_cleanups SET stage=?,record=? WHERE id=?", item.Stage, raw, item.ID)
	return diskJournalResult(result, err)
}

// Retention is separate from historical references: completed portable archives
// survive source erasure, while base captures and rollback sources remain live.
func (r *Registry) storageCleanupRetention(ctx context.Context, p StorageCleanupPlan) error {
	if err := r.generationCloneRetention(ctx, p.Machine.ID); err != nil {
		return err
	}
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM builder_seal_reservations s JOIN builder_seal_captures c ON c.reservation_id=s.id WHERE s.machine_id=?) +
 (SELECT count(*) FROM base_generations g JOIN root_checkpoints c ON c.id=g.checkpoint_id WHERE c.machine_id=?) +
 (SELECT count(*) FROM root_restores x WHERE x.machine_id=? OR x.source_checkpoint_id IN (SELECT id FROM root_checkpoints WHERE machine_id=?)) +
 (SELECT count(*) FROM base_verifications WHERE stage<>'abandoned' AND (first_machine_id=? OR second_machine_id=?)) +
 (SELECT count(*) FROM portable_exports WHERE (machine_id=? OR checkpoint_id IN (SELECT id FROM root_checkpoints WHERE machine_id=?)) AND stage<>'ready') +
 (SELECT count(*) FROM portable_restores WHERE machine_id=? AND stage<>'ready')`,
		p.Machine.ID, p.Machine.ID, p.Machine.ID, p.Machine.ID, p.Machine.ID, p.Machine.ID, p.Machine.ID, p.Machine.ID, p.Machine.ID).Scan(&count)
	if err != nil || count != 0 {
		return errors.Join(ErrMachineDestruction, err)
	}
	return nil
}

func (r *Registry) storageCleanupParent(ctx context.Context, networkID string) (MachineNetworkCleanup, MachineFileCleanup, MachineDestructionReservation, []LaunchAttempt, error) {
	var files MachineFileCleanup
	var held MachineDestructionReservation
	network, err := scanNetworkCleanup(r.db.QueryRowContext(ctx, "SELECT "+networkCleanupColumns+" FROM machine_network_cleanups WHERE id=?", networkID))
	if err != nil || network.Stage != "ready" || network.ErrorCode != "" {
		return network, files, held, nil, errors.Join(ErrMachineDestruction, err)
	}
	files, err = scanFileCleanup(r.db.QueryRowContext(ctx, "SELECT "+fileCleanupColumns+" FROM machine_file_cleanups WHERE id=?", network.FileCleanupID))
	if err != nil || files.Stage != "ready" || files.ErrorCode != "" || files.MachineID != network.MachineID {
		return network, files, held, nil, errors.Join(ErrMachineDestruction, err)
	}
	processes, err := scanProcessRetirement(r.db.QueryRowContext(ctx, "SELECT "+processRetirementColumns+" FROM machine_process_retirements WHERE id=?", files.RetirementID))
	if err != nil || processes.Stage != "inactive" || processes.ErrorCode != "" || processes.MachineID != network.MachineID {
		return network, files, held, nil, errors.Join(ErrMachineDestruction, err)
	}
	held, err = scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE id=?", processes.ReservationID))
	if err != nil || held.Stage != "held" || held.Machine.ID != network.MachineID {
		return network, files, held, nil, errors.Join(ErrMachineDestruction, err)
	}
	attempts, err := r.retirementAttempts(ctx, held)
	return network, files, held, attempts, err
}
func (r *Registry) reserveStorageCleanup(ctx context.Context, networkID, request string, actor uint32, held MachineDestructionReservation) (MachineStorageCleanup, error) {
	var item MachineStorageCleanup
	if !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	item, err := scanStorageCleanup(r.db.QueryRowContext(ctx, "SELECT "+storageCleanupColumns+" FROM machine_storage_cleanups WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if item.NetworkCleanupID != networkID || item.Plan.Machine != held.Machine || !reflect.DeepEqual(item.Plan.Root, held.Root) || !reflect.DeepEqual(item.Plan.DataVolumes, held.DataVolumes) || !reflect.DeepEqual(item.Plan.DiskGenerations, held.DiskGenerations) {
			return item, ErrMachineDestruction
		}
		return item, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return item, err
	}
	plan := StorageCleanupPlan{Machine: held.Machine, Root: held.Root, DataVolumes: held.DataVolumes, DiskGenerations: held.DiskGenerations, Checkpoints: []RootCheckpoint{}}
	plan.Store, err = r.storageRecord(ctx)
	if err != nil {
		return item, err
	}
	root, err := r.rootDisk(ctx, held.Machine.ID)
	if err != nil || !reflect.DeepEqual(root, held.Root) {
		return item, errors.Join(ErrMachineDestruction, err)
	}
	layout := RootDisk{}
	if root != nil {
		layout = *root
	}
	if err := r.validateRootStorageLayout(ctx, held.Machine, layout); err != nil {
		return item, err
	}
	if root != nil {
		if plan.Store == nil {
			return item, ErrMachineDestruction
		}
		origin, err := r.resolveRootOrigin(ctx, held.Machine, *plan.Store, *root)
		if err != nil {
			return item, err
		}
		plan.Template, plan.OriginCheckpoint = &origin.ImageTemplate, origin.Checkpoint
		checkpoints, err := r.RootCheckpoints(ctx)
		if err != nil {
			return item, err
		}
		for _, cp := range checkpoints {
			if cp.Machine.ID == held.Machine.ID {
				plan.Checkpoints = append(plan.Checkpoints, cp)
			}
		}
		slices.SortFunc(plan.Checkpoints, func(a, b RootCheckpoint) int { return strings.Compare(a.ID, b.ID) })
	}
	if err := validateStorageCleanupPlan(plan); err != nil {
		return item, err
	}
	if err := r.storageCleanupRetention(ctx, plan); err != nil {
		return item, err
	}
	id, err := newResourceID()
	if err != nil {
		return item, err
	}
	now := time.Now().UTC()
	item = MachineStorageCleanup{ID: id, NetworkCleanupID: networkID, MachineID: held.Machine.ID, ActorUID: actor, RequestID: request, Stage: "reviewing", Plan: plan, Objects: []StorageCleanupObject{}, CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO machine_storage_cleanups(id,network_cleanup_id,machine_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?)", item.ID, networkID, item.MachineID, actor, request, item.Stage, raw)
	return item, err
}

type reviewedStorageRemover interface {
	RemoveReviewedStorageCleanup(ctx context.Context, p StorageCleanupPlan, reviewed []StorageCleanupObject) error
}

func (r *Registry) CleanupMachineStorage(ctx context.Context, networkID, request string, actor uint32) (MachineStorageCleanup, error) {
	r.destructionMu.Lock()
	defer r.destructionMu.Unlock()
	return r.cleanupMachineStorageLocked(ctx, networkID, request, actor, false)
}

// Caller holds destructionMu; resource-specific locks remain owned here.
// When priorVerified is true, the caller just verified launch file and TAP
// absence in earlier stages without releasing destructionMu.
func (r *Registry) cleanupMachineStorageLocked(ctx context.Context, networkID, request string, actor uint32, priorVerified bool) (MachineStorageCleanup, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, storageCleanupTimeout)
	defer cancel()
	network, files, held, attempts, err := r.storageCleanupParent(ctx, networkID)
	if err != nil {
		return MachineStorageCleanup{}, err
	}
	item, err := r.reserveStorageCleanup(ctx, networkID, request, actor, held)
	if err != nil {
		return item, err
	}
	fail := func(cause error) (MachineStorageCleanup, error) {
		item.ErrorCode, item.UpdatedAt = "machine-storage-cleanup-incomplete", time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return item, errors.Join(ErrMachineDestruction, cause, r.saveStorageCleanup(cleanup, item))
	}
	if !priorVerified {
		if err := r.removeLaunchFilesAll(ctx, attempts, files.Launches); err != nil {
			return fail(err)
		}
		if network.Lease != nil {
			if err := r.network.InspectTapAbsent(ctx, *network.Lease); err != nil {
				return fail(err)
			}
		}
	}
	if err := r.storageCleanupRetention(ctx, item.Plan); err != nil {
		return fail(err)
	}
	if item.Stage == "ready" {
		if err := r.diskHost.InspectStorageCleanupAbsent(ctx, item.Plan); err != nil {
			return fail(err)
		}
	} else {
		justReviewed := false
		if item.Stage == "reviewing" {
			objects, err := r.diskHost.ReviewStorageCleanup(ctx, item.Plan)
			if err != nil {
				return fail(err)
			}
			item.Objects, item.Stage, item.ErrorCode, item.UpdatedAt = objects, "removing", "", time.Now().UTC()
			if err := r.saveStorageCleanup(ctx, item); err != nil {
				return item, err
			}
			justReviewed = true
		}
		if justReviewed {
			if fast, ok := r.diskHost.(reviewedStorageRemover); ok {
				if err := fast.RemoveReviewedStorageCleanup(ctx, item.Plan, item.Objects); err != nil {
					return fail(err)
				}
			} else if err := r.diskHost.RemoveStorageCleanup(ctx, item.Plan, item.Objects); err != nil {
				return fail(err)
			}
		} else if err := r.diskHost.RemoveStorageCleanup(ctx, item.Plan, item.Objects); err != nil {
			return fail(err)
		}
	}
	if item.Stage != "ready" || item.ErrorCode != "" {
		item.Stage, item.ErrorCode, item.UpdatedAt = "ready", "", time.Now().UTC()
		if err := r.saveStorageCleanup(ctx, item); err != nil {
			return fail(err)
		}
	}
	return item, nil
}
