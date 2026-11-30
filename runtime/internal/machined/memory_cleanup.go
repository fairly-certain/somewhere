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

const memoryCleanupColumns = "id,retirement_id,machine_id,actor_uid,request_id,stage,record"
const memoryCleanupTimeout = suspensionTimeout

// MemoryCleanupSet retains native identities independently of immutable capture
// and resume acknowledgements. Only its reviewed paths can later become absent.
type MemoryCleanupSet struct {
	Kind      string                `json:"kind" yaml:"kind"`
	ID        string                `json:"id" yaml:"id"`
	AttemptID string                `json:"attempt_id" yaml:"attempt_id"`
	Root      *CleanupFileIdentity  `json:"root,omitempty" yaml:"root,omitempty"`
	Files     []CleanupFileIdentity `json:"files" yaml:"files"`
}

type MachineMemoryCleanup struct {
	ID           string             `json:"id" yaml:"id"`
	RetirementID string             `json:"retirement_id" yaml:"retirement_id"`
	MachineID    string             `json:"machine_id" yaml:"machine_id"`
	ActorUID     uint32             `json:"actor_uid" yaml:"actor_uid"`
	RequestID    string             `json:"request_id" yaml:"request_id"`
	Stage        string             `json:"stage" yaml:"stage"`
	Sets         []MemoryCleanupSet `json:"sets" yaml:"sets"`
	ErrorCode    string             `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt    time.Time          `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at" yaml:"updated_at"`
}

type memoryCaptureResource struct {
	Capture MemoryCapture
	Source  LaunchAttempt
}
type memoryResumeResource struct {
	Resume     MachineResume
	Attempt    LaunchAttempt
	Generation SavedGeneration
}
type memoryResources struct {
	Captures []memoryCaptureResource
	Resumes  []memoryResumeResource
	Attempts []LaunchAttempt
}
type memoryCleanupHost interface {
	Review(context.Context, memoryResources) ([]MemoryCleanupSet, error)
	Remove(context.Context, memoryResources, []MemoryCleanupSet) error
}

func validateMemoryCleanup(item MachineMemoryCleanup) error {
	for _, id := range []string{item.ID, item.RetirementID, item.MachineID, item.RequestID} {
		if !importIDPattern.MatchString(id) {
			return ErrMachineDestruction
		}
	}
	if item.Stage != "reviewing" && item.Stage != "removing" && item.Stage != "ready" || item.ErrorCode != "" && item.ErrorCode != "machine-memory-cleanup-incomplete" || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) || item.Stage == "reviewing" && len(item.Sets) != 0 {
		return ErrMachineDestruction
	}
	previous := ""
	for _, set := range item.Sets {
		key := set.Kind + ":" + set.ID
		if set.Kind != "capture" && set.Kind != "scratch" && set.Kind != "mapping" || !importIDPattern.MatchString(set.ID) || !importIDPattern.MatchString(set.AttemptID) || key <= previous || set.Root == nil && len(set.Files) != 0 {
			return ErrMachineDestruction
		}
		previous = key
		if set.Root != nil && (validateCleanupFile(*set.Root) != nil || set.Root.Kind != "directory") {
			return ErrMachineDestruction
		}
		name := ""
		for _, file := range set.Files {
			if validateCleanupFile(file) != nil || file.Kind != "regular" || file.Path <= name {
				return ErrMachineDestruction
			}
			name = file.Path
		}
	}
	return nil
}
func scanMemoryCleanup(row interface{ Scan(...any) error }) (MachineMemoryCleanup, error) {
	var item MachineMemoryCleanup
	var id, retirement, machine, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &retirement, &machine, &actor, &request, &stage, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateMemoryCleanup(item) != nil || item.ID != id || item.RetirementID != retirement || item.MachineID != machine || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrMachineDestruction
	}
	return item, nil
}
func (r *Registry) MemoryCleanups(ctx context.Context) ([]MachineMemoryCleanup, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+memoryCleanupColumns+" FROM machine_memory_cleanups ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineMemoryCleanup{}
	for rows.Next() {
		item, err := scanMemoryCleanup(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (r *Registry) saveMemoryCleanup(ctx context.Context, item MachineMemoryCleanup) error {
	if err := validateMemoryCleanup(item); err != nil {
		return err
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE machine_memory_cleanups SET stage=?,record=? WHERE id=?", item.Stage, raw, item.ID)
	return diskJournalResult(result, err)
}

// Completed history is not a retention lease. Unresolved state requires its
// matching inactive destruction receipt, even when its VMM already disappeared.
func (r *Registry) memoryCleanupResources(ctx context.Context, machine string) (memoryResources, error) {
	item, err := r.stateRetirement(ctx, machine)
	if err != nil {
		return memoryResources{}, err
	}
	if item == nil {
		return r.memoryResourcesForState(ctx, machine, "")
	}
	if item.Stage != "inactive" {
		return memoryResources{}, ErrMachineDestruction
	}
	if err := r.verifyStateRetirement(ctx, *item); err != nil {
		return memoryResources{}, err
	}
	return r.memoryResourcesForState(ctx, machine, item.SuspensionID)
}

func (r *Registry) memoryResourcesForState(ctx context.Context, machine, retiring string) (memoryResources, error) {
	var result memoryResources
	suspensions, err := r.Suspensions(ctx)
	if err != nil {
		return result, err
	}
	operations := map[string]MachineSuspension{}
	for _, item := range suspensions {
		if item.Machine.ID != machine {
			continue
		}
		if item.Stage != "abandoned" && item.Stage != "ready" && item.ID != retiring {
			return result, ErrSuspension
		}
		operations[item.ID] = item
	}
	resumes, err := r.Resumes(ctx)
	if err != nil {
		return result, err
	}
	attempts, err := r.Launches(ctx)
	if err != nil {
		return result, err
	}
	byAttempt := map[string]LaunchAttempt{}
	for _, a := range attempts {
		if a.MachineID == machine {
			result.Attempts = append(result.Attempts, a)
			byAttempt[a.ID] = a
		}
	}
	consumed := map[string]bool{}
	for _, item := range resumes {
		if item.MachineID != machine {
			continue
		}
		suspension, ok := operations[item.GenerationID]
		attempt, exists := byAttempt[item.AttemptID]
		if !ok || !exists || suspension.Stage != "ready" || suspension.Generation == nil || attempt.ResumeGenerationID != item.GenerationID || attempt.Mode != machineMode || attempt.Plan.Spec != suspension.Machine.Spec || !generationMatchesLaunch(*suspension.Generation, attempt.Plan) {
			return result, ErrResume
		}
		generation, err := r.resumeGeneration(ctx, item.GenerationID)
		if err != nil {
			return result, err
		}
		if item.Files != nil && validateResumeFiles(*item.Files, *generation.Generation, attempt.ID) != nil {
			return result, ErrResume
		}
		if item.Stage == "ready" {
			if item.ErrorCode != "" || item.Result == nil || item.Files == nil {
				return result, ErrResume
			}
			if err := r.verifyResumeAuthority(ctx, item, *item.Result); err != nil {
				return result, err
			}
			consumed[item.GenerationID] = true
		} else {
			if item.GenerationID != retiring {
				return result, ErrResume
			}
			if err := r.retiringResumeAuthority(ctx, item, attempt, *generation.Generation); err != nil {
				return result, err
			}
		}
		result.Resumes = append(result.Resumes, memoryResumeResource{item, attempt, *generation.Generation})
	}
	for id, item := range operations {
		if item.Stage == "ready" && !consumed[id] && id != retiring {
			return result, ErrSuspension
		}
	}
	rows, err := r.db.QueryContext(ctx, "SELECT "+memoryCaptureColumns+" FROM memory_captures WHERE machine_id=? ORDER BY id", machine)
	if err != nil {
		return result, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		capture, err := scanMemoryCapture(rows)
		if err != nil {
			return result, err
		}
		item, ok := operations[capture.SuspensionID]
		source, exists := byAttempt[item.Source.ID]
		if !ok || !exists || source.MachineID != machine || item.Stage != "abandoned" && item.ID != retiring && capture.ID == item.CaptureID && capture.Stage != "ready" {
			return result, ErrSuspension
		}
		if !reflect.DeepEqual(source.Plan, item.Source.Plan) || source.HostBootID != item.Source.HostBootID || source.ResumeGenerationID != item.Source.ResumeGenerationID {
			return result, ErrSuspension
		}
		if capture.Artifacts != nil {
			if err := snapshotArtifactsForSource(item.Source, *capture.Artifacts); err != nil {
				return result, err
			}
		}
		result.Captures = append(result.Captures, memoryCaptureResource{capture, source})
	}
	return result, rows.Err()
}

func (r *Registry) reserveMemoryCleanup(ctx context.Context, retirement, request string, actor uint32) (MachineMemoryCleanup, memoryResources, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	var item MachineMemoryCleanup
	var resources memoryResources
	previous, err := scanMemoryCleanup(r.db.QueryRowContext(ctx, "SELECT "+memoryCleanupColumns+" FROM machine_memory_cleanups WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil && previous.Stage == "ready" {
		if previous.RetirementID != retirement {
			return item, resources, ErrMachineDestruction
		}
		return previous, resources, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return item, resources, err
	}
	processes, err := scanProcessRetirement(r.db.QueryRowContext(ctx, "SELECT "+processRetirementColumns+" FROM machine_process_retirements WHERE id=?", retirement))
	if err != nil || processes.Stage != "inactive" || processes.ErrorCode != "" || !importIDPattern.MatchString(request) {
		return item, resources, errors.Join(ErrMachineDestruction, err)
	}
	held, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE id=?", processes.ReservationID))
	if err != nil || held.Stage != "held" || held.Machine.ID != processes.MachineID {
		return item, resources, errors.Join(ErrMachineDestruction, err)
	}
	attempts, err := r.retirementAttempts(ctx, held)
	if err != nil {
		return item, resources, err
	}
	ids := []string{}
	for _, p := range processes.Proofs {
		ids = append(ids, p.AttemptID)
	}
	if !slices.Equal(ids, held.AttemptIDs) {
		return item, resources, ErrMachineDestruction
	}
	resources, err = r.memoryCleanupResources(ctx, processes.MachineID)
	if err != nil {
		return item, resources, err
	}
	if !slices.EqualFunc(attempts, resources.Attempts, func(a, b LaunchAttempt) bool { return reflect.DeepEqual(a, b) }) {
		return item, resources, ErrMachineDestruction
	}
	if previous.ID != "" {
		if previous.RetirementID != retirement || previous.MachineID != processes.MachineID {
			return item, resources, ErrMachineDestruction
		}
		return previous, resources, nil
	}
	if len(resources.Captures) == 0 && len(resources.Resumes) == 0 {
		return item, resources, nil
	}
	id, err := newResourceID()
	if err != nil {
		return item, resources, err
	}
	now := time.Now().UTC()
	item = MachineMemoryCleanup{ID: id, RetirementID: retirement, MachineID: processes.MachineID, ActorUID: actor, RequestID: request, Stage: "reviewing", Sets: []MemoryCleanupSet{}, CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, resources, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO machine_memory_cleanups(id,retirement_id,machine_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?)", id, retirement, item.MachineID, actor, request, item.Stage, raw)
	return item, resources, err
}

// Caller holds destructionMu. Every direct jail cleanup takes this same path.
func (r *Registry) cleanupMachineMemoryLocked(ctx context.Context, retirement, request string, actor uint32) error {
	ctx, cancel := context.WithTimeout(ctx, memoryCleanupTimeout)
	defer cancel()
	item, resources, err := r.reserveMemoryCleanup(ctx, retirement, request, actor)
	if err != nil || item.ID == "" || item.Stage == "ready" {
		return err
	}
	fail := func(cause error) error {
		item.ErrorCode = "machine-memory-cleanup-incomplete"
		item.UpdatedAt = time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return errors.Join(ErrMachineDestruction, cause, r.saveMemoryCleanup(cleanup, item))
	}
	if item.Stage == "reviewing" {
		sets, err := r.memoryFiles.Review(ctx, resources)
		if err != nil {
			return fail(err)
		}
		bindings := memoryCleanupBindings(resources)
		if len(sets) != len(bindings) {
			return fail(ErrMachineDestruction)
		}
		for i, set := range sets {
			if set.Kind != bindings[i].Kind || set.ID != bindings[i].ID || set.AttemptID != bindings[i].AttemptID {
				return fail(ErrMachineDestruction)
			}
		}
		item.Sets, item.Stage, item.ErrorCode, item.UpdatedAt = sets, "removing", "", time.Now().UTC()
		if err := r.saveMemoryCleanup(ctx, item); err != nil {
			return err
		}
	}
	if err := r.memoryFiles.Remove(ctx, resources, item.Sets); err != nil {
		return fail(err)
	}
	item.Stage, item.ErrorCode, item.UpdatedAt = "ready", "", time.Now().UTC()
	return r.saveMemoryCleanup(ctx, item)
}

func memoryCleanupBindings(resources memoryResources) []MemoryCleanupSet {
	sets := []MemoryCleanupSet{}
	for _, entry := range resources.Captures {
		for _, kind := range []string{"capture", "scratch"} {
			sets = append(sets, MemoryCleanupSet{Kind: kind, ID: entry.Capture.ID, AttemptID: entry.Source.ID, Files: []CleanupFileIdentity{}})
		}
	}
	for _, entry := range resources.Resumes {
		sets = append(sets, MemoryCleanupSet{Kind: "mapping", ID: entry.Resume.ID, AttemptID: entry.Attempt.ID, Files: []CleanupFileIdentity{}})
	}
	slices.SortFunc(sets, func(a, b MemoryCleanupSet) int { return strings.Compare(a.Kind+":"+a.ID, b.Kind+":"+b.ID) })
	return sets
}
