package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// CleanupFileIdentity binds a deletion to the reviewed object. Directories may
// change size and link count as their reviewed children are removed.
type CleanupFileIdentity struct {
	Path   string `json:"path" yaml:"path"`
	Kind   string `json:"kind" yaml:"kind"`
	Mode   uint32 `json:"mode" yaml:"mode"`
	UID    uint32 `json:"uid" yaml:"uid"`
	GID    uint32 `json:"gid" yaml:"gid"`
	Device uint64 `json:"device" yaml:"device"`
	Inode  uint64 `json:"inode" yaml:"inode"`
	Rdev   uint64 `json:"rdev" yaml:"rdev"`
	Links  uint64 `json:"links" yaml:"links"`
	Bytes  int64  `json:"bytes" yaml:"bytes"`
	SHA256 string `json:"sha256,omitempty" yaml:"sha256,omitempty"`
}

type LaunchFileCleanup struct {
	AttemptID  string                `json:"attempt_id" yaml:"attempt_id"`
	MachineID  string                `json:"machine_id" yaml:"machine_id"`
	HostBootID string                `json:"host_boot_id" yaml:"host_boot_id"`
	Parent     *CleanupFileIdentity  `json:"parent,omitempty" yaml:"parent,omitempty"`
	Unit       *CleanupFileIdentity  `json:"unit,omitempty" yaml:"unit,omitempty"`
	Jail       []CleanupFileIdentity `json:"jail" yaml:"jail"`
	Retained   []CleanupFileIdentity `json:"retained" yaml:"retained"`
}

type MachineFileCleanup struct {
	ID           string              `json:"id" yaml:"id"`
	RetirementID string              `json:"retirement_id" yaml:"retirement_id"`
	MachineID    string              `json:"machine_id" yaml:"machine_id"`
	ActorUID     uint32              `json:"actor_uid" yaml:"actor_uid"`
	RequestID    string              `json:"request_id" yaml:"request_id"`
	Stage        string              `json:"stage" yaml:"stage"`
	Launches     []LaunchFileCleanup `json:"launches" yaml:"launches"`
	Completed    []string            `json:"completed" yaml:"completed"`
	ErrorCode    string              `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt    time.Time           `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at" yaml:"updated_at"`
}

const fileCleanupTimeout = diskPrepareTimeout + memoryCleanupTimeout

const fileCleanupColumns = "id,retirement_id,machine_id,actor_uid,request_id,stage,record"

// This is the producer's closed jail layout, not caller-supplied paths. Unknown
// paths require their owner to account for them before any deletion can begin.
func cleanupJailKind(path string) string {
	switch path {
	case "root", "root/dev", "root/dev/net", "root/run":
		return "directory"
	case "root/kernel", "root/boot.json", "root/firecracker", "root/firecracker.pid", "root/.kernel.prepare", "root/.boot.json.prepare":
		return "regular"
	case "root/a.sock", "root/v.sock", "root/v.sock_7700":
		return "socket"
	case "root/dev/kvm", "root/dev/net/tun", "root/dev/urandom", "root/dev/userfaultfd":
		return "character"
	case "root/root.disk":
		return "block"
	default:
		if strings.HasPrefix(path, "root/data-") && strings.HasSuffix(path, ".disk") && importIDPattern.MatchString(strings.TrimSuffix(strings.TrimPrefix(path, "root/data-"), ".disk")) {
			return "block"
		}
		return ""
	}
}

func cleanupDiagnosticMode(path string) uint32 {
	if strings.HasPrefix(path, ".exit-") && importIDPattern.MatchString(strings.TrimPrefix(path, ".exit-")) {
		return 0o600
	}
	switch path {
	case "launch.json", "exit.json":
		return 0o400
	case "console.log", "console.status", ".launch.json.prepare":
		return 0o600
	default:
		return 0
	}
}

func validateCleanupFile(item CleanupFileIdentity) error {
	if item.Inode == 0 || item.Mode > 0o777 || item.Bytes < 0 || item.Kind != "directory" && item.Links != 1 || item.Kind == "regular" && !artifactDigestPattern.MatchString(item.SHA256) || item.Kind != "regular" && item.SHA256 != "" {
		return ErrMachineDestruction
	}
	return nil
}

func validateLaunchFileCleanup(item LaunchFileCleanup) error {
	if !importIDPattern.MatchString(item.AttemptID) || !importIDPattern.MatchString(item.MachineID) || !bootIDPattern.MatchString(item.HostBootID) {
		return ErrMachineDestruction
	}
	if item.Parent != nil && (validateCleanupFile(*item.Parent) != nil || item.Parent.Path != "." || item.Parent.Kind != "directory") || item.Unit != nil && (validateCleanupFile(*item.Unit) != nil || item.Unit.Path != "forge-vm-"+item.MachineID+"-"+item.AttemptID+".service" || item.Unit.Kind != "regular") {
		return ErrMachineDestruction
	}
	for i, entry := range item.Jail {
		if validateCleanupFile(entry) != nil || cleanupJailKind(entry.Path) == "" || cleanupJailKind(entry.Path) != entry.Kind || i > 0 && item.Jail[i-1].Path >= entry.Path {
			return ErrMachineDestruction
		}
	}
	for i, entry := range item.Retained {
		if validateCleanupFile(entry) != nil || cleanupDiagnosticMode(entry.Path) == 0 || entry.Kind != "regular" || i > 0 && item.Retained[i-1].Path >= entry.Path {
			return ErrMachineDestruction
		}
	}
	if item.Parent == nil && (len(item.Jail) != 0 || len(item.Retained) != 0) {
		return ErrMachineDestruction
	}
	return nil
}

func validateFileCleanup(item MachineFileCleanup) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.RetirementID) || !importIDPattern.MatchString(item.MachineID) || !importIDPattern.MatchString(item.RequestID) || item.Stage != "reviewing" && item.Stage != "removing" && item.Stage != "ready" || item.ErrorCode != "" && item.ErrorCode != "machine-file-cleanup-incomplete" || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) || !slices.IsSorted(item.Completed) {
		return ErrMachineDestruction
	}
	ids := []string{}
	for i, launch := range item.Launches {
		if validateLaunchFileCleanup(launch) != nil || launch.MachineID != item.MachineID || i > 0 && item.Launches[i-1].AttemptID >= launch.AttemptID {
			return ErrMachineDestruction
		}
		ids = append(ids, launch.AttemptID)
	}
	for i, id := range item.Completed {
		if !slices.Contains(ids, id) || i > 0 && item.Completed[i-1] == id {
			return ErrMachineDestruction
		}
	}
	if item.Stage == "reviewing" && (len(item.Launches) != 0 || len(item.Completed) != 0) || item.Stage == "ready" && !slices.Equal(ids, item.Completed) {
		return ErrMachineDestruction
	}
	return nil
}

func scanFileCleanup(row interface{ Scan(...any) error }) (MachineFileCleanup, error) {
	var item MachineFileCleanup
	var id, retirement, machine, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &retirement, &machine, &actor, &request, &stage, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateFileCleanup(item) != nil || item.ID != id || item.RetirementID != retirement || item.MachineID != machine || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrMachineDestruction
	}
	return item, nil
}

func (r *Registry) FileCleanups(ctx context.Context) ([]MachineFileCleanup, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+fileCleanupColumns+" FROM machine_file_cleanups ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineFileCleanup{}
	for rows.Next() {
		item, err := scanFileCleanup(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Registry) saveFileCleanup(ctx context.Context, item MachineFileCleanup) error {
	if err := validateFileCleanup(item); err != nil {
		return err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE machine_file_cleanups SET stage=?,record=? WHERE id=?", item.Stage, data, item.ID)
	return diskJournalResult(result, err)
}

func (r *Registry) reserveFileCleanup(ctx context.Context, retirement, request string, actor uint32) (MachineFileCleanup, []LaunchAttempt, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	var item MachineFileCleanup
	processes, err := scanProcessRetirement(r.db.QueryRowContext(ctx, "SELECT "+processRetirementColumns+" FROM machine_process_retirements WHERE id=?", retirement))
	if err != nil || processes.Stage != "inactive" || processes.ErrorCode != "" || !importIDPattern.MatchString(request) {
		return item, nil, errors.Join(ErrMachineDestruction, err)
	}
	held, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE id=?", processes.ReservationID))
	if err != nil || held.Stage != "held" || held.Machine.ID != processes.MachineID {
		return item, nil, errors.Join(ErrMachineDestruction, err)
	}
	proofIDs := []string{}
	for _, proof := range processes.Proofs {
		proofIDs = append(proofIDs, proof.AttemptID)
	}
	if !slices.Equal(proofIDs, held.AttemptIDs) {
		return item, nil, ErrMachineDestruction
	}
	attempts, err := r.retirementAttempts(ctx, held)
	if err != nil {
		return item, nil, err
	}
	item, err = scanFileCleanup(r.db.QueryRowContext(ctx, "SELECT "+fileCleanupColumns+" FROM machine_file_cleanups WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if item.RetirementID != retirement || item.MachineID != held.Machine.ID {
			return item, nil, ErrMachineDestruction
		}
		if item.Stage != "reviewing" {
			ids := []string{}
			for _, set := range item.Launches {
				ids = append(ids, set.AttemptID)
			}
			if !slices.Equal(ids, held.AttemptIDs) {
				return item, nil, ErrMachineDestruction
			}
		}
		return item, attempts, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return item, nil, err
	}
	id, err := newResourceID()
	if err != nil {
		return item, nil, err
	}
	now := time.Now().UTC()
	item = MachineFileCleanup{ID: id, RetirementID: retirement, MachineID: held.Machine.ID, ActorUID: actor, RequestID: request, Stage: "reviewing", Launches: []LaunchFileCleanup{}, Completed: []string{}, CreatedAt: now, UpdatedAt: now}
	data, err := json.Marshal(item)
	if err != nil {
		return item, nil, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO machine_file_cleanups(id,retirement_id,machine_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?)", item.ID, retirement, item.MachineID, actor, request, item.Stage, data)
	return item, attempts, err
}

// CleanupMachineFiles owns review, durable removal intent and retries. The
// caller never supplies paths. Storage, accounts and network remain reserved.
func (r *Registry) CleanupMachineFiles(ctx context.Context, retirement, request string, actor uint32) (MachineFileCleanup, error) {
	r.destructionMu.Lock()
	defer r.destructionMu.Unlock()
	return r.cleanupMachineFilesLocked(ctx, retirement, request, actor)
}

type batchLaunchFileRemover interface {
	RemoveFilesBatch(ctx context.Context, attempts []LaunchAttempt, sets []LaunchFileCleanup) error
}

func (r *Registry) removeLaunchFilesAll(ctx context.Context, attempts []LaunchAttempt, sets []LaunchFileCleanup) error {
	if len(sets) != len(attempts) {
		return ErrMachineDestruction
	}
	if len(sets) > 1 {
		if batch, ok := r.launcher.(batchLaunchFileRemover); ok {
			return batch.RemoveFilesBatch(ctx, attempts, sets)
		}
	}
	for i, set := range sets {
		if err := r.launcher.RemoveFiles(ctx, attempts[i], set); err != nil {
			return err
		}
	}
	return nil
}

// Caller holds destructionMu; resource-specific locks remain owned here.
func (r *Registry) cleanupMachineFilesLocked(ctx context.Context, retirement, request string, actor uint32) (MachineFileCleanup, error) {
	ctx, cancel := context.WithTimeout(ctx, fileCleanupTimeout)
	defer cancel()
	if err := r.cleanupMachineMemoryLocked(ctx, retirement, request, actor); err != nil {
		return MachineFileCleanup{}, err
	}
	item, attempts, err := r.reserveFileCleanup(ctx, retirement, request, actor)
	if err != nil {
		return item, err
	}
	fail := func(cause error) (MachineFileCleanup, error) {
		item.ErrorCode, item.UpdatedAt = "machine-file-cleanup-incomplete", time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return item, errors.Join(ErrMachineDestruction, cause, r.saveFileCleanup(cleanup, item))
	}
	if item.Stage == "reviewing" {
		sets := []LaunchFileCleanup{}
		for _, a := range attempts {
			set, err := r.launcher.ReviewFiles(ctx, a)
			if err != nil {
				return fail(err)
			}
			if validateLaunchFileCleanup(set) != nil || set.AttemptID != a.ID || set.MachineID != item.MachineID {
				return fail(ErrMachineDestruction)
			}
			sets = append(sets, set)
		}
		item.Launches, item.Stage, item.ErrorCode, item.UpdatedAt = sets, "removing", "", time.Now().UTC()
		if err := r.saveFileCleanup(ctx, item); err != nil {
			return item, err
		}
	}
	if len(item.Launches) > 1 {
		if batch, ok := r.launcher.(batchLaunchFileRemover); ok {
			if err := batch.RemoveFilesBatch(ctx, attempts, item.Launches); err != nil {
				return fail(err)
			}
			for _, set := range item.Launches {
				if !slices.Contains(item.Completed, set.AttemptID) {
					item.Completed = append(item.Completed, set.AttemptID)
				}
			}
			slices.Sort(item.Completed)
			item.UpdatedAt = time.Now().UTC()
			if err := r.saveFileCleanup(ctx, item); err != nil {
				return fail(err)
			}
		} else {
			for i, set := range item.Launches {
				if err := r.launcher.RemoveFiles(ctx, attempts[i], set); err != nil {
					return fail(err)
				}
				if !slices.Contains(item.Completed, set.AttemptID) {
					item.Completed = append(item.Completed, set.AttemptID)
					slices.Sort(item.Completed)
					item.UpdatedAt = time.Now().UTC()
					if err := r.saveFileCleanup(ctx, item); err != nil {
						return fail(err)
					}
				}
			}
		}
	} else {
		for i, set := range item.Launches {
			if err := r.launcher.RemoveFiles(ctx, attempts[i], set); err != nil {
				return fail(err)
			}
			if !slices.Contains(item.Completed, set.AttemptID) {
				item.Completed = append(item.Completed, set.AttemptID)
				slices.Sort(item.Completed)
				item.UpdatedAt = time.Now().UTC()
				if err := r.saveFileCleanup(ctx, item); err != nil {
					return fail(err)
				}
			}
		}
	}
	if item.Stage != "ready" || item.ErrorCode != "" {
		item.Stage, item.ErrorCode, item.UpdatedAt = "ready", "", time.Now().UTC()
		if err := r.saveFileCleanup(ctx, item); err != nil {
			return fail(err)
		}
	}
	return item, nil
}
