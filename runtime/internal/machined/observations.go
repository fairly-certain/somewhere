package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

const observationTimeout = 20 * time.Second
const observationProbeTimeout = 4 * time.Second
const observationCacheAge = time.Second

type observationCache struct {
	mu      sync.Mutex
	running chan struct{}
	inputs  []machineObservationInput
	result  MachineObservations
}

// MachineObservation separates immutable definitions, journalled intent and a
// bounded live probe. It is never an instruction to start or repair resources.
type MachineObservation struct {
	Resume                   *ResumeOperation                 `json:"resume,omitempty" yaml:"resume,omitempty"`
	SnapshotReservationBytes uint64                           `json:"snapshot_reservation_bytes" yaml:"snapshot_reservation_bytes"`
	Suspension               *SuspensionOperation             `json:"suspension,omitempty" yaml:"suspension,omitempty"`
	Machine                  Machine                          `json:"machine" yaml:"machine"`
	RootDisk                 *RootDisk                        `json:"root_disk,omitempty" yaml:"root_disk,omitempty"`
	State                    string                           `json:"state" yaml:"state"`
	Desired                  string                           `json:"desired" yaml:"desired"`
	Source                   string                           `json:"source" yaml:"source"`
	Reason                   string                           `json:"reason,omitempty" yaml:"reason,omitempty"`
	Address                  string                           `json:"address,omitempty" yaml:"address,omitempty"`
	AttemptID                string                           `json:"attempt_id,omitempty" yaml:"attempt_id,omitempty"`
	AttemptMode              string                           `json:"attempt_mode,omitempty" yaml:"attempt_mode,omitempty"`
	Stage                    string                           `json:"stage,omitempty" yaml:"stage,omitempty"`
	AttemptStartedAt         *time.Time                       `json:"attempt_started_at,omitempty" yaml:"attempt_started_at,omitempty"`
	JournalUpdatedAt         *time.Time                       `json:"journal_updated_at,omitempty" yaml:"journal_updated_at,omitempty"`
	ErrorCode                string                           `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	ControlReady             bool                             `json:"control_ready" yaml:"control_ready"`
	GuestVersion             string                           `json:"guest_version,omitempty" yaml:"guest_version,omitempty"`
	MemoryLimitBytes         uint64                           `json:"memory_limit_bytes" yaml:"memory_limit_bytes"`
	JournalReservationBytes  uint64                           `json:"journal_reservation_bytes" yaml:"journal_reservation_bytes"`
	MemoryCurrentBytes       *uint64                          `json:"memory_current_bytes,omitempty" yaml:"memory_current_bytes,omitempty"`
	Retirement               *MachineRetirement               `json:"retirement,omitempty" yaml:"retirement,omitempty"`
	AccountCleanup           *AccountCleanupOperation         `json:"account_cleanup,omitempty" yaml:"account_cleanup,omitempty"`
	StorageCleanup           *StorageCleanupOperation         `json:"storage_cleanup,omitempty" yaml:"storage_cleanup,omitempty"`
	NetworkCleanup           *NetworkCleanupOperation         `json:"network_cleanup,omitempty" yaml:"network_cleanup,omitempty"`
	FileCleanup              *FileCleanupOperation            `json:"file_cleanup,omitempty" yaml:"file_cleanup,omitempty"`
	ProcessRetirement        *ProcessRetirementOperation      `json:"process_retirement,omitempty" yaml:"process_retirement,omitempty"`
	PhysicalState            string                           `json:"physical_state,omitempty" yaml:"physical_state,omitempty"`
	DestructionReservation   *DestructionReservationOperation `json:"destruction_reservation,omitempty" yaml:"destruction_reservation,omitempty"`
	RootRestore              *RootRestoreOperation            `json:"root_restore,omitempty" yaml:"root_restore,omitempty"`
	RootCheckpoint           *RootCheckpointOperation         `json:"root_checkpoint,omitempty" yaml:"root_checkpoint,omitempty"`
	CaptureRestore           *CaptureRestoreOperation         `json:"capture_restore,omitempty" yaml:"capture_restore,omitempty"`
	BrokerChannel            string                           `json:"broker_channel,omitempty" yaml:"broker_channel,omitempty"`
	AdmittedRestore          *AdmittedRestore                 `json:"admitted_restore,omitempty" yaml:"admitted_restore,omitempty"`
}

// AdmittedRestore preserves read-only inventory and SSH identity visibility for
// completed portable restores admitted in existing schema-72 registries.
type AdmittedRestore struct {
	RestoreID string                 `json:"restore_id" yaml:"restore_id"`
	Root      *RootDisk              `json:"root,omitempty" yaml:"root,omitempty"`
	Identity  *GuestInstanceIdentity `json:"identity,omitempty" yaml:"identity,omitempty"`
}

type ResumeOperation struct {
	ID        string    `json:"id" yaml:"id"`
	Stage     string    `json:"stage" yaml:"stage"`
	AttemptID string    `json:"attempt_id" yaml:"attempt_id"`
	ErrorCode string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`
}

type SuspensionOperation struct {
	ID                 string    `json:"id" yaml:"id"`
	Stage              string    `json:"stage" yaml:"stage"`
	ErrorCode          string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	UpdatedAt          time.Time `json:"updated_at" yaml:"updated_at"`
	SavedBytes         *uint64   `json:"saved_bytes,omitempty" yaml:"saved_bytes,omitempty"`
	SavedPhysicalBytes *uint64   `json:"saved_physical_bytes,omitempty" yaml:"saved_physical_bytes,omitempty"`
}

type AccountCleanupOperation struct {
	ID        string    `json:"id" yaml:"id"`
	Stage     string    `json:"stage" yaml:"stage"`
	ErrorCode string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`
}

type StorageCleanupOperation struct {
	ID              string    `json:"id" yaml:"id"`
	Stage           string    `json:"stage" yaml:"stage"`
	ReviewedObjects int       `json:"reviewed_objects" yaml:"reviewed_objects"`
	ErrorCode       string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	UpdatedAt       time.Time `json:"updated_at" yaml:"updated_at"`
}

type NetworkCleanupOperation struct {
	ID        string    `json:"id" yaml:"id"`
	Stage     string    `json:"stage" yaml:"stage"`
	ErrorCode string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`
}

type FileCleanupOperation struct {
	ID                string    `json:"id" yaml:"id"`
	Stage             string    `json:"stage" yaml:"stage"`
	CompletedLaunches int       `json:"completed_launches" yaml:"completed_launches"`
	TotalLaunches     int       `json:"total_launches" yaml:"total_launches"`
	ErrorCode         string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	UpdatedAt         time.Time `json:"updated_at" yaml:"updated_at"`
}

type ProcessRetirementOperation struct {
	ID        string    `json:"id" yaml:"id"`
	Stage     string    `json:"stage" yaml:"stage"`
	ErrorCode string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`
}

type DestructionReservationOperation struct {
	SavedStateErrorCode string    `json:"saved_state_error_code,omitempty" yaml:"saved_state_error_code,omitempty"`
	SavedStateStage     string    `json:"saved_state_stage,omitempty" yaml:"saved_state_stage,omitempty"`
	ID                  string    `json:"id" yaml:"id"`
	Stage               string    `json:"stage" yaml:"stage"`
	UpdatedAt           time.Time `json:"updated_at" yaml:"updated_at"`
}

type RootRestoreOperation struct {
	ID                       string    `json:"id" yaml:"id"`
	Stage                    string    `json:"stage" yaml:"stage"`
	ErrorCode                string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	SourceCheckpointID       string    `json:"source_checkpoint_id" yaml:"source_checkpoint_id"`
	PreservationCheckpointID string    `json:"preservation_checkpoint_id" yaml:"preservation_checkpoint_id"`
	UpdatedAt                time.Time `json:"updated_at" yaml:"updated_at"`
}

type RootCheckpointOperation struct {
	ID        string    `json:"id" yaml:"id"`
	Stage     string    `json:"stage" yaml:"stage"`
	ErrorCode string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt time.Time `json:"created_at" yaml:"created_at"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`
}

// Totals deliberately retain the unknown count beside the measured subtotal.
// The reservation is the durable writer journal's commitment, not host RSS or
// an estimate of guest use. Admission additionally checks the current host boot.
type ObservationTotals struct {
	SavedStateBytes         uint64 `json:"saved_state_bytes" yaml:"saved_state_bytes"`
	SavedStatePhysicalBytes uint64 `json:"saved_state_physical_bytes" yaml:"saved_state_physical_bytes"`
	UnknownSavedStateCount  uint64 `json:"unknown_saved_state_count" yaml:"unknown_saved_state_count"`
	ConfiguredCPUs          uint64 `json:"configured_cpus" yaml:"configured_cpus"`
	ConfiguredMemoryBytes   uint64 `json:"configured_memory_bytes" yaml:"configured_memory_bytes"`
	JournalReservationBytes uint64 `json:"journal_reservation_bytes" yaml:"journal_reservation_bytes"`
	MeasuredMemoryBytes     uint64 `json:"measured_memory_bytes" yaml:"measured_memory_bytes"`
	UnknownMemoryCount      int    `json:"unknown_memory_count" yaml:"unknown_memory_count"`
}

type MachineObservations struct {
	StartedAt   time.Time            `json:"started_at" yaml:"started_at"`
	CompletedAt time.Time            `json:"completed_at" yaml:"completed_at"`
	Machines    []MachineObservation `json:"machines" yaml:"machines"`
	Totals      ObservationTotals    `json:"totals" yaml:"totals"`
}

type machineObservationInput struct {
	resume      *ResumeOperation
	suspension  *SuspensionOperation
	machine     Machine
	attempt     *LaunchAttempt
	address     string
	root        *RootDisk
	checkpoint  *RootCheckpoint
	restore     *RootRestore
	destruction *DestructionReservationOperation
	retirement  *ProcessRetirementOperation
	tombstone   *MachineRetirement
	account     *AccountCleanupOperation
	storage     *StorageCleanupOperation
	network     *NetworkCleanupOperation
	files       *FileCleanupOperation
}

// Read definitions and address leases in one statement, and the launches of the
// machines that are not retired in a second, both inside one read transaction
// so they share a snapshot. A retired machine's observation never reads its
// launches, so their records, tens of kilobytes each, are not read or decoded.
// A machine that is not empty limits the read to that machine.
// Select generations by parsed timestamps, not lexical RFC3339 fractions.
func (r *Registry) observationInputs(ctx context.Context, machine string) ([]machineObservationInput, error) {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	items, err := readObservationInputs(ctx, tx, machine)
	if err = errors.Join(err, tx.Rollback()); err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].destruction == nil {
			continue
		}
		state, err := r.stateRetirement(ctx, items[i].machine.ID)
		if err != nil {
			return nil, err
		}
		if state != nil {
			if state.ReservationID != items[i].destruction.ID {
				return nil, ErrMachineDestruction
			}
			items[i].destruction.SavedStateStage = state.Stage
			items[i].destruction.SavedStateErrorCode = state.ErrorCode
		}
	}
	attempts := []LaunchAttempt{}
	for _, item := range items {
		if item.attempt != nil {
			attempts = append(attempts, *item.attempt)
		}
	}
	decorated, err := r.snapshotReservations(ctx, attempts)
	if err != nil {
		return nil, err
	}
	byID := map[string]uint64{}
	for _, a := range decorated {
		byID[a.ID] = a.SnapshotReservationBytes
	}
	for i := range items {
		if items[i].attempt != nil {
			items[i].attempt.SnapshotReservationBytes = byID[items[i].attempt.ID]
		}
	}
	return items, nil
}

// readObservationInputs reads one machine row per machine, then the launches of
// the machines without a retirement, in the snapshot of tx.
func readObservationInputs(ctx context.Context, tx *sql.Tx, machine string) ([]machineObservationInput, error) {
	rows, err := tx.QueryContext(ctx, `SELECT m.id,m.record,n.record,d.id,d.record,c.id,c.record,x.id,x.record,z.id,z.record,p.id,p.record,f.id,f.record,k.id,k.record,h.id,h.record,a.id,a.record,t.id,t.record,ss.id,ss.record,mr.record
FROM machines m
LEFT JOIN network_lease_allocations na ON na.machine_id=m.id AND na.state<>'released'
LEFT JOIN network_leases n ON n.id=na.lease_id
LEFT JOIN root_disks d ON d.machine_id=m.id
LEFT JOIN root_checkpoints c ON c.machine_id=m.id AND c.stage='planned'
LEFT JOIN root_restores x ON x.machine_id=m.id AND x.stage NOT IN ('ready','abandoned')
LEFT JOIN machine_destruction_reservations z ON z.machine_id=m.id AND z.stage='held'
LEFT JOIN machine_process_retirements p ON p.machine_id=m.id
LEFT JOIN machine_file_cleanups f ON f.machine_id=m.id
LEFT JOIN machine_network_cleanups k ON k.machine_id=m.id
LEFT JOIN machine_storage_cleanups h ON h.machine_id=m.id
LEFT JOIN machine_account_cleanups a ON a.machine_id=m.id
LEFT JOIN machine_retirements t ON t.machine_id=m.id
LEFT JOIN machine_suspension_allocations sa ON sa.machine_id=m.id AND sa.state='held'
LEFT JOIN machine_suspensions ss ON ss.id=sa.suspension_id
LEFT JOIN machine_resumes mr ON mr.generation_id=ss.id AND mr.stage<>'ready'
WHERE ?='' OR m.id=? ORDER BY m.name,m.id`, machine, machine)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []machineObservationInput{}
	byID := map[string]int{}
	for rows.Next() {
		var id string
		var rootID, checkpointID, restoreID, destructionID, retirementID, filesID, networkID, storageID, accountID, tombstoneID, suspensionID sql.NullString
		var machineBytes, leaseBytes, rootBytes, checkpointBytes, restoreBytes, destructionBytes, retirementBytes, filesBytes, networkBytes, storageBytes, accountBytes, tombstoneBytes, suspensionBytes, resumeBytes []byte
		if err := rows.Scan(&id, &machineBytes, &leaseBytes, &rootID, &rootBytes, &checkpointID, &checkpointBytes, &restoreID, &restoreBytes, &destructionID, &destructionBytes, &retirementID, &retirementBytes, &filesID, &filesBytes, &networkID, &networkBytes, &storageID, &storageBytes, &accountID, &accountBytes, &tombstoneID, &tombstoneBytes, &suspensionID, &suspensionBytes, &resumeBytes); err != nil {
			return nil, err
		}
		if len(items) == 0 || items[len(items)-1].machine.ID != id {
			if _, seen := byID[id]; seen {
				return nil, errors.New("machine observation lists one machine twice")
			}
			var item machineObservationInput
			if err := json.Unmarshal(machineBytes, &item.machine); err != nil {
				return nil, err
			}
			if item.machine.ID != id {
				return nil, errors.New("machine observation identity differs from its journal")
			}
			if rootID.Valid {
				var root RootDisk
				if err := json.Unmarshal(rootBytes, &root); err != nil {
					return nil, err
				}
				if root.MachineID != id || root.ID != rootID.String {
					return nil, errors.New("machine observation root identity changed")
				}
				item.root = &root
			}
			if leaseBytes != nil {
				var lease NetworkLease
				if err := json.Unmarshal(leaseBytes, &lease); err != nil {
					return nil, err
				}
				if lease.MachineID != id || lease.MAC != item.machine.MAC {
					return nil, errors.New("machine observation lease identity changed")
				}
				item.address = lease.Address
			}
			if checkpointID.Valid {
				var checkpoint RootCheckpoint
				if err := json.Unmarshal(checkpointBytes, &checkpoint); err != nil {
					return nil, err
				}
				if err := validateCheckpoint(checkpoint); err != nil {
					return nil, err
				}
				if checkpoint.ID != checkpointID.String || checkpoint.Machine.ID != id || checkpoint.Root.ID != rootID.String || checkpoint.Stage != "planned" {
					return nil, ErrStorageConflict
				}
				item.checkpoint = &checkpoint
			}
			if restoreID.Valid {
				var restore RootRestore
				if json.Unmarshal(restoreBytes, &restore) != nil || validateRootRestore(restore) != nil || restore.ID != restoreID.String || restore.Machine.ID != id || restore.Root.ID != rootID.String || restore.Stage == "ready" || restore.Stage == "abandoned" {
					return nil, ErrRootRestore
				}
				item.restore = &restore
			}
			if destructionID.Valid {
				var held MachineDestructionReservation
				if json.Unmarshal(destructionBytes, &held) != nil || validateDestructionReservation(held) != nil || held.ID != destructionID.String || held.Machine != item.machine || held.Stage != "held" {
					return nil, ErrMachineDestruction
				}
				item.destruction = &DestructionReservationOperation{ID: held.ID, Stage: held.Stage, UpdatedAt: held.UpdatedAt}
			}
			if retirementID.Valid {
				var retirement MachineProcessRetirement
				if json.Unmarshal(retirementBytes, &retirement) != nil || validateProcessRetirement(retirement) != nil || retirement.ID != retirementID.String || retirement.MachineID != id || retirement.ReservationID != destructionID.String {
					return nil, ErrMachineDestruction
				}
				item.retirement = &ProcessRetirementOperation{ID: retirement.ID, Stage: retirement.Stage, ErrorCode: retirement.ErrorCode, UpdatedAt: retirement.UpdatedAt}
			}
			if filesID.Valid {
				var files MachineFileCleanup
				if json.Unmarshal(filesBytes, &files) != nil || validateFileCleanup(files) != nil || files.ID != filesID.String || files.MachineID != id || files.RetirementID != retirementID.String {
					return nil, ErrMachineDestruction
				}
				item.files = &FileCleanupOperation{ID: files.ID, Stage: files.Stage, CompletedLaunches: len(files.Completed), TotalLaunches: len(files.Launches), ErrorCode: files.ErrorCode, UpdatedAt: files.UpdatedAt}
			}
			if networkID.Valid {
				var network MachineNetworkCleanup
				if json.Unmarshal(networkBytes, &network) != nil || validateNetworkCleanup(network) != nil || network.ID != networkID.String || network.MachineID != id || network.FileCleanupID != filesID.String {
					return nil, ErrMachineDestruction
				}
				item.network = &NetworkCleanupOperation{ID: network.ID, Stage: network.Stage, ErrorCode: network.ErrorCode, UpdatedAt: network.UpdatedAt}
			}
			if storageID.Valid {
				var storage MachineStorageCleanup
				if json.Unmarshal(storageBytes, &storage) != nil || validateStorageCleanup(storage) != nil || storage.ID != storageID.String || storage.MachineID != id || storage.NetworkCleanupID != networkID.String {
					return nil, ErrMachineDestruction
				}
				item.storage = &StorageCleanupOperation{ID: storage.ID, Stage: storage.Stage, ReviewedObjects: len(storage.Objects), ErrorCode: storage.ErrorCode, UpdatedAt: storage.UpdatedAt}
			}
			if accountID.Valid {
				var account MachineAccountCleanup
				if json.Unmarshal(accountBytes, &account) != nil || validateAccountCleanup(account) != nil || account.ID != accountID.String || account.MachineID != id || account.StorageCleanupID != storageID.String {
					return nil, ErrMachineDestruction
				}
				item.account = &AccountCleanupOperation{ID: account.ID, Stage: account.Stage, ErrorCode: account.ErrorCode, UpdatedAt: account.UpdatedAt}
			}
			if tombstoneID.Valid {
				var retirement MachineRetirement
				if json.Unmarshal(tombstoneBytes, &retirement) != nil || validateMachineRetirement(retirement) != nil || retirement.ID != tombstoneID.String || retirement.Machine != item.machine || retirement.AccountCleanupID != accountID.String {
					return nil, ErrMachineDestruction
				}
				item.tombstone = &retirement
			}
			if suspensionID.Valid {
				var suspension MachineSuspension
				if json.Unmarshal(suspensionBytes, &suspension) != nil || validateSuspension(suspension) != nil || suspension.ID != suspensionID.String || suspension.Machine != item.machine {
					return nil, ErrSuspension
				}
				item.suspension = &SuspensionOperation{ID: suspension.ID, Stage: suspension.Stage, ErrorCode: suspension.ErrorCode, UpdatedAt: suspension.UpdatedAt}
				if suspension.Generation != nil {
					memory, state := suspension.Generation.Artifacts.Memory.Bytes, suspension.Generation.Artifacts.State.Bytes
					if memory <= 0 || memory > 1<<50 || state <= 0 || state > 64<<20 {
						return nil, ErrSuspension
					}
					value := uint64(memory) + uint64(state)
					physical := suspension.Generation.Artifacts.Memory.PhysicalBytes + suspension.Generation.Artifacts.State.PhysicalBytes
					item.suspension.SavedBytes, item.suspension.SavedPhysicalBytes = &value, &physical
				}
			}
			progress, err := decodeResumeProgress(resumeBytes, id, suspensionID.String)
			if err != nil {
				return nil, err
			}
			item.resume = progress
			items = append(items, item)
			byID[id] = len(items) - 1
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	launches, err := tx.QueryContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts l WHERE (?='' OR l.machine_id=?) AND NOT EXISTS(SELECT 1 FROM machine_retirements t WHERE t.machine_id=l.machine_id)", machine, machine)
	if err != nil {
		return nil, err
	}
	defer func() { _ = launches.Close() }()
	for launches.Next() {
		attempt, err := scanLaunch(launches)
		if err != nil {
			return nil, err
		}
		index, known := byID[attempt.MachineID]
		if !known {
			return nil, ErrLaunchConflict
		}
		item := &items[index]
		previous := item.attempt
		if previous == nil || launchTerminal(previous.Stage) && !launchTerminal(attempt.Stage) || launchTerminal(previous.Stage) == launchTerminal(attempt.Stage) && (attempt.CreatedAt.After(previous.CreatedAt) || attempt.CreatedAt.Equal(previous.CreatedAt) && attempt.ID > previous.ID) {
			item.attempt = &attempt
		}
	}
	if err := launches.Err(); err != nil {
		return nil, err
	}
	return items, launches.Close()
}

func journalObservation(input machineObservationInput) MachineObservation {
	result := MachineObservation{Resume: input.resume, Suspension: input.suspension, Retirement: input.tombstone, AccountCleanup: input.account, StorageCleanup: input.storage, NetworkCleanup: input.network, FileCleanup: input.files, ProcessRetirement: input.retirement, DestructionReservation: input.destruction, Machine: input.machine, RootDisk: input.root, Address: input.address, State: "stopped", Desired: "stopped", Source: "journal", Reason: "never-started", MemoryLimitBytes: (uint64(input.machine.Spec.MemoryMiB) + vmmOverheadMiB) << 20}
	if item := input.checkpoint; item != nil {
		result.RootCheckpoint = &RootCheckpointOperation{ID: item.ID, Stage: item.Stage, ErrorCode: item.ErrorCode, CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt}
	}
	if item := input.restore; item != nil {
		result.RootRestore = &RootRestoreOperation{ID: item.ID, Stage: item.Stage, ErrorCode: item.ErrorCode, SourceCheckpointID: item.Source.ID, PreservationCheckpointID: item.PreservationCheckpointID, UpdatedAt: item.UpdatedAt}
	}
	if input.tombstone != nil {
		result.State, result.Desired, result.Reason, result.PhysicalState = "destroyed", "destroyed", "machine-retired", "stopped"
		return result
	}
	attempt := input.attempt
	if attempt == nil {
		return result
	}
	result.AttemptID, result.AttemptMode, result.Stage = attempt.ID, attempt.Mode, attempt.Stage
	result.AttemptStartedAt, result.JournalUpdatedAt = &attempt.CreatedAt, &attempt.UpdatedAt
	result.Desired, result.ErrorCode, result.Reason = attempt.Desired, attempt.ErrorCode, ""
	if launchTerminal(attempt.Stage) {
		if attempt.Stage != "stopped" {
			result.State, result.Reason = "failed", attempt.ErrorCode
		}
		return result
	}
	result.SnapshotReservationBytes = attempt.SnapshotReservationBytes
	result.JournalReservationBytes = result.MemoryLimitBytes + attempt.SnapshotReservationBytes
	result.State = "starting"
	if attempt.Desired == "stopped" {
		result.State = "stopping"
	}
	return result
}

func (r *Registry) observeMachine(ctx context.Context, input machineObservationInput) MachineObservation {
	result := journalObservation(input)
	// A retired machine has no process, launch or saved state left to probe.
	if input.tombstone != nil {
		return result
	}
	attempt := input.attempt
	if input.resume != nil && (input.destruction == nil || input.destruction.SavedStateStage == "") {
		return r.observeResume(ctx, input, result)
	}
	if input.suspension != nil && (input.destruction == nil || input.destruction.SavedStateStage == "") {
		if attempt == nil {
			return result
		}
		if input.suspension.Stage != "ready" {
			return r.observeSuspendingSource(ctx, *attempt, result)
		}
		ctx, cancel := context.WithTimeout(ctx, observationProbeTimeout)
		defer cancel()
		observation, err := r.launcher.Observe(ctx, *attempt)
		if err != nil || !observation.Inactive {
			result.State, result.Source, result.Reason = "unknown", "unavailable", "saved-source-not-inactive"
			return result
		}
		result.PhysicalState = "stopped"
		result.MemoryCurrentBytes = observation.MemoryCurrentBytes
		return result
	}
	if input.tombstone != nil || attempt == nil || launchTerminal(attempt.Stage) || attempt.Stage == "preparing" || attempt.Stage == "planned" || attempt.Stage == "prepared" {
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, observationProbeTimeout)
	defer cancel()
	observation, err := r.launcher.Observe(ctx, *attempt)
	if err != nil {
		result.State, result.Source, result.Reason = "unknown", "unavailable", "inspection-unavailable"
		if errors.Is(err, context.DeadlineExceeded) {
			result.Reason = "inspection-timeout"
		}
		return result
	}
	if attempt.Process.InvocationID != "" && observation.InvocationID != "" && attempt.Process.InvocationID != observation.InvocationID || attempt.Process.GuestBootID != "" && observation.GuestBootID != "" && attempt.Process.GuestBootID != observation.GuestBootID {
		result.State, result.Source, result.Reason = "unknown", "unavailable", "process-identity-changed"
		return result
	}
	result.Source = "live"
	if observation.Inactive {
		result.MemoryCurrentBytes = new(uint64)
		result.State, result.Reason = "stopped", observation.Reason
		if attempt.Desired != "stopped" {
			result.State = "failed"
		}
		return result
	}
	result.MemoryCurrentBytes = observation.MemoryCurrentBytes
	result.ControlReady = observation.ControlReady && bootIDPattern.MatchString(observation.GuestBootID) && observation.GuestProtocol == guestcontrol.ProtocolVersion
	if result.ControlReady && attempt.Plan.Spec.GuestIdentity != 0 {
		candidate := *attempt
		candidate.Process = observation
		ready, err := r.identityBootReady(ctx, candidate)
		result.ControlReady = err == nil && ready
		if !result.ControlReady {
			result.Reason = "guest-identity-pending"
		}
	}
	result.GuestVersion = observation.GuestVersion
	if attempt.Desired == "stopped" {
		result.State = "stopping"
	} else if result.ControlReady {
		result.State = "running"
	} else if attempt.Stage == "running" {
		result.State, result.Reason = "unknown", "guest-control-unavailable"
	}
	return result
}

// observeSuspendingSource reads what a machine's running unit uses while its
// suspension is in flight. The state, reason and admission stay the journal's;
// a failed probe or a changed process leaves the measurement null.
func (r *Registry) observeSuspendingSource(ctx context.Context, attempt LaunchAttempt, result MachineObservation) MachineObservation {
	if launchTerminal(attempt.Stage) || attempt.Stage == "preparing" || attempt.Stage == "planned" || attempt.Stage == "prepared" {
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, observationProbeTimeout)
	defer cancel()
	observation, err := r.launcher.Observe(ctx, attempt)
	if err != nil || observation.Inactive || attempt.Process.InvocationID != "" && observation.InvocationID != attempt.Process.InvocationID {
		return result
	}
	result.MemoryCurrentBytes = observation.MemoryCurrentBytes
	return result
}

// ObserveMachines never calls the mutating reconciler, admission, preparation,
// activation, stop or guest exec. Each probe is bounded and holds no lifecycle
// or resource locks. A changed generation invalidates its probe before return.
func (r *Registry) ObserveMachines(ctx context.Context) (MachineObservations, error) {
	ctx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	for {
		inputs, err := r.observationInputs(ctx, "")
		if err != nil {
			return MachineObservations{}, err
		}
		cache := &r.observations
		cache.mu.Lock()
		if cache.running != nil {
			done := cache.running
			cache.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return MachineObservations{}, ctx.Err()
			}
		}
		if time.Since(cache.result.CompletedAt) < observationCacheAge && reflect.DeepEqual(inputs, cache.inputs) {
			result := cloneObservations(cache.result)
			cache.mu.Unlock()
			return r.withCaptureRestores(ctx, result)
		}
		cache.running = make(chan struct{})
		cache.mu.Unlock()
		result, err := r.collectObservations(ctx, inputs, "")
		cache.mu.Lock()
		if err == nil {
			cache.inputs, cache.result = inputs, result
		}
		close(cache.running)
		cache.running = nil
		cache.mu.Unlock()
		if err != nil {
			return cloneObservations(result), err
		}
		return r.withCaptureRestores(ctx, cloneObservations(result))
	}
}

func cloneObservations(result MachineObservations) MachineObservations {
	items := make([]MachineObservation, len(result.Machines))
	copy(items, result.Machines)
	for i := range items {
		if items[i].Resume != nil {
			value := *items[i].Resume
			items[i].Resume = &value
		}
		if items[i].Suspension != nil {
			value := *items[i].Suspension
			if value.SavedBytes != nil {
				n := *value.SavedBytes
				value.SavedBytes = &n
			}
			if value.SavedPhysicalBytes != nil {
				n := *value.SavedPhysicalBytes
				value.SavedPhysicalBytes = &n
			}
			items[i].Suspension = &value
		}

		if items[i].Retirement != nil {
			value := *items[i].Retirement
			items[i].Retirement = &value
		}
		if items[i].AccountCleanup != nil {
			value := *items[i].AccountCleanup
			items[i].AccountCleanup = &value
		}
		if items[i].StorageCleanup != nil {
			value := *items[i].StorageCleanup
			items[i].StorageCleanup = &value
		}
		if items[i].NetworkCleanup != nil {
			value := *items[i].NetworkCleanup
			items[i].NetworkCleanup = &value
		}
		if items[i].FileCleanup != nil {
			value := *items[i].FileCleanup
			items[i].FileCleanup = &value
		}
		if items[i].ProcessRetirement != nil {
			value := *items[i].ProcessRetirement
			items[i].ProcessRetirement = &value
		}
		if items[i].DestructionReservation != nil {
			value := *items[i].DestructionReservation
			items[i].DestructionReservation = &value
		}
		if items[i].RootRestore != nil {
			value := *items[i].RootRestore
			items[i].RootRestore = &value
		}
		if items[i].RootCheckpoint != nil {
			value := *items[i].RootCheckpoint
			items[i].RootCheckpoint = &value
		}
		if items[i].RootDisk != nil {
			value := *items[i].RootDisk
			items[i].RootDisk = &value
		}
		if items[i].MemoryCurrentBytes != nil {
			value := *items[i].MemoryCurrentBytes
			items[i].MemoryCurrentBytes = &value
		}
		if items[i].AttemptStartedAt != nil {
			value := *items[i].AttemptStartedAt
			items[i].AttemptStartedAt = &value
		}
		if items[i].JournalUpdatedAt != nil {
			value := *items[i].JournalUpdatedAt
			items[i].JournalUpdatedAt = &value
		}
		if items[i].AdmittedRestore != nil {
			value := *items[i].AdmittedRestore
			if value.Root != nil {
				root := *value.Root
				value.Root = &root
			}
			if value.Identity != nil {
				id := *value.Identity
				if id.PublicKeys != nil {
					keys := make(map[string]string, len(id.PublicKeys))
					for k, v := range id.PublicKeys {
						keys[k] = v
					}
					id.PublicKeys = keys
				}
				value.Identity = &id
			}
			items[i].AdmittedRestore = &value
		}
	}
	result.Machines = items
	return result
}

// withAdmittedRestores attaches read-only metadata for completed portable
// restores already admitted in schema-72 registries, without exposing restore
// creation or admission endpoints.
func (r *Registry) withAdmittedRestores(ctx context.Context, result MachineObservations) (MachineObservations, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT a.restore_id, a.machine_id, p.name, p.record
 FROM application_restores a
 JOIN portable_restores p ON p.id=a.restore_id AND p.machine_id=a.machine_id AND p.actor_uid=a.actor_uid
 WHERE p.stage='ready' ORDER BY a.restore_id`)
	if err != nil {
		return result, err
	}
	defer func() { _ = rows.Close() }()
	type admittedRow struct {
		restore *AdmittedRestore
		machine Machine
	}
	admitted := map[string]admittedRow{}
	for rows.Next() {
		var restoreID, machineID, name string
		var raw []byte
		if err := rows.Scan(&restoreID, &machineID, &name, &raw); err != nil {
			return result, err
		}
		var rec struct {
			Stage    string                 `json:"stage"`
			Name     string                 `json:"name"`
			Machine  *Machine               `json:"machine"`
			Root     *RootDisk              `json:"root"`
			Identity *GuestInstanceIdentity `json:"identity"`
		}
		if err := json.Unmarshal(raw, &rec); err != nil || !importIDPattern.MatchString(restoreID) || rec.Stage != "ready" || rec.Name != name || rec.Machine == nil || rec.Machine.ID != machineID || rec.Machine.Spec.Purpose != PortableRestorePurpose || rec.Machine.Spec.Name != name || rec.Root == nil || rec.Root.MachineID != machineID || rec.Root.Stage != "ready" || rec.Identity == nil || rec.Identity.Binding != (GuestInstanceBinding{MachineID: machineID, RootID: rec.Root.ID, RootGUID: rec.Root.GUID, Name: name}) {
			return result, errors.New("inconsistent admitted restore record")
		}
		admitted[machineID] = admittedRow{
			restore: &AdmittedRestore{RestoreID: restoreID, Root: rec.Root, Identity: rec.Identity},
			machine: *rec.Machine,
		}
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	for i := range result.Machines {
		if a, ok := admitted[result.Machines[i].Machine.ID]; ok {
			if result.Machines[i].Machine != a.machine {
				return result, errors.New("inconsistent admitted restore machine observation")
			}
			result.Machines[i].AdmittedRestore = a.restore
		}
	}
	return result, nil
}

// ObserveMachine observes the machine id alone, as ObserveMachines observes
// each machine, without the shared cache: it probes one machine at most. The
// result holds no row when the runtime holds no such machine, and its totals
// cover that machine alone.
func (r *Registry) ObserveMachine(ctx context.Context, id string) (MachineObservations, error) {
	if !importIDPattern.MatchString(id) {
		return MachineObservations{}, ErrMachineNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	inputs, err := r.observationInputs(ctx, id)
	if err != nil {
		return MachineObservations{}, err
	}
	result, err := r.collectObservations(ctx, inputs, id)
	if err != nil {
		return MachineObservations{}, err
	}
	return r.withCaptureRestores(ctx, result)
}

// collectObservations probes inputs and checks them against the journal again.
// A machine that is not empty is the one machine inputs were read for.
func (r *Registry) collectObservations(ctx context.Context, inputs []machineObservationInput, machine string) (MachineObservations, error) {
	result := MachineObservations{StartedAt: time.Now().UTC(), Machines: []MachineObservation{}}
	result.Machines = make([]MachineObservation, len(inputs))
	// Leave time to re-read the journal and return partial observations even
	// when a large fleet exhausts the shared live-probe budget.
	probeContext, cancelProbes := context.WithTimeout(ctx, observationTimeout-5*time.Second)
	defer cancelProbes()
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(4, len(inputs)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range jobs {
				result.Machines[i] = r.observeMachine(probeContext, inputs[i])
			}
		}()
	}
	for i := range inputs {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
	current, err := r.observationInputs(ctx, machine)
	if err != nil {
		return result, err
	}
	byID := make(map[string]machineObservationInput, len(current))
	for _, item := range current {
		byID[item.machine.ID] = item
	}
	for i, before := range inputs {
		after, exists := byID[before.machine.ID]
		if !exists || !reflect.DeepEqual(before, after) {
			item := journalObservation(before)
			if exists {
				item = journalObservation(after)
			}
			item.State, item.Source, item.Reason = "unknown", "unavailable", "lifecycle-changed-during-read"
			result.Machines[i] = item
		}
		item := result.Machines[i]
		if item.Retirement != nil {
			result.Machines[i] = item
			continue
		}
		if item.ProcessRetirement != nil {
			item.PhysicalState = item.State
			item.State, item.Desired, item.Reason = "destroying", "destroyed", "destruction-processes-"+item.ProcessRetirement.Stage
			result.Machines[i] = item
		}
		if item.FileCleanup != nil {
			item.Reason = "destruction-files-" + item.FileCleanup.Stage
			result.Machines[i] = item
		}
		if item.NetworkCleanup != nil {
			item.Reason = "destruction-network-" + item.NetworkCleanup.Stage
			result.Machines[i] = item
		}
		if item.StorageCleanup != nil {
			item.Reason = "destruction-storage-" + item.StorageCleanup.Stage
			result.Machines[i] = item
		}
		if item.AccountCleanup != nil {
			item.Reason = "destruction-account-" + item.AccountCleanup.Stage
			result.Machines[i] = item
		}
		if item.Suspension != nil && item.ProcessRetirement == nil && (item.DestructionReservation == nil || item.DestructionReservation.SavedStateStage == "") {
			item.Desired = "suspended"
			if item.Resume == nil && item.Source != "unavailable" {
				item.State, item.Reason, item.PhysicalState = "suspending", "suspension-"+item.Suspension.Stage, "unknown"
				if item.Suspension.Stage == "ready" {
					item.State, item.PhysicalState = "suspended", "stopped"
				}
				item.ErrorCode = item.Suspension.ErrorCode
			}
			result.Machines[i] = item
		}
		if item.Resume != nil && item.ProcessRetirement == nil && (item.DestructionReservation == nil || item.DestructionReservation.SavedStateStage == "") {
			item.Desired = "running"
			if item.Source != "unavailable" {
				item.State, item.Reason = "resuming", "resume-"+item.Resume.Stage
				item.ErrorCode = item.Resume.ErrorCode
			}
			result.Machines[i] = item
		}
		if item.ProcessRetirement == nil && item.DestructionReservation != nil && item.DestructionReservation.SavedStateStage != "" {
			item.PhysicalState = item.State
			item.State, item.Desired, item.Reason = "destroying", "destroyed", "destruction-saved-state-"+item.DestructionReservation.SavedStateStage
			result.Machines[i] = item
		}
		if item.DestructionReservation != nil && item.DestructionReservation.SavedStateErrorCode != "" {
			item.ErrorCode = item.DestructionReservation.SavedStateErrorCode
			item.Reason = "destruction-saved-state-" + item.DestructionReservation.SavedStateStage
			result.Machines[i] = item
		}
		result.Totals.ConfiguredCPUs += uint64(item.Machine.Spec.CPUs)
		result.Totals.ConfiguredMemoryBytes += uint64(item.Machine.Spec.MemoryMiB) << 20
		result.Totals.JournalReservationBytes += item.JournalReservationBytes
		if item.MemoryCurrentBytes == nil {
			result.Totals.UnknownMemoryCount++
		} else {
			result.Totals.MeasuredMemoryBytes += *item.MemoryCurrentBytes
		}
	}
	retained, err := r.retainedMemory(ctx, machine)
	if err != nil {
		return result, err
	}
	result.Totals.SavedStateBytes, result.Totals.SavedStatePhysicalBytes, result.Totals.UnknownSavedStateCount = retained.Bytes, retained.PhysicalBytes, retained.Unknown
	result.CompletedAt = time.Now().UTC()
	return result, ctx.Err()
}
