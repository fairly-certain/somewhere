package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"regexp"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

var bootIDPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

var ErrLaunchConflict = errors.New("launch request conflicts with a retained operation")
var ErrLaunchUnavailable = errors.New("launch operation requires inspection or retry")
var ErrLaunchMemory = errors.New("insufficient uncommitted host RAM for guest memory, VMM overhead and the 2 GiB host reserve; free host memory before retrying")

const launchTimeout = 2 * time.Minute
const coldMachineTimeout = diskPrepareTimeout + 3*networkSetupTimeout + launchTimeout
const canaryMode = "bootstrap-canary"
const machineMode = "machine"
const vmmOverheadMiB uint64 = 512

// LaunchAttempt is one durable bootstrap boot generation. Its unit and jail
// are unique, so reattachment cannot confuse a later start with this process.
// A canary may attach its reserved NIC, but never proves ticket conversion.
type LaunchAttempt struct {
	ResumeGenerationID       string            `json:"resume_generation_id,omitempty" yaml:"resume_generation_id,omitempty"`
	SnapshotReservationBytes uint64            `json:"-" yaml:"-"`
	ID                       string            `json:"id" yaml:"id"`
	MachineID                string            `json:"machine_id" yaml:"machine_id"`
	RequestID                string            `json:"request_id" yaml:"request_id"`
	ActorUID                 uint32            `json:"actor_uid" yaml:"actor_uid"`
	Mode                     string            `json:"mode" yaml:"mode"`
	Stage                    string            `json:"stage" yaml:"stage"`
	Desired                  string            `json:"desired" yaml:"desired"`
	HostBootID               string            `json:"host_boot_id" yaml:"host_boot_id"`
	Plan                     LaunchReview      `json:"plan" yaml:"plan"`
	Process                  LaunchObservation `json:"process" yaml:"process"`
	ForcedStop               bool              `json:"forced_stop" yaml:"forced_stop"`
	StopActorUID             uint32            `json:"stop_actor_uid,omitempty" yaml:"stop_actor_uid,omitempty"`
	CreatedAt                time.Time         `json:"created_at" yaml:"created_at"`
	UpdatedAt                time.Time         `json:"updated_at" yaml:"updated_at"`
	ErrorCode                string            `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

// Inactive requires a positive unit/cgroup observation or a changed host boot
// ID. A failed API connection alone must never release a machine's writer lease.
type LaunchObservation struct {
	ControlReady  bool   `json:"control_ready" yaml:"control_ready"`
	Inactive      bool   `json:"inactive" yaml:"inactive"`
	Reason        string `json:"reason,omitempty" yaml:"reason,omitempty"`
	InvocationID  string `json:"invocation_id,omitempty" yaml:"invocation_id,omitempty"`
	PID           uint32 `json:"pid,omitempty" yaml:"pid,omitempty"`
	GuestBootID   string `json:"guest_boot_id,omitempty" yaml:"guest_boot_id,omitempty"`
	GuestVersion  string `json:"guest_version,omitempty" yaml:"guest_version,omitempty"`
	GuestProtocol int    `json:"guest_protocol,omitempty" yaml:"guest_protocol,omitempty"`
	// A missing cgroup measurement is unknown, rather than zero usage.
	MemoryCurrentBytes *uint64 `json:"memory_current_bytes,omitempty" yaml:"memory_current_bytes,omitempty"`
}

type launchHost interface {
	Supervisor(context.Context) (string, error)
	BootLog(context.Context, LaunchAttempt) (BootLog, error)
	ExitStatus(context.Context, LaunchAttempt) (ExitStatus, error)
	OpenControl(context.Context, LaunchAttempt) (net.Conn, error)
	VerifyArtifacts(context.Context, []runtimeimage.Description) error
	Admit(context.Context, MachineSpec, []LaunchAttempt) (string, error)
	Prepare(context.Context, LaunchAttempt) error
	Start(context.Context, LaunchAttempt) error
	Observe(context.Context, LaunchAttempt) (LaunchObservation, error)
	StorageSerials(context.Context, LaunchAttempt) ([]string, error)
	Stop(context.Context, LaunchAttempt, bool) error
	Retire(context.Context, LaunchAttempt, bool) (ProcessRetirementProof, error)
	ReviewFiles(context.Context, LaunchAttempt) (LaunchFileCleanup, error)
	RemoveFiles(context.Context, LaunchAttempt, LaunchFileCleanup) error
}

func launchTerminal(stage string) bool {
	return stage == "stopped" || stage == "exited" || stage == "failed"
}

// Keep relational ownership authoritative before callers filter or act on a
// launch. A payload cannot hide a machine's generation by naming another owner.
const launchColumns = "id,machine_id,root_id,actor_uid,request_id,stage,network_lease_id,record,storage_layout_id,storage_layout_sha256"

type storedLaunch struct {
	id, machine, request, stage    string
	root, lease, layout, layoutSHA sql.NullString
	actor                          uint32
	raw                            []byte
}

func (row storedLaunch) decode() (LaunchAttempt, error) {
	var a LaunchAttempt
	if json.Unmarshal(row.raw, &a) != nil || !importIDPattern.MatchString(row.id) || a.ID != row.id || a.MachineID != row.machine || a.ActorUID != row.actor || a.RequestID != row.request || a.Stage != row.stage || a.Plan.MachineID != row.machine {
		return LaunchAttempt{}, ErrLaunchConflict
	}
	if a.Plan.Root.ID != row.root.String || row.root.Valid && a.Plan.Root.MachineID != row.machine || !row.root.Valid && a.Plan.Root.MachineID != "" {
		return LaunchAttempt{}, ErrLaunchConflict
	}
	if err := validateFrozenLaunchStorage(a.Plan, row.layout, row.layoutSHA); err != nil {
		return LaunchAttempt{}, err
	}
	if a.Plan.Network == nil && row.lease.Valid || a.Plan.Network != nil && (!row.lease.Valid || a.Plan.Network.Lease.ID != row.lease.String) {
		return LaunchAttempt{}, ErrLaunchConflict
	}
	return a, nil
}

func scanLaunch(row interface{ Scan(...any) error }) (LaunchAttempt, error) {
	var stored storedLaunch
	if err := row.Scan(&stored.id, &stored.machine, &stored.root, &stored.actor, &stored.request, &stored.stage, &stored.lease, &stored.raw, &stored.layout, &stored.layoutSHA); err != nil {
		return LaunchAttempt{}, err
	}
	return stored.decode()
}

func (r *Registry) Launches(ctx context.Context) ([]LaunchAttempt, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts ORDER BY id")
	// Sort by the stable primary key without relying on JSON timestamp parsing.
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []LaunchAttempt{}
	for rows.Next() {
		attempt, err := scanLaunch(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, attempt)
	}
	return result, rows.Err()
}

func (r *Registry) machineLaunches(ctx context.Context, machineID string) ([]LaunchAttempt, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts WHERE machine_id=? ORDER BY id", machineID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []LaunchAttempt{}
	for rows.Next() {
		attempt, err := scanLaunch(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, attempt)
	}
	return result, rows.Err()
}

// activeLaunchesForMachine reads the machine's active (non-terminal) launch
// attempt via the partial unique index one_active_launch, avoiding full-table
// scans over retained launch history on hot paths such as exec and stop.
func (r *Registry) activeLaunchesForMachine(ctx context.Context, machineID string) ([]LaunchAttempt, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts WHERE machine_id=? AND stage NOT IN ('stopped','exited','failed') ORDER BY id", machineID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []LaunchAttempt{}
	for rows.Next() {
		attempt, err := scanLaunch(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, attempt)
	}
	return result, rows.Err()
}

func (r *Registry) launchByRequest(ctx context.Context, actor uint32, requestID string) (LaunchAttempt, bool, error) {
	attempt, err := scanLaunch(r.db.QueryRowContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts WHERE actor_uid=? AND request_id=?", actor, requestID))
	if errors.Is(err, sql.ErrNoRows) {
		return LaunchAttempt{}, false, nil
	}
	if err != nil {
		return LaunchAttempt{}, false, err
	}
	return attempt, true, nil
}

// unfinishedLaunches reads the launches that have not reached a terminal stage,
// at most one per machine. The supervisor reads these every five seconds; a
// whole history of retained plans is tens of megabytes on a busy host.
func (r *Registry) unfinishedLaunches(ctx context.Context) ([]LaunchAttempt, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts WHERE stage NOT IN ('stopped','exited','failed') ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []LaunchAttempt{}
	for rows.Next() {
		attempt, err := scanLaunch(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, attempt)
	}
	return result, rows.Err()
}

func (r *Registry) saveLaunch(ctx context.Context, attempt LaunchAttempt, insert bool) error {
	layout, layoutSHA, err := r.launchStorageBinding(ctx, attempt.Plan)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(attempt)
	if err != nil {
		return err
	}
	var rootID, leaseID any
	if attempt.Plan.Root.ID != "" {
		rootID = attempt.Plan.Root.ID
	}
	if attempt.Plan.Network != nil {
		leaseID = attempt.Plan.Network.Lease.ID
	}
	var result sql.Result
	if insert {
		result, err = r.db.ExecContext(ctx, "INSERT INTO launch_attempts(id,machine_id,root_id,actor_uid,request_id,stage,network_lease_id,record,storage_layout_id,storage_layout_sha256) VALUES(?,?,?,?,?,?,?,?,?,?)", attempt.ID, attempt.MachineID, rootID, attempt.ActorUID, attempt.RequestID, attempt.Stage, leaseID, payload, layout, layoutSHA)
	} else {
		result, err = r.db.ExecContext(ctx, "UPDATE launch_attempts SET stage=?,record=?,root_id=?,network_lease_id=?,storage_layout_id=?,storage_layout_sha256=? WHERE id=?", attempt.Stage, payload, rootID, leaseID, layout, layoutSHA, attempt.ID)
	}
	return diskJournalResult(result, err)
}

func (r *Registry) launchFailure(ctx context.Context, attempt LaunchAttempt, code string, cause error) (LaunchAttempt, error) {
	attempt.ErrorCode, attempt.UpdatedAt = code, time.Now().UTC()
	attempt.Process.ControlReady = false
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return attempt, errors.Join(fmt.Errorf("%w: %w", ErrLaunchUnavailable, cause), r.saveLaunch(cleanup, attempt, false))
}

func (r *Registry) StartBootstrapCanary(ctx context.Context, id, requestID string, actor uint32, network bool) (LaunchAttempt, error) {
	return r.startMachine(ctx, id, requestID, actor, network, canaryMode)
}

func (r *Registry) startMachine(ctx context.Context, id, requestID string, actor uint32, network bool, mode string) (LaunchAttempt, error) {
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	attempt, err := r.scheduleMachineStart(ctx, id, requestID, actor, network, mode)
	if err != nil || launchTerminal(attempt.Stage) {
		return attempt, err
	}
	return r.waitLaunch(ctx, attempt, "running")
}

func (r *Registry) scheduleMachineStart(ctx context.Context, id, requestID string, actor uint32, network bool, mode string) (LaunchAttempt, error) {
	if !importIDPattern.MatchString(requestID) {
		return LaunchAttempt{}, ErrLaunchConflict
	}
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	// Do not hold the launch lock while waiting for slow resource preparation.
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	if _, err := r.Machine(ctx, id); err != nil {
		return LaunchAttempt{}, err
	}
	if err := r.destructionBusy(ctx, id); err != nil {
		return LaunchAttempt{}, err
	}
	if mode == portableRestoreMode {
		if network {
			return LaunchAttempt{}, ErrPortableRestore
		}
		if err := r.portableRecoveryAdmission(ctx, id, requestID, actor); err != nil {
			return LaunchAttempt{}, err
		}
	} else if err := r.machineBootBusy(ctx, id, ""); err != nil {
		return LaunchAttempt{}, err
	}
	if err := r.rootCheckpointBusy(ctx, id); err != nil {
		return LaunchAttempt{}, err
	}
	var attempt LaunchAttempt
	if previous, found, err := r.launchByRequest(ctx, actor, requestID); err != nil {
		return LaunchAttempt{}, err
	} else if found {
		if previous.MachineID != id {
			return LaunchAttempt{}, ErrLaunchConflict
		}
		attempt = previous
	}
	attempts, err := r.unfinishedLaunches(ctx)
	if err != nil {
		return LaunchAttempt{}, err
	}
	if attempt.ID != "" && ((attempt.Plan.Network != nil) != network || attempt.Mode != mode) {
		return LaunchAttempt{}, ErrLaunchConflict
	}
	if attempt.ID != "" && attempt.Stage != "planned" && attempt.Stage != "prepared" {
		if launchTerminal(attempt.Stage) {
			return attempt, nil
		}
		return r.observeLaunch(ctx, attempt)
	}
	for _, previous := range attempts {
		if previous.MachineID == id && previous.ID != attempt.ID && !launchTerminal(previous.Stage) {
			return LaunchAttempt{}, ErrLaunchConflict
		}
	}
	var reservations []LaunchAttempt
	for _, previous := range attempts {
		if previous.ID != attempt.ID && !launchTerminal(previous.Stage) {
			reservations = append(reservations, previous)
		}
	}
	plan, err := r.reviewLaunchLocked(ctx, id, attempt.ID)
	if err != nil {
		return LaunchAttempt{}, err
	}
	if network {
		attachment, err := r.reviewLaunchNetwork(ctx, plan)
		if err != nil {
			return LaunchAttempt{}, fmt.Errorf("%w: %w", ErrLaunchUnavailable, err)
		}
		bindLaunchNetwork(&plan, attachment)
	}
	if attempt.ID != "" && !sameLaunchNIC(plan.Network, attempt.Plan.Network) {
		return LaunchAttempt{}, ErrLaunchConflict
	}
	if attempt.ID != "" && (plan.Unit != attempt.Plan.Unit || plan.Root.GUID != attempt.Plan.Root.GUID || plan.Root.ID != attempt.Plan.Root.ID || plan.Identity.UID != attempt.Plan.Identity.UID || plan.Identity.GID != attempt.Plan.Identity.GID) {
		return LaunchAttempt{}, ErrLaunchConflict
	}
	bootID, err := r.admitLaunch(ctx, plan.Spec, reservations)
	if err != nil {
		return LaunchAttempt{}, fmt.Errorf("%w: %w", ErrLaunchUnavailable, err)
	}
	if network && plan.Network.Topology.HostBootID != bootID {
		return LaunchAttempt{}, fmt.Errorf("%w: network and VMM admission observed different host boots", ErrLaunchUnavailable)
	}
	if attempt.ID == "" {
		now := time.Now().UTC()
		attempt = LaunchAttempt{ID: plan.ReviewID, MachineID: id, RequestID: requestID, ActorUID: actor, Mode: mode, Stage: "planned", Desired: "running", HostBootID: bootID, Plan: plan, CreatedAt: now, UpdatedAt: now}
		if err := r.saveLaunch(ctx, attempt, true); err != nil {
			return LaunchAttempt{}, err
		}
	} else if attempt.HostBootID != bootID {
		attempt.Stage = "failed"
		return r.launchFailure(ctx, attempt, "host-reboot-before-start", ErrLaunchConflict)
	}
	if attempt.Stage == "planned" {
		if err := r.launcher.Prepare(ctx, attempt); err != nil {
			return r.launchFailure(ctx, attempt, "preparation-incomplete", err)
		}
		attempt.Stage, attempt.ErrorCode, attempt.UpdatedAt = "prepared", "", time.Now().UTC()
		if err := r.saveLaunch(ctx, attempt, false); err != nil {
			return LaunchAttempt{}, err
		}
	}
	bootID, err = r.admitLaunch(ctx, plan.Spec, reservations)
	if err != nil {
		return r.launchFailure(ctx, attempt, "admission-no-longer-available", err)
	}
	if bootID != attempt.HostBootID {
		attempt.Stage = "failed"
		return r.launchFailure(ctx, attempt, "host-reboot-before-start", ErrLaunchConflict)
	}
	if network {
		attachment, err := r.reviewLaunchNetwork(ctx, plan)
		if err != nil {
			return r.launchFailure(ctx, attempt, "network-no-longer-ready", err)
		}
		if !sameLaunchNIC(attempt.Plan.Network, attachment) {
			return r.launchFailure(ctx, attempt, "network-binding-changed", ErrLaunchConflict)
		}
		bindLaunchNetwork(&attempt.Plan, attachment)
	}
	// Never replay this boundary. If activation's result is lost, this attempt
	// can only be observed or stopped. A new request requires its writer lease
	// to be positively released first.
	attempt.Stage, attempt.ErrorCode, attempt.UpdatedAt = "starting", "", time.Now().UTC()
	if err := r.saveLaunch(ctx, attempt, false); err != nil {
		return LaunchAttempt{}, err
	}
	if err := r.launcher.Start(ctx, attempt); err != nil {
		return r.launchFailure(ctx, attempt, "activation-uncertain", err)
	}
	return attempt, nil
}

func (r *Registry) observeLaunch(ctx context.Context, attempt LaunchAttempt) (LaunchAttempt, error) {
	if launchTerminal(attempt.Stage) {
		return attempt, nil
	}
	observation, err := r.launcher.Observe(ctx, attempt)
	if err != nil {
		return r.launchFailure(ctx, attempt, "observation-unavailable", err)
	}
	if attempt.Process.InvocationID != "" && observation.InvocationID != "" && attempt.Process.InvocationID != observation.InvocationID || attempt.Process.GuestBootID != "" && observation.GuestBootID != "" && attempt.Process.GuestBootID != observation.GuestBootID {
		return r.launchFailure(ctx, attempt, "process-identity-changed", ErrLaunchConflict)
	}
	before := attempt
	if observation.Inactive {
		if attempt.Stage == "planned" || attempt.Stage == "prepared" {
			return attempt, nil
		}
		if attempt.Desired == "stopped" {
			attempt.Stage, attempt.ErrorCode = "stopped", ""
		} else {
			attempt.Stage, attempt.ErrorCode = "exited", "vmm-exited"
		}
	} else {
		attempt.ErrorCode = ""
		if observation.ControlReady && observation.GuestBootID != "" && observation.GuestProtocol == guestcontrol.ProtocolVersion && attempt.Stage != "stopping" {
			candidate := attempt
			candidate.Process = observation
			ready, err := r.identityBootReady(ctx, candidate)
			if err != nil {
				return r.launchFailure(ctx, attempt, "guest-identity-invalid", err)
			}
			if attempt.Plan.Spec.GuestIdentity == 1 {
				attempt.Stage = "starting"
			}
			if ready {
				attempt.Stage = "running"
			}
		}
	}
	if observation.InvocationID == "" {
		observation.InvocationID = attempt.Process.InvocationID
	}
	if observation.GuestBootID == "" {
		observation.GuestBootID, observation.GuestVersion, observation.GuestProtocol = attempt.Process.GuestBootID, attempt.Process.GuestVersion, attempt.Process.GuestProtocol
	}
	attempt.Process = observation
	// Memory is sampled telemetry, not a lifecycle transition. Persisting each
	// sample invalidates concurrent inventory probes of an otherwise stable boot.
	before.Process.MemoryCurrentBytes = attempt.Process.MemoryCurrentBytes
	if !reflect.DeepEqual(before, attempt) {
		attempt.UpdatedAt = time.Now().UTC()
		if err := r.saveLaunch(ctx, attempt, false); err != nil {
			return LaunchAttempt{}, err
		}
	}
	return attempt, nil
}

// Each probe reloads the retained intent under the launch lock. Waiting holds
// no resource locks, so a stop can win and an observer cannot restore old desire.
func (r *Registry) waitLaunch(ctx context.Context, attempt LaunchAttempt, target string) (LaunchAttempt, error) {
	for {
		r.launchMu.Lock()
		readContext := ctx
		cancel := func() {}
		expired := ctx.Err()
		if expired != nil {
			readContext, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		}
		current, err := r.launchAttempt(readContext, attempt.ID)
		if expired != nil {
			if err == nil {
				if launchTerminal(current.Stage) {
					attempt = current
				} else {
					attempt, err = r.launchFailure(readContext, current, "operation-interrupted", expired)
				}
			} else {
				err = errors.Join(expired, err)
			}
			cancel()
			r.launchMu.Unlock()
			return attempt, err
		}
		if err == nil {
			attempt, err = r.observeLaunch(ctx, current)
		}
		cancel()
		r.launchMu.Unlock()
		if err == nil && target == "control" && attempt.Mode == portableRestoreMode && attempt.Process.ControlReady && attempt.Desired == "running" && (attempt.Stage == "starting" || attempt.Stage == "running") {
			return attempt, nil
		}
		if err == nil && target == "running" && attempt.Stage == "starting" && attempt.Plan.Spec.GuestIdentity == 1 && attempt.Process.ControlReady {
			if activationErr := r.activateGuestBoot(ctx, attempt); activationErr != nil {
				return attempt, activationErr
			}
			continue
		}
		if err == nil && (attempt.Stage == target || launchTerminal(attempt.Stage)) {
			return attempt, nil
		}
		if err != nil && !errors.Is(err, ErrLaunchUnavailable) {
			return attempt, err
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (r *Registry) launchAttempt(ctx context.Context, id string) (LaunchAttempt, error) {
	attempt, err := scanLaunch(r.db.QueryRowContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts WHERE id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return LaunchAttempt{}, ErrLaunchConflict
	}
	return attempt, err
}

func (r *Registry) StopBootstrapCanary(ctx context.Context, id string, force bool, actor uint32) (LaunchAttempt, error) {
	return r.stopMachine(ctx, id, force, actor, canaryMode)
}

func (r *Registry) stopMachine(ctx context.Context, id string, force bool, actor uint32, mode string) (LaunchAttempt, error) {
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	attempt, err := r.scheduleMachineStop(ctx, id, force, actor, mode, false)
	if err != nil || attempt.ID == "" || launchTerminal(attempt.Stage) {
		return attempt, err
	}
	return r.waitLaunch(ctx, attempt, "stopped")
}

// scheduleMachineStop stops the machine's one live attempt of mode. With
// release, a machine stop also takes a portable-restore builder that no
// operation owns, and a graceful stop the guest does not answer falls back to
// stopping the unit. Refusals say which attempt and why.
func (r *Registry) scheduleMachineStop(ctx context.Context, id string, force bool, actor uint32, mode string, release bool) (LaunchAttempt, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if err := r.suspensionBusy(ctx, id, ""); err != nil {
		return LaunchAttempt{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	if _, err := r.Machine(ctx, id); err != nil {
		return LaunchAttempt{}, err
	}
	attempts, err := r.activeLaunchesForMachine(ctx, id)
	if err != nil {
		return LaunchAttempt{}, err
	}
	for _, attempt := range attempts {
		if attempt.MachineID != id || launchTerminal(attempt.Stage) {
			continue
		}
		if attempt.Mode != mode && (!release || attempt.Mode != portableRestoreMode) {
			return LaunchAttempt{}, fmt.Errorf("%w: launch attempt %s is a %s launch at stage %s, not a %s launch", ErrLaunchConflict, attempt.ID, attempt.Mode, attempt.Stage, mode)
		}
		if attempt.Stage == "planned" || attempt.Stage == "prepared" {
			observation, err := r.launcher.Observe(ctx, attempt)
			if err != nil || !observation.Inactive {
				cause := fmt.Errorf("%w: %s launch attempt %s has an active unit", ErrLaunchConflict, attempt.Stage, attempt.ID)
				if err != nil {
					cause = fmt.Errorf("%w: cannot observe the unit of %s launch attempt %s: %w", ErrLaunchConflict, attempt.Stage, attempt.ID, err)
				}
				return r.launchFailure(ctx, attempt, "prestart-unit-unexpected", cause)
			}
			attempt.Desired, attempt.Stage, attempt.ErrorCode, attempt.StopActorUID, attempt.UpdatedAt = "stopped", "stopped", "", actor, time.Now().UTC()
			return attempt, r.saveLaunch(ctx, attempt, false)
		}
		attempt.Desired, attempt.Stage, attempt.ForcedStop, attempt.StopActorUID, attempt.UpdatedAt = "stopped", "stopping", attempt.ForcedStop || force, actor, time.Now().UTC()
		if err := r.saveLaunch(ctx, attempt, false); err != nil {
			return LaunchAttempt{}, err
		}
		if err := r.launcher.Stop(ctx, attempt, attempt.ForcedStop); err != nil {
			if !release || attempt.ForcedStop || ctx.Err() != nil {
				return r.launchFailure(ctx, attempt, "stop-uncertain", fmt.Errorf("stop launch attempt %s: %w", attempt.ID, err))
			}
			// The guest did not answer a graceful stop: stop its unit instead.
			attempt.ForcedStop = true
			if err := r.saveLaunch(ctx, attempt, false); err != nil {
				return LaunchAttempt{}, err
			}
			if unitErr := r.launcher.Stop(ctx, attempt, true); unitErr != nil {
				return r.launchFailure(ctx, attempt, "stop-uncertain", fmt.Errorf("stop launch attempt %s: graceful: %w; unit: %w", attempt.ID, err, unitErr))
			}
		}
		return attempt, nil
	}
	if mode == machineMode {
		return LaunchAttempt{}, nil
	}
	return LaunchAttempt{}, fmt.Errorf("%w: machine %s has no live %s launch", ErrLaunchConflict, id, mode)
}

// ReconcileLaunches observes only. It never starts a VMM, sends a command to
// stop one, changes disk contents, or guesses that an unreachable guest exited.
func (r *Registry) ReconcileLaunches(ctx context.Context) error {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	attempts, err := r.unfinishedLaunches(ctx)
	if err != nil {
		return err
	}
	var result error
	for _, attempt := range attempts {
		if attempt.Stage == "preparing" {
			if attempt.Desired == "stopped" && r.preparations[attempt.ID] == nil {
				attempt.Stage, attempt.ErrorCode, attempt.UpdatedAt = "stopped", "", time.Now().UTC()
				if err := r.saveLaunch(ctx, attempt, false); err != nil {
					result = errors.Join(result, err)
				}
			}
			continue
		}
		if launchTerminal(attempt.Stage) || attempt.Stage == "planned" || attempt.Stage == "prepared" {
			continue
		}

		// The suspension owner controls pause, load and execution publication.
		// Generic running probes must not rewrite a deliberately paused generation
		// or overwrite its newly bound process while a restore is progressing.
		var held bool
		if err := r.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM machine_suspension_allocations WHERE machine_id=? AND state='held')", attempt.MachineID).Scan(&held); err != nil {
			result = errors.Join(result, err)
			continue
		}
		if held {
			continue
		}
		_, err := r.observeLaunch(ctx, attempt)
		if err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

// publishRetiredLaunch owns the lifecycle acknowledgement of a checked native
// retirement. Failure leaves destruction exclusion held for an exact retry.
func (r *Registry) publishRetiredLaunch(ctx context.Context, id string, proof ProcessRetirementProof, actor uint32, force bool) error {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	attempt, err := r.launchAttempt(ctx, id)
	if err != nil {
		return err
	}
	if validateProcessRetirementProof(proof) != nil || proof.AttemptID != id || proof.MachineID != attempt.MachineID || proof.AttemptHostBootID != attempt.HostBootID || proof.UnitName != launchUnitName(attempt) {
		return ErrMachineDestruction
	}
	if launchTerminal(attempt.Stage) {
		return nil
	}
	attempt.Desired, attempt.Stage, attempt.ErrorCode = "stopped", "stopped", ""
	attempt.StopActorUID, attempt.ForcedStop, attempt.UpdatedAt = actor, attempt.ForcedStop || force, time.Now().UTC()
	attempt.Process.Inactive, attempt.Process.PID, attempt.Process.MemoryCurrentBytes = true, 0, nil
	attempt.Process.Reason = "process-retired"
	return r.saveLaunch(ctx, attempt, false)
}
