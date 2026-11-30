package machined

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimevmm"
)

const BaseBuilderPurpose = "base-builder"

var (
	ErrInvalidDefinition   = errors.New("invalid machine definition")
	ErrDefinitionConflict  = errors.New("machine definition conflicts with an existing reservation")
	ErrDefinitionArtifacts = errors.New("machine definition requires compatible retained artifacts")
	ErrMachineNotFound     = errors.New("runtime machine not found")
	machineNamePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// MachineSpec pins compatible artifacts and optional captured-base provenance. A definition is an intent,
// not storage allocation, a running guest or a completed source conversion.
// Source conversions will attach their independently checked disk generations.
type MachineSpec struct {
	// GuestIdentity opts new verification clones into private boot activation.
	GuestIdentity uint32 `json:"guest_identity,omitempty" yaml:"guest_identity,omitempty"`
	// GenerationID retains the immutable source selected by typed cloning.
	// Empty retains bootstrap provenance and the original receipt encoding.
	GenerationID string `json:"generation_id,omitempty" yaml:"generation_id,omitempty"`
	Purpose      string `json:"purpose,omitempty" yaml:"purpose,omitempty"`
	Name         string `json:"name" yaml:"name"`
	CPUs         uint32 `json:"cpus" yaml:"cpus"`
	MemoryMiB    uint32 `json:"memory_mib" yaml:"memory_mib"`
	DiskGiB      uint32 `json:"disk_gib" yaml:"disk_gib"`
	ImageSHA256  string `json:"image_sha256" yaml:"image_sha256"`
	KernelSHA256 string `json:"kernel_sha256" yaml:"kernel_sha256"`
	VMMSHA256    string `json:"vmm_sha256" yaml:"vmm_sha256"`
}

type DefineMachineRequest struct {
	RequestID string      `json:"request_id" yaml:"request_id"`
	Spec      MachineSpec `json:"spec" yaml:"spec"`
}

type Machine struct {
	ID             string      `json:"id" yaml:"id"`
	RequestID      string      `json:"request_id" yaml:"request_id"`
	OwnerUID       uint32      `json:"owner_uid" yaml:"owner_uid"`
	CreatedAt      time.Time   `json:"created_at" yaml:"created_at"`
	State          string      `json:"state" yaml:"state"`
	Spec           MachineSpec `json:"spec" yaml:"spec"`
	Architecture   string      `json:"architecture" yaml:"architecture"`
	GuestUser      string      `json:"guest_user" yaml:"guest_user"`
	GuestProtocol  int         `json:"guest_protocol" yaml:"guest_protocol"`
	RuntimeVersion string      `json:"runtime_version" yaml:"runtime_version"`
	KernelRelease  string      `json:"kernel_release" yaml:"kernel_release"`
	VSockCID       uint32      `json:"vsock_cid" yaml:"vsock_cid"`
	MAC            string      `json:"mac" yaml:"mac"`
}

type MachineReceipt struct {
	Machine        Machine `json:"machine" yaml:"machine"`
	AlreadyPresent bool    `json:"already_present" yaml:"already_present"`
}

func validateDefinition(request DefineMachineRequest) error {
	spec := request.Spec
	if spec.Purpose != "" || spec.GenerationID != "" || spec.GuestIdentity != 0 {
		return fmt.Errorf("%w: use a dedicated builder definition to assign its purpose", ErrInvalidDefinition)
	}
	if !importIDPattern.MatchString(request.RequestID) || !machineNamePattern.MatchString(spec.Name) {
		return fmt.Errorf("%w: use a 32-character lowercase hexadecimal request ID and a valid machine name", ErrInvalidDefinition)
	}
	if spec.CPUs == 0 || spec.CPUs > 32 || spec.MemoryMiB < 128 || spec.MemoryMiB > 1<<20 || spec.DiskGiB < 8 || spec.DiskGiB > 65536 {
		return fmt.Errorf("%w: bootstrap definitions require 1–32 CPUs, 128–1048576 MiB RAM and 8–65536 GiB disk", ErrInvalidDefinition)
	}
	for _, sha := range []string{spec.ImageSHA256, spec.KernelSHA256, spec.VMMSHA256} {
		if !artifactDigestPattern.MatchString(sha) {
			return fmt.Errorf("%w: select all three artifacts by manifest SHA-256", ErrInvalidDefinition)
		}
	}
	return nil
}

// DefineMachine atomically pins inputs and reserves the name and guest identity.
// The caller's Unix peer identity scopes retries. A changed request can never
// reuse a successful request ID, even after service death or a catalog update.
func (r *Registry) DefineMachine(ctx context.Context, request DefineMachineRequest, actor uint32) (MachineReceipt, error) {
	if err := validateDefinition(request); err != nil {
		return MachineReceipt{}, err
	}
	return r.defineMachine(ctx, request, actor)
}

// DefineBaseBuilder reserves a fresh builder. The purpose is part of immutable
// intent, so a retry cannot promote an ordinary machine or demote a builder.
// It does not certify provisioning inputs, sealing or a published generation.
func (r *Registry) DefineBaseBuilder(ctx context.Context, request DefineMachineRequest, actor uint32) (MachineReceipt, error) {
	if err := validateDefinition(request); err != nil {
		return MachineReceipt{}, err
	}
	request.Spec.Purpose = BaseBuilderPurpose
	return r.defineMachine(ctx, request, actor)
}

func (r *Registry) defineMachine(ctx context.Context, request DefineMachineRequest, actor uint32) (MachineReceipt, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return MachineReceipt{}, err
	}
	defer func() { _ = tx.Rollback() }()
	receipt, err := r.defineMachineTx(ctx, tx, request, actor)
	if err != nil {
		return receipt, err
	}
	return receipt, tx.Commit()
}
func (r *Registry) defineMachineTx(ctx context.Context, tx *sql.Tx, request DefineMachineRequest, actor uint32) (MachineReceipt, error) {
	payload, err := json.Marshal(request.Spec)
	if err != nil {
		return MachineReceipt{}, err
	}
	previous, err := scanMachine(tx.QueryRowContext(ctx, "SELECT id,spec,record,generation_id FROM machines WHERE owner_uid=? AND request_id=?", actor, request.RequestID))
	if err == nil {
		if previous.Spec != request.Spec {
			return MachineReceipt{}, ErrDefinitionConflict
		}
		return MachineReceipt{Machine: previous, AlreadyPresent: true}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return MachineReceipt{}, err
	}
	machine, err := r.selectMachineInputs(ctx, tx, request.Spec)
	if err != nil {
		return MachineReceipt{}, err
	}
	var cid uint64
	if err := tx.QueryRowContext(ctx, "SELECT next_vsock_cid FROM machine_identity_allocator WHERE singleton=1").Scan(&cid); err != nil {
		return MachineReceipt{}, err
	}
	if cid > 0xfffffffe {
		return MachineReceipt{}, fmt.Errorf("%w: guest CID range is exhausted", ErrDefinitionConflict)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return MachineReceipt{}, err
	}
	machine.ID, machine.RequestID, machine.OwnerUID = hex.EncodeToString(id), request.RequestID, actor
	machine.VSockCID = uint32(cid)
	machine.MAC = fmt.Sprintf("02:fc:%02x:%02x:%02x:%02x", cid>>24, (cid>>16)&0xff, (cid>>8)&0xff, cid&0xff)
	machine.State, machine.Spec, machine.CreatedAt = "defined", request.Spec, time.Now().UTC()
	record, err := json.Marshal(machine)
	if err != nil {
		return MachineReceipt{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO machines
(id,name,owner_uid,request_id,spec,record,vsock_cid,mac,image_digest,kernel_digest,vmm_digest,generation_id)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, machine.ID, machine.Spec.Name, actor, request.RequestID, payload, record, cid, machine.MAC,
		request.Spec.ImageSHA256, request.Spec.KernelSHA256, request.Spec.VMMSHA256, nullableGeneration(request.Spec.GenerationID))
	if err != nil {
		return MachineReceipt{}, err
	}
	if err := claimMachineName(ctx, tx, machine); err != nil {
		return MachineReceipt{}, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE machine_identity_allocator SET next_vsock_cid=? WHERE singleton=1", cid+1); err != nil {
		return MachineReceipt{}, err
	}
	return MachineReceipt{Machine: machine}, nil
}

// Read only the retained manifests here. Launch must verify the actual bytes
// again before using them. A durable artifact receipt is not a boot receipt.
func (r *Registry) selectMachineInputs(ctx context.Context, tx *sql.Tx, spec MachineSpec) (Machine, error) {
	var selected Machine
	var minimumVMMVersion string
	for _, input := range []struct {
		kind runtimeimage.Kind
		sha  string
	}{
		{runtimeimage.ImageKind, spec.ImageSHA256}, {runtimeimage.KernelKind, spec.KernelSHA256}, {runtimeimage.VMMKind, spec.VMMSHA256},
	} {
		var payload []byte
		if err := tx.QueryRowContext(ctx, "SELECT description FROM artifacts WHERE kind=? AND digest=?", input.kind, input.sha).Scan(&payload); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return Machine{}, fmt.Errorf("%w: %s is not imported", ErrDefinitionArtifacts, input.kind)
			}
			return Machine{}, err
		}
		var description runtimeimage.Description
		if err := json.Unmarshal(payload, &description); err != nil {
			return Machine{}, err
		}
		object, err := artifactObject(description)
		if err != nil {
			return Machine{}, err
		}
		if description.Kind != input.kind || description.ManifestSHA256 != input.sha {
			return Machine{}, ErrDefinitionArtifacts
		}
		bundle, err := runtimeimage.ReadBundle(filepath.Join(r.directory, "artifacts", object), input.kind)
		if err != nil {
			return Machine{}, fmt.Errorf("%w: retained %s manifest cannot be checked", ErrDefinitionArtifacts, input.kind) //nolint:gocritic // debt(cause): drops the ReadBundle error of the retained manifest
		}
		description = bundle.Description()
		if description.ManifestSHA256 != input.sha || description.Architecture != runtime.GOARCH {
			return Machine{}, fmt.Errorf("%w: %s identity or native architecture differs", ErrDefinitionArtifacts, input.kind)
		}
		selected.Architecture = description.Architecture
		switch input.kind {
		case runtimeimage.ImageKind:
			selected.GuestUser, selected.GuestProtocol = description.GuestUser, bundle.BootRequirements().GuestProtocol
		case runtimeimage.KernelKind:
			selected.KernelRelease = description.KernelRelease
			minimumVMMVersion = bundle.BootRequirements().MinimumVMMVersion
		case runtimeimage.VMMKind:
			release, err := runtimevmm.ApprovedManifest(input.sha)
			if err != nil || !versionAtLeast(release.Version, minimumVMMVersion) {
				return Machine{}, fmt.Errorf("%w: VMM does not satisfy the kernel's minimum version", ErrDefinitionArtifacts)
			}
			selected.RuntimeVersion = release.Version
		}
	}
	if selected.GuestProtocol != guestcontrol.ProtocolVersion {
		return Machine{}, fmt.Errorf("%w: unsupported guest control protocol", ErrDefinitionArtifacts)
	}
	return selected, nil
}

func versionAtLeast(actual, minimum string) bool {
	parse := func(value string) ([3]uint64, bool) {
		var version [3]uint64
		parts := strings.Split(value, ".")
		if len(parts) != len(version) {
			return version, false
		}
		for i, part := range parts {
			number, err := strconv.ParseUint(part, 10, 64)
			if err != nil {
				return version, false
			}
			version[i] = number
		}
		return version, true
	}
	a, ok := parse(actual)
	if !ok {
		return false
	}
	b, ok := parse(minimum)
	if !ok {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return true
}

func (r *Registry) Machines(ctx context.Context) ([]Machine, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT id,spec,record,generation_id FROM machines ORDER BY name,id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []Machine{}
	for rows.Next() {
		machine, err := scanMachine(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, machine)
	}
	return result, rows.Err()
}

func (r *Registry) Machine(ctx context.Context, id string) (Machine, error) {
	if !importIDPattern.MatchString(id) {
		return Machine{}, ErrMachineNotFound
	}
	machine, err := scanMachine(r.db.QueryRowContext(ctx, "SELECT id,spec,record,generation_id FROM machines WHERE id=?", id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Machine{}, ErrMachineNotFound
		}
		return Machine{}, err
	}
	return machine, nil
}

func scanMachine(row interface{ Scan(...any) error }) (Machine, error) {
	var id string
	var generation sql.NullString
	var spec, record []byte
	if err := row.Scan(&id, &spec, &record, &generation); err != nil {
		return Machine{}, err
	}
	var machine Machine
	var retained MachineSpec
	// A future disk layout must never become a root-only machine through an
	// older reader. Check both retained representations before any lifecycle use.
	decoder := json.NewDecoder(bytes.NewReader(record))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&machine) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return Machine{}, ErrDefinitionConflict
	}
	decoder = json.NewDecoder(bytes.NewReader(spec))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&retained) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return Machine{}, ErrDefinitionConflict
	}
	if (retained.Purpose == PortableRestorePurpose || retained.Purpose == GenerationClonePurpose) && retained.GuestIdentity != 1 || retained.GuestIdentity > 1 || retained.GuestIdentity == 1 && retained.Purpose != BaseVerificationPurpose && retained.Purpose != PortableRestorePurpose && retained.Purpose != GenerationClonePurpose || machine.ID != id || machine.Spec != retained || retained.GenerationID != generation.String || retained.GenerationID != "" && (!importIDPattern.MatchString(retained.GenerationID) || retained.Purpose != BaseVerificationPurpose) || retained.GenerationID == "" && retained.Purpose == BaseVerificationPurpose || retained.Purpose != "" && retained.Purpose != BaseBuilderPurpose && retained.Purpose != BaseVerificationPurpose && retained.Purpose != PortableRestorePurpose && retained.Purpose != GenerationClonePurpose {
		return Machine{}, ErrDefinitionConflict
	}
	return machine, nil
}
