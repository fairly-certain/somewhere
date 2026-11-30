package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

// This fixture starts after the archive/catalog owners' admission boundary.
// It supplies retained input metadata, not archive bytes or identity receipts.
// These tests prove atomic definition, reservations and writer exclusion only.
func admittedRestoreMetadata(t *testing.T, r *Registry, machine Machine, actor uint32) PortableImport {
	t.Helper()
	now := time.Now().UTC()
	manifest := runtimebackup.Manifest{Schema: 1, ID: strings.Repeat("1", 32), CapturedAt: now, Machine: runtimebackup.Machine{SourceID: strings.Repeat("2", 32), Name: "recovery-source", Architecture: machine.Architecture, CPUs: 3, MemoryMiB: 3072, GuestUser: machine.GuestUser, GuestProtocol: machine.GuestProtocol, KernelRelease: machine.KernelRelease}, Volumes: []runtimebackup.Volume{{ID: strings.Repeat("3", 32), Role: "root", SourceGUID: "123", Bytes: 8 << 30}}}
	receipt := runtimebackup.Receipt{Manifest: manifest, ArchiveSHA256: strings.Repeat("4", 64), ArchiveBytes: 1 << 20}
	for i, kind := range []string{"image", "kernel", "vmm"} {
		sha := []string{machine.Spec.ImageSHA256, machine.Spec.KernelSHA256, machine.Spec.VMMSHA256}[i]
		receipt.Manifest.Artifacts = append(receipt.Manifest.Artifacts, runtimebackup.Artifact{Kind: kind, ManifestSHA256: sha, Bytes: 8192})
		receipt.Members = append(receipt.Members, runtimebackup.Member{Name: "artifacts/" + kind + ".tar", Bytes: 8192, SHA256: strings.Repeat("5", 64)})
	}
	receipt.Members = append(receipt.Members, runtimebackup.Member{Name: "volumes/" + manifest.Volumes[0].ID + ".raw", Bytes: 8 << 30, SHA256: strings.Repeat("6", 64)})
	item := PortableImport{ID: strings.Repeat("7", 32), RequestID: strings.Repeat("8", 32), ActorUID: actor, Stage: "ready", Archive: receipt, CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "INSERT INTO portable_imports(id,actor_uid,request_id,stage,record) VALUES(?,?,?,'ready',?)", item.ID, item.ActorUID, item.RequestID, raw); err != nil {
		t.Fatal(err)
	}
	r.exportFiles = &exportStorageDouble{space: 2 << 40}
	return item
}
func TestPortableRestoreDefinitionAtomicallyRetainsOwnerAndFencesOrdinaryWriters(t *testing.T) {
	t.Parallel()
	r, existing, _, _, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	source := admittedRestoreMetadata(t, r, existing, 123)
	request := PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("9", 32), Name: "restored-independent"}
	item, err := r.reservePortableRestore(t.Context(), request, source.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.directory, "portable-restores")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reservation created files", err)
	}
	if replay, err := r.reservePortableRestore(t.Context(), request, source.ActorUID); err != nil || !reflect.DeepEqual(replay, item) {
		t.Fatal("intent replay changed", err)
	}
	changed := request
	changed.Name = "different-name"
	if _, err := r.reservePortableRestore(t.Context(), changed, source.ActorUID); err == nil {
		t.Fatal("changed request accepted")
	}
	ordinary := existing.Spec
	ordinary.Name = item.Name
	if _, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("a", 32), Spec: ordinary}, 123); !errors.Is(err, ErrDefinitionConflict) {
		t.Fatal("ordinary definition stole reserved name", err)
	}
	item.Stage = "defining"
	if err := r.savePortableRestore(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_restore_definition BEFORE UPDATE ON portable_restores WHEN NEW.stage='preparing' BEGIN SELECT RAISE(ABORT,'definition acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.definePortableMachine(t.Context(), item); err == nil {
		t.Fatal("acknowledged failed atomic definition")
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machines WHERE name=?", item.Name).Scan(&count); err != nil || count != 0 {
		t.Fatal("unfenced machine escaped transaction", count, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_restore_definition"); err != nil {
		t.Fatal(err)
	}
	defined, err := r.definePortableMachine(t.Context(), item)
	if err != nil {
		t.Fatal(err)
	}
	m := defined.Machine
	if m == nil || m.ID == source.Archive.Manifest.Machine.SourceID || m.Spec.Purpose != PortableRestorePurpose || m.Spec.GuestIdentity != 1 || m.Spec.GenerationID != "" || m.Spec.CPUs != 3 || m.Spec.MemoryMiB != 3072 || m.Spec.DiskGiB != 8 {
		t.Fatal("definition changed resources, provenance or source identity", m)
	}
	r.launcher = &launchHostDouble{}
	for _, operation := range []struct {
		name string
		run  func() error
	}{
		{"cold-start", func() error { _, err := r.StartMachine(t.Context(), m.ID, strings.Repeat("b", 32), 123); return err }},
		{"canary-start", func() error {
			_, err := r.StartBootstrapCanary(t.Context(), m.ID, strings.Repeat("c", 32), 123, false)
			return err
		}},
		{"networked-canary", func() error {
			_, err := r.StartBootstrapCanary(t.Context(), m.ID, strings.Repeat("d", 32), 123, true)
			return err
		}},
		{"commands", func() error { _, _, err := r.reserveGuestControl(t.Context(), m.ID, false); return err }},
		{"credentials", func() error { _, _, err := r.reserveGuestControl(t.Context(), m.ID, true); return err }},
		{"checkpoint", func() error { _, err := r.CheckpointRoot(t.Context(), m.ID, strings.Repeat("e", 32), 123); return err }},
	} {
		if err := operation.run(); !errors.Is(err, ErrPortableRestore) {
			t.Fatal("pending restore did not own writer exclusion", operation.name, err)
		}
	}
	if _, err := r.Machine(t.Context(), m.ID); err != nil {
		t.Fatal("destination disappeared", err)
	}
	if _, err := r.portableRestore(t.Context(), item.ID, 124); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("foreign actor read restore", err)
	}
	// A missing owner must never turn a protected purpose into an ordinary VM.
	if _, err := r.db.ExecContext(t.Context(), "UPDATE machine_names SET restore_id=NULL WHERE machine_id=?", m.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM portable_restores WHERE id=?", item.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), m.ID, strings.Repeat("f", 32), 123); !errors.Is(err, ErrPortableRestore) {
		t.Fatal("orphan destination became bootable", err)
	}
}
func TestPortableRestoreAdmissionRespectsCapacityAndExplicitStorageShape(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	source := admittedRestoreMetadata(t, r, machine, 123)
	budget, err := restoreHostBudget(source.Archive)
	if err != nil {
		t.Fatal(err)
	}
	space := r.exportFiles.(*exportStorageDouble)
	space.space = 64<<30 + uint64(budget) - 1
	request := PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("9", 32), Name: "capacity-control"}
	if _, err := r.reservePortableRestore(t.Context(), request, 123); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatal("admitted insufficient capacity", err)
	}
	space.space++
	first, err := r.reservePortableRestore(t.Context(), request, 123)
	if err != nil {
		t.Fatal("exact capacity control refused", err)
	}
	stage, err := r.openPortableRestoreStage(first, true)
	if err != nil {
		t.Fatal(err)
	}
	markerFile := filepath.Join(stage.Name(), ".owner.json")
	marker, err := os.ReadFile(markerFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerFile, marker[:9], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(markerFile)
	if err != nil {
		t.Fatal(err)
	}
	allocated := info.Sys().(*syscall.Stat_t).Blocks * 512
	if allocated < 1 {
		t.Fatal("metadata fault did not allocate bytes")
	}
	space.space = 64<<30 + uint64(budget-allocated)
	if err := r.requireArchiveSpace(t.Context(), 0, "", "", first.ID); err != nil {
		t.Fatal("partial metadata blocked its own storage reservation", err)
	}
	stage, err = r.openPortableRestoreStage(first, true)
	if err != nil {
		t.Fatal("partial metadata could not resume", err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	complete, err := os.ReadFile(markerFile)
	if err != nil || !reflect.DeepEqual(complete, marker) {
		t.Fatal("metadata resume changed owner", err)
	}
	next := request
	next.RequestID = strings.Repeat("a", 32)
	next.Name = "capacity-other"
	if _, err := r.reservePortableRestore(t.Context(), next, 123); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatal("ignored pending restore reservation", err)
	}
	if _, err := r.ReservePortableImport(t.Context(), strings.Repeat("b", 32), source.Archive, 123); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatal("upload ignored pending restore", err)
	}
	space.space = 2 << 40
	source.Archive.Manifest.Volumes = append(source.Archive.Manifest.Volumes, runtimebackup.Volume{ID: strings.Repeat("b", 32), Role: "data", SourceGUID: "456", Bytes: 512})
	source.Archive.Members = append(source.Archive.Members, runtimebackup.Member{Name: "volumes/" + strings.Repeat("b", 32) + ".raw", Bytes: 512, SHA256: strings.Repeat("c", 64)})
	if source.Archive.Validate() != nil {
		t.Fatal("data-volume negative control is not a valid format shape")
	}
	if _, err := restoreHostBudget(source.Archive); !errors.Is(err, ErrPortableRestore) {
		t.Fatal("silently omitted a data volume", err)
	}
	if got, err := r.portableRestore(t.Context(), first.ID, 123); err != nil || got.Machine != nil || got.Stage != "extracting" {
		t.Fatal("review/reservation performed effects", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.reservePortableRestore(cancelled, next, 123); err == nil {
		t.Fatal("cancelled request admitted")
	}
}

// Capacity inspection can block while another ordinary definition commits.
// The capacity source controls timing only; the ordinary owner writes real SQL.
type portableClaimSpace struct {
	exportStorage
	before func()
}

func (s portableClaimSpace) AvailableBytes(ctx context.Context) (uint64, error) {
	s.before()
	return s.exportStorage.AvailableBytes(ctx)
}
func TestPortableRestoreNameClaimIsAtomicWithOrdinaryDefinition(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	source := admittedRestoreMetadata(t, r, machine, 123)
	request := PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("9", 32), Name: "racing-name"}
	capacity := r.exportFiles
	r.exportFiles = portableClaimSpace{exportStorage: capacity, before: func() {
		spec := machine.Spec
		spec.Name = request.Name
		if _, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("e", 32), Spec: spec}, 124); err != nil {
			t.Fatal("ordinary definition control failed", err)
		}
	}}
	if _, err := r.reservePortableRestore(t.Context(), request, 123); !errors.Is(err, ErrDefinitionConflict) {
		t.Fatal("name claim accepted an ordinary machine created during capacity inspection", err)
	}
	if items, err := r.PortableRestores(t.Context(), 123); err != nil || len(items) != 0 {
		t.Fatal("conflicting reservation escaped", items, err)
	}
	if _, err := os.Stat(filepath.Join(r.directory, "portable-restores")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("conflict created restoration effects", err)
	}
}

func TestPortableRestoreNameConflictIsActionableThroughUnixWithoutPrivateDetails(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	actor := uint32(os.Geteuid())
	source := admittedRestoreMetadata(t, r, machine, actor)
	client := registryTestClient(t, r)
	if _, err := client.ReviewPortableRestore(t.Context(), source.ID); err != nil {
		t.Fatal("valid import did not reach the name reservation boundary", err)
	}
	_, err := client.RestorePortableBackup(t.Context(), PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("9", 32), Name: machine.Spec.Name})
	want := "host runtime machine-definition-conflict: " + ErrDefinitionConflict.Error()
	if err == nil || err.Error() != want {
		t.Fatal("name conflict was hidden or included private implementation details", err)
	}
	if items, err := r.PortableRestores(t.Context(), actor); err != nil || len(items) != 0 {
		t.Fatal("rejected conflict created restoration intent", items, err)
	}
}
