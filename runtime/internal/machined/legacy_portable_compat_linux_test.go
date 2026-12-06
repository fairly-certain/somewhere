package machined

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestLegacyPortableExportGenerationRetirementCompat(t *testing.T) {
	t.Parallel()
	r, _, g, _ := retirementFixture(t)
	exportID := strings.Repeat("e", 32)
	readerID := strings.Repeat("r", 32)
	if _, err := r.db.ExecContext(t.Context(),
		`INSERT INTO portable_exports(id,disk_generation_id,machine_id,root_id,actor_uid,request_id,stage,record)
		 VALUES(?,?,?,?,123,?,'cleanup','{}')`,
		exportID, g.ID, g.Machine.ID, g.Layout.Storage.Volumes[0].ID, strings.Repeat("1", 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(),
		`INSERT INTO portable_export_volumes(export_id,generation_id,position,reader_id,checkpoint_id,cleaned)
		 VALUES(?,?,0,?,?,0)`,
		exportID, g.ID, readerID, g.Snapshots[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := r.generationRetirementReferences(t.Context(), g.ID); !errors.Is(err, ErrGenerationRetirement) {
		t.Fatalf("non-ready export allowed retirement: %v", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_exports SET stage='ready' WHERE id=?", exportID); err != nil {
		t.Fatal(err)
	}
	if err := r.generationRetirementReferences(t.Context(), g.ID); !errors.Is(err, ErrGenerationRetirement) {
		t.Fatalf("uncleaned export volume allowed retirement: %v", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_export_volumes SET cleaned=1 WHERE export_id=?", exportID); err != nil {
		t.Fatal(err)
	}
	if err := r.generationRetirementReferences(t.Context(), g.ID); err != nil {
		t.Fatalf("ready cleaned legacy export blocked retirement: %v", err)
	}
}

func TestLegacyPortableWorkBlocksDestructionAndStorageCleanup(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"portable_exports", "portable_restores"} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			r, _, g, _ := retirementFixture(t)
			m := g.Machine
			switch table {
			case "portable_exports":
				if _, err := r.db.ExecContext(t.Context(),
					`INSERT INTO portable_exports(id,disk_generation_id,machine_id,root_id,actor_uid,request_id,stage,record)
					 VALUES(?,?,?,?,123,?,'copying','{}')`,
					strings.Repeat("e", 32), g.ID, m.ID, g.Layout.Storage.Volumes[0].ID, strings.Repeat("2", 32)); err != nil {
					t.Fatal(err)
				}
			case "portable_restores":
				importID := strings.Repeat("a", 32)
				if _, err := r.db.ExecContext(t.Context(),
					`INSERT INTO portable_imports(id,actor_uid,request_id,stage,record) VALUES(?,123,?,'ready','{}')`,
					importID, strings.Repeat("3", 32)); err != nil {
					t.Fatal(err)
				}
				if _, err := r.db.ExecContext(t.Context(),
					`INSERT INTO portable_restores(id,import_id,actor_uid,request_id,name,machine_id,stage,record)
					 VALUES(?,?,123,?,?,?,'copying','{}')`,
					strings.Repeat("f", 32), importID, strings.Repeat("4", 32), m.Spec.Name, m.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := r.ReserveMachineDestruction(t.Context(), m.ID, strings.Repeat("9", 32), 123); !errors.Is(err, ErrMachineDestruction) {
				t.Fatalf("unfinished %s allowed destruction reservation: %v", table, err)
			}
			if err := r.storageCleanupRetention(t.Context(), StorageCleanupPlan{Machine: m}); !errors.Is(err, ErrMachineDestruction) {
				t.Fatalf("unfinished %s allowed storage cleanup: %v", table, err)
			}
		})
	}
}

func TestObserveMachinesExposesPreviouslyAdmittedPortableRestore(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	root, err := r.rootDisk(t.Context(), machine.ID)
	if err != nil || root == nil {
		t.Fatal(root, err)
	}
	machine.Spec.Purpose = PortableRestorePurpose
	machine.Spec.GuestIdentity = 1
	specRaw, err := json.Marshal(machine.Spec)
	if err != nil {
		t.Fatal(err)
	}
	machineRaw, err := json.Marshal(machine)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE machines SET spec=?,record=? WHERE id=?", specRaw, machineRaw, machine.ID); err != nil {
		t.Fatal(err)
	}
	importID := strings.Repeat("a", 32)
	restoreID := strings.Repeat("b", 32)
	identity := GuestInstanceIdentity{
		Binding:        GuestInstanceBinding{MachineID: machine.ID, RootID: root.ID, RootGUID: root.GUID, Name: machine.Spec.Name},
		GuestMachineID: strings.Repeat("c", 32),
		PublicKeys:     map[string]string{"ed25519": strings.Repeat("d", 64)},
	}
	restoreRecord, err := json.Marshal(map[string]any{
		"stage":    "ready",
		"name":     machine.Spec.Name,
		"machine":  machine,
		"root":     root,
		"identity": identity,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(),
		`INSERT INTO portable_imports(id,actor_uid,request_id,stage,record) VALUES(?,123,?,'ready','{}')`,
		importID, strings.Repeat("1", 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(),
		`INSERT INTO portable_restores(id,import_id,actor_uid,request_id,name,machine_id,stage,record)
		 VALUES(?,?,123,?,?,?,'ready',?)`,
		restoreID, importID, strings.Repeat("2", 32), machine.Spec.Name, machine.ID, restoreRecord); err != nil {
		t.Fatal(err)
	}

	// Unadmitted restore must stay hidden.
	obs, err := r.ObserveMachines(t.Context())
	if err != nil || len(obs.Machines) != 1 || obs.Machines[0].AdmittedRestore != nil {
		t.Fatalf("unadmitted restore leaked into observations: %+v %v", obs.Machines, err)
	}

	// Admitted restore becomes visible read-only with its retained root and identity.
	if _, err := r.db.ExecContext(t.Context(),
		`INSERT INTO application_restores(restore_id,machine_id,actor_uid) VALUES(?,?,123)`,
		restoreID, machine.ID); err != nil {
		t.Fatal(err)
	}
	obs, err = r.ObserveMachines(t.Context())
	if err != nil || len(obs.Machines) != 1 || obs.Machines[0].AdmittedRestore == nil {
		t.Fatalf("admitted restore missing from observations: %+v %v", obs.Machines, err)
	}
	got := obs.Machines[0].AdmittedRestore
	if got.RestoreID != restoreID || got.Root == nil || got.Root.ID != root.ID || got.Identity == nil || got.Identity.PublicKeys["ed25519"] != identity.PublicKeys["ed25519"] {
		t.Fatalf("unexpected admitted restore metadata: %+v", got)
	}
}
