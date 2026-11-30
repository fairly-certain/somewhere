package machined

import (
	"reflect"
	"strings"
	"testing"
)

// Creation has existing Unix/race coverage. These cases own the new storage
// contract: active claims are distinct from history, and a populated upgrade
// must preserve evidence and foreign-key enforcement even when it fails.
func TestMachineNameClaimReleaseDoesNotDeleteHistoryOrReuseIdentity(t *testing.T) {
	t.Parallel()
	r, first, _, _, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	// Model the final release transaction of the destruction owner, not disk or
	// process cleanup. This test makes no claim that destruction is implemented.
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM machine_names WHERE machine_id=?", first.ID); err != nil {
		t.Fatal(err)
	}
	next, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("f", 32), Spec: first.Spec}, first.OwnerUID)
	if err != nil {
		t.Fatal("released name remained tied to historical definition", err)
	}
	if next.Machine.ID == first.ID || next.Machine.VSockCID == first.VSockCID || next.Machine.MAC == first.MAC {
		t.Fatal("new definition reused historical identity")
	}
	historical, err := r.Machine(t.Context(), first.ID)
	if err != nil || !reflect.DeepEqual(historical, first) {
		t.Fatal("release erased or changed historical machine", err)
	}
	old, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: first.RequestID, Spec: first.Spec}, first.OwnerUID)
	if err != nil || !old.AlreadyPresent || old.Machine.ID != first.ID {
		t.Fatal("old creation retry reserved a new identity", err)
	}
	var owner string
	if err := r.db.QueryRowContext(t.Context(), "SELECT machine_id FROM machine_names WHERE name=?", first.Spec.Name).Scan(&owner); err != nil || owner != next.Machine.ID {
		t.Fatal("historical retry stole current reservation", owner, err)
	}
}
