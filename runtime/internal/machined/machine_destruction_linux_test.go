package machined

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMachineDestructionUnixResumesStagesAndReplaysAfterIdentityReuse(t *testing.T) {
	t.Parallel()
	r, machine, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	identities := r.identities.(*identityHostDouble)
	disks := r.diskHost.(*diskHostDouble)
	storage, resolver := r.storage, r.resolver
	original, err := r.hostIdentity(t.Context(), machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	var machineBefore, identityBefore []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM machines WHERE id=?", machine.ID).Scan(&machineBefore); err != nil {
		t.Fatal(err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM host_identities WHERE machine_id=?", machine.ID).Scan(&identityBefore); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	request := strings.Repeat("b", 32)
	disks.fail = "remove-storage"
	if _, err := client.DestroyMachine(t.Context(), machine.ID, request, false); err == nil {
		t.Fatal("lost storage acknowledgement returned terminal success")
	}
	pending, err := client.StorageCleanups(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Stage != "removing" || len(disks.roots) != 0 || physical.stops != 1 || physical.forced {
		t.Fatal("top-level request did not reach graceful stop and interrupted removal", pending, err)
	}
	if identities.deletes != 0 {
		t.Fatal("account deletion crossed unacknowledged storage cleanup")
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.network, r.networkServices, r.firewall, r.identities, r.diskHost, r.storage, r.resolver = physical, network, dns, firewall, identities, disks, storage, resolver
	client = registryTestClient(t, r)
	defer client.Close()
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_terminal BEFORE INSERT ON machine_retirements BEGIN SELECT RAISE(ABORT,'lost terminal publication'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DestroyMachine(t.Context(), machine.ID, request, false); err == nil {
		t.Fatal("failed terminal publication returned success")
	}
	accounts, err := client.AccountCleanups(t.Context())
	if err != nil || len(accounts) != 1 || accounts[0].Stage != "ready" || identities.deletes != 1 || len(identities.accounts) != 0 || len(identities.groups) != 0 {
		t.Fatal("resume did not complete native account deletion", accounts, err)
	}
	var nameOwner, allocation string
	if err := r.db.QueryRowContext(t.Context(), "SELECT machine_id FROM machine_names WHERE name=?", machine.Spec.Name).Scan(&nameOwner); err != nil || nameOwner != machine.ID {
		t.Fatal("failed facade retirement released name", nameOwner, err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT state FROM host_identity_allocations WHERE machine_id=?", machine.ID).Scan(&allocation); err != nil || allocation != "held" {
		t.Fatal("failed facade retirement released numeric IDs", allocation, err)
	}
	reads, observations := identities.cleanupReads, physical.observations
	if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err == nil || identities.cleanupReads != reads || physical.observations != observations {
		t.Fatal("retry changed committed stop policy or reached native work", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_terminal"); err != nil {
		t.Fatal(err)
	}
	complete, err := client.DestroyMachine(t.Context(), machine.ID, request, false)
	if err != nil || complete.Retirement.Machine != machine || complete.Force || physical.stops != 1 {
		t.Fatal("original request did not reach terminal retirement", complete, err)
	}
	replacement, err := client.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("c", 32), Spec: machine.Spec})
	if err != nil || replacement.Machine.ID == machine.ID || replacement.Machine.VSockCID == machine.VSockCID || replacement.Machine.MAC == machine.MAC {
		t.Fatal("replacement did not receive fresh identity", replacement, err)
	}
	fresh, err := client.PrepareHostIdentity(t.Context(), replacement.Machine.ID)
	if err != nil || fresh.Name == original.Name || fresh.UID != original.UID || fresh.GID != original.GID {
		t.Fatal("released numeric IDs not reusable", fresh, err)
	}
	reads, observations = identities.cleanupReads, physical.observations
	physical.failObservation = true
	replayed, err := client.DestroyMachine(t.Context(), machine.ID, request, false)
	if err != nil || !reflect.DeepEqual(replayed, complete) || identities.cleanupReads != reads || physical.observations != observations {
		t.Fatal("completed facade replay touched native state after ID reuse", replayed, err)
	}
	for _, invalid := range []struct {
		machine, request string
		force            bool
	}{
		{machine: replacement.Machine.ID, request: request},
		{machine: machine.ID, request: strings.Repeat("d", 32)},
		{machine: machine.ID, request: request, force: true},
	} {
		if _, err := client.DestroyMachine(t.Context(), invalid.machine, invalid.request, invalid.force); err == nil {
			t.Fatal("mismatched terminal retry accepted", invalid)
		}
	}
	if identities.cleanupReads != reads || physical.observations != observations || identities.accounts[replacement.Machine.ID] != [2]uint32{fresh.UID, fresh.GID} {
		t.Fatal("invalid facade request inspected or changed replacement")
	}
	var machineAfter, identityAfter []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM machines WHERE id=?", machine.ID).Scan(&machineAfter); err != nil {
		t.Fatal(err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM host_identities WHERE machine_id=?", machine.ID).Scan(&identityAfter); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(machineBefore, machineAfter) || !bytes.Equal(identityBefore, identityAfter) {
		t.Fatal("facade changed historical definitions or identity")
	}
}

func TestMachineDestructionUnixSerializesDirectRetirementWithoutBlockingOtherStops(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	first, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	other, err := r.DefineMachine(t.Context(), coldDefinition(machine, "destruction-other", strings.Repeat("b", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), other.Machine.ID, strings.Repeat("c", 32), 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_terminal BEFORE INSERT ON machine_retirements BEGIN SELECT RAISE(ABORT,'terminal unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	request := strings.Repeat("d", 32)
	if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err == nil {
		t.Fatal("terminal failure acknowledged")
	}
	accounts, err := client.AccountCleanups(t.Context())
	if err != nil || len(accounts) != 1 || accounts[0].Stage != "ready" {
		t.Fatal(accounts, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_terminal"); err != nil {
		t.Fatal(err)
	}
	waiting := &waitingRetirementHost{launchHostDouble: physical, target: first.ID, entered: make(chan struct{}), release: make(chan struct{})}
	defer func() {
		select {
		case <-waiting.release:
		default:
			close(waiting.release)
		}
	}()
	r.launcher = waiting
	result := make(chan error, 1)
	go func() { _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); result <- err }()
	select {
	case <-waiting.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("facade did not resume native phase")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := client.StopMachine(ctx, other.Machine.ID, true); err != nil {
		t.Fatal("facade held unrelated lifecycle admission", err)
	}
	if _, err := client.ObserveMachines(ctx); err != nil {
		t.Fatal("facade blocked observations", err)
	}
	direct := make(chan error, 1)
	go func() { _, err := client.RetireMachine(t.Context(), accounts[0].ID, request); direct <- err }()
	select {
	case err := <-direct:
		t.Fatal("direct retirement crossed active facade native work", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(waiting.release)
	if err := <-result; err != nil {
		t.Fatal("facade did not complete", err)
	}
	if err := <-direct; err != nil {
		t.Fatal("serialized direct replay did not complete", err)
	}
}

func TestMachineDestructionGracefulFailureRetainsPolicyThroughAdministrativeRecovery(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	r.launcher = &unavailableRetirementHost{physical}
	client := registryTestClient(t, r)
	defer client.Close()
	request := strings.Repeat("b", 32)
	if _, err := client.DestroyMachine(t.Context(), machine.ID, request, false); err == nil {
		t.Fatal("failed graceful destroy acknowledged")
	}
	if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err == nil || physical.stops != 0 {
		t.Fatal("destroy retry silently escalated committed stop policy", err)
	}
	if _, err := client.StopMachine(t.Context(), machine.ID, true); err != nil {
		t.Fatal("checked administrative stop blocked recovery", err)
	}
	r.launcher = physical
	item, err := client.DestroyMachine(t.Context(), machine.ID, request, false)
	if err != nil || item.Force || physical.stops != 1 || !physical.forced {
		t.Fatal("original graceful request did not recover after explicit force stop", item, err)
	}
}
