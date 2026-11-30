package machined

import (
	"bytes"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func readyStorageCleanup(t *testing.T, r *Registry, machine Machine) MachineStorageCleanup {
	t.Helper()
	network := readyNetworkCleanup(t, r, machine)
	storage, err := r.CleanupMachineStorage(t.Context(), network.ID, strings.Repeat("6", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	return storage
}
func TestAccountRetirementUnixRecoversDeletionAndAtomicallyReleasesNameAndIDs(t *testing.T) {
	t.Parallel()
	r, machine, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	identities := r.identities.(*identityHostDouble)
	disks, storage, resolver := r.diskHost, r.storage, r.resolver
	parent := readyStorageCleanup(t, r, machine)
	original, err := r.hostIdentity(t.Context(), machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	var identityBefore, machineBefore []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM host_identities WHERE machine_id=?", machine.ID).Scan(&identityBefore); err != nil {
		t.Fatal(err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM machines WHERE id=?", machine.ID).Scan(&machineBefore); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_account_intent BEFORE UPDATE ON machine_account_cleanups WHEN NEW.stage='removing' BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	accountRequest := strings.Repeat("7", 32)
	if _, err := client.CleanupMachineAccount(t.Context(), parent.ID, accountRequest); err == nil || identities.deletes != 0 {
		t.Fatal("account deleted before durable intent", identities.deletes, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_account_intent"); err != nil {
		t.Fatal(err)
	}
	identities.cleanupInterrupt = true
	if _, err := client.CleanupMachineAccount(t.Context(), parent.ID, accountRequest); err == nil || identities.deletes != 1 {
		t.Fatal("lost user deletion reply not exercised", identities.deletes, err)
	}
	if _, ok := identities.accounts[machine.ID]; ok || identities.groups[machine.ID] != original.GID {
		t.Fatal("partial user/group deletion not retained")
	}
	pending, err := client.AccountCleanups(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Stage != "removing" || pending[0].Evidence.UID != original.UID {
		t.Fatal(pending, err)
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
	account, err := client.CleanupMachineAccount(t.Context(), parent.ID, accountRequest)
	if err != nil || account.Stage != "ready" || identities.deletes != 1 || identities.groups[machine.ID] != 0 {
		t.Fatal("account/group deletion did not resume", account, err)
	}
	var allocationState string
	if err := r.db.QueryRowContext(t.Context(), "SELECT state FROM host_identity_allocations WHERE machine_id=?", machine.ID).Scan(&allocationState); err != nil || allocationState != "held" {
		t.Fatal("numeric IDs released before terminal retirement", allocationState, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_retirement BEFORE INSERT ON machine_retirements BEGIN SELECT RAISE(ABORT,'terminal acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	retirementRequest := strings.Repeat("8", 32)
	if _, err := client.RetireMachine(t.Context(), account.ID, retirementRequest); err == nil {
		t.Fatal("failed terminal publication acknowledged")
	}
	var nameOwner string
	if err := r.db.QueryRowContext(t.Context(), "SELECT machine_id FROM machine_names WHERE name=?", machine.Spec.Name).Scan(&nameOwner); err != nil || nameOwner != machine.ID {
		t.Fatal("failed retirement released friendly name", nameOwner, err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT state FROM host_identity_allocations WHERE machine_id=?", machine.ID).Scan(&allocationState); err != nil || allocationState != "held" {
		t.Fatal("failed retirement released numeric IDs", allocationState, err)
	}
	freshRequest := DefineMachineRequest{RequestID: strings.Repeat("9", 32), Spec: machine.Spec}
	if _, err := client.DefineMachine(t.Context(), freshRequest); err == nil {
		t.Fatal("name reused before terminal commit")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_retirement"); err != nil {
		t.Fatal(err)
	}
	retired, err := client.RetireMachine(t.Context(), account.ID, retirementRequest)
	if err != nil || retired.Machine != machine {
		t.Fatal(retired, err)
	}
	replacement, err := client.DefineMachine(t.Context(), freshRequest)
	if err != nil || replacement.Machine.ID == machine.ID || replacement.Machine.MAC == machine.MAC || replacement.Machine.VSockCID == machine.VSockCID {
		t.Fatal("fresh name did not receive a new identity", replacement, err)
	}
	next, err := client.PrepareHostIdentity(t.Context(), replacement.Machine.ID)
	if err != nil || next.UID != original.UID || next.GID != original.GID || next.Name == original.Name {
		t.Fatal("released numeric IDs unavailable or old account reused", next, err)
	}
	reads, deletes := identities.cleanupReads, identities.deletes
	replay, err := client.RetireMachine(t.Context(), account.ID, retirementRequest)
	if err != nil || !reflect.DeepEqual(replay, retired) || identities.cleanupReads != reads || identities.deletes != deletes {
		t.Fatal("terminal replay inspected or touched new numeric owner", replay, err)
	}
	accountReplay, err := client.CleanupMachineAccount(t.Context(), parent.ID, accountRequest)
	if err != nil || !reflect.DeepEqual(accountReplay, account) || identities.cleanupReads != reads {
		t.Fatal("account replay inspected reused IDs", accountReplay, err)
	}
	old, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: machine.RequestID, Spec: machine.Spec}, machine.OwnerUID)
	if err != nil || old.Machine.ID != machine.ID || !old.AlreadyPresent {
		t.Fatal("old request retargeted to new name owner", old, err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 123); err == nil {
		t.Fatal("retired identity recreated")
	}
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err == nil {
		t.Fatal("retired definition started new name owner")
	}
	var identityAfter, machineAfter []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM host_identities WHERE machine_id=?", machine.ID).Scan(&identityAfter); err != nil {
		t.Fatal(err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM machines WHERE id=?", machine.ID).Scan(&machineAfter); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(identityBefore, identityAfter) || !bytes.Equal(machineBefore, machineAfter) {
		t.Fatal("retirement rewrote historical definitions")
	}
	observed, err := client.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(observed.Machines) != 2 || observed.Totals.ConfiguredCPUs != uint64(machine.Spec.CPUs) || observed.Totals.ConfiguredMemoryBytes != uint64(machine.Spec.MemoryMiB)<<20 || observed.Totals.UnknownMemoryCount != 1 {
		t.Fatal("retired history counted as active configuration", observed)
	}
	found := false
	for _, item := range observed.Machines {
		if item.Machine.ID == machine.ID {
			found = true
			if item.State != "destroyed" || item.Retirement == nil || item.Retirement.ID != retired.ID || item.JournalReservationBytes != 0 || item.MemoryCurrentBytes != nil {
				t.Fatal("terminal state or memory fabricated", item)
			}
		}
	}
	if !found {
		t.Fatal("retired machine disappeared from history")
	}
}

func TestIdentityAllocationIsDurableBeforeCreationAndMissingAccountDoesNotFreeIDs(t *testing.T) {
	t.Parallel()
	r, machine, host, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_identity_allocation BEFORE INSERT ON host_identity_allocations BEGIN SELECT RAISE(ABORT,'reservation unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 123); err == nil || host.creates != 0 {
		t.Fatal("creation preceded numeric reservation", host.creates, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_identity_allocation"); err != nil {
		t.Fatal(err)
	}
	host.beforeCreate = func(identity HostIdentity) {
		var uid, gid uint32
		if err := r.db.QueryRowContext(t.Context(), "SELECT uid,gid FROM host_identity_allocations WHERE machine_id=? AND state='held'", machine.ID).Scan(&uid, &gid); err != nil || uid != identity.UID || gid != identity.GID {
			t.Error("native creation lacks held numeric pair", uid, gid, identity, err)
		}
	}
	first, err := r.PrepareHostIdentity(t.Context(), machine.ID, 123)
	if err != nil {
		t.Fatal(err)
	}
	delete(host.accounts, machine.ID)
	host.beforeCreate = nil
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 123); err == nil {
		t.Fatal("missing published account recreated")
	}
	spec := machine.Spec
	spec.Name = "held-id-second"
	second, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("b", 32), Spec: spec}, 123)
	if err != nil {
		t.Fatal(err)
	}
	next, err := r.PrepareHostIdentity(t.Context(), second.Machine.ID, 123)
	if err != nil || next.UID == first.UID || next.GID == first.GID {
		t.Fatal("missing NSS record freed an active reservation", next, err)
	}
}

func TestSystemIdentityRangeConfigurationAndCredentialContract(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name, input string
		want        systemIdentityRanges
		bad         bool
	}{
		{name: "defaults", input: "UID_MIN 1000\nGID_MIN 1000\n", want: systemIdentityRanges{uid: identityIDRange{100, 999}, gid: identityIDRange{100, 999}}},
		{name: "configured independent ranges", input: "SYS_UID_MIN 600\nSYS_UID_MAX 800\nSYS_GID_MIN 900\nSYS_GID_MAX 950 # comment\n", want: systemIdentityRanges{uid: identityIDRange{600, 800}, gid: identityIDRange{900, 950}}},
		{name: "reversed", input: "SYS_UID_MIN 900\nSYS_UID_MAX 800", bad: true},
		{name: "duplicate", input: "SYS_GID_MAX 950\nSYS_GID_MAX 951", bad: true},
		{name: "root", input: "SYS_UID_MIN 0", bad: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseSystemIdentityRanges([]byte(scenario.input))
			if scenario.bad {
				if err == nil {
					t.Fatal("invalid system range accepted")
				}
				return
			}
			if err != nil || got != scenario.want {
				t.Fatal(got, err)
			}
		})
	}
	data := []byte("Uid:\t901 902 903 904\nGid:\t1901 1902 1903 1904\nGroups:\t27 1905\n")
	ids, err := credentialIdentityIDs(data)
	if err != nil || !reflect.DeepEqual(ids.UIDs, []uint32{901, 902, 903, 904}) || !reflect.DeepEqual(ids.GIDs, []uint32{1901, 1902, 1903, 1904, 27, 1905}) {
		t.Fatal("saved/fs/supplementary credentials omitted", ids, err)
	}
	for _, bad := range []string{"Uid: 1 2 3 4\nGid: 1 2 3 4\n", string(data) + "Groups: 0\n", strings.Replace(string(data), "1905", "not-a-number", 1)} {
		if _, err := credentialIdentityIDs([]byte(bad)); err == nil {
			t.Fatal("ambiguous credentials accepted")
		}
	}
	live, err := liveHostIdentityIDs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(live.UIDs, uint32(os.Geteuid())) || !slices.Contains(live.GIDs, uint32(os.Getegid())) {
		t.Fatal("real calling process missing from kernel credential inventory")
	}
}
