package machined

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func readyNetworkCleanup(t *testing.T, r *Registry, machine Machine) MachineNetworkCleanup {
	t.Helper()
	held, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	processes, err := r.RetireMachineProcesses(t.Context(), held.ID, strings.Repeat("c", 32), 123, true)
	if err != nil {
		t.Fatal(err)
	}
	files, err := r.CleanupMachineFiles(t.Context(), processes.ID, strings.Repeat("d", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	network, err := r.CleanupMachineNetwork(t.Context(), files.ID, strings.Repeat("e", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	return network
}

func TestStorageCleanupUnixIntentAndLostAcknowledgementRetainHistory(t *testing.T) {
	t.Parallel()
	r, machine, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	disks := r.diskHost.(*diskHostDouble)
	checkpoint, err := r.CheckpointRoot(t.Context(), machine.ID, strings.Repeat("a", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	parent := readyNetworkCleanup(t, r, machine)
	var rootBefore, checkpointBefore []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM root_disks WHERE machine_id=?", machine.ID).Scan(&rootBefore); err != nil {
		t.Fatal(err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM root_checkpoints WHERE id=?", checkpoint.ID).Scan(&checkpointBefore); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	effects := 0
	disks.hook = func(phase string, _ ImageTemplate, _ RootDisk) {
		if phase == "remove-storage" {
			effects++
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_storage_intent BEFORE UPDATE ON machine_storage_cleanups WHEN NEW.stage='removing' BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	request := strings.Repeat("f", 32)
	if _, err := client.CleanupMachineStorage(t.Context(), parent.ID, request); err == nil || effects != 0 {
		t.Fatal("storage effect preceded committed removal intent", effects, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_storage_intent; CREATE TRIGGER deny_storage_ack BEFORE UPDATE ON machine_storage_cleanups WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'lost final acknowledgement'); END"); err != nil {
		t.Fatal(err)
	}
	disks.fail = "remove-storage"
	if _, err := client.CleanupMachineStorage(t.Context(), parent.ID, request); err == nil || effects != 1 {
		t.Fatal("native lost reply was not exercised", effects, err)
	}
	if len(disks.roots) != 0 || len(disks.checkpoints) != 0 {
		t.Fatal("native deletion did not run")
	}
	pending, err := client.StorageCleanups(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Stage != "removing" || len(pending[0].Objects) != 2 {
		t.Fatal("committed deletion identities lost", pending, err)
	}
	client.Close()
	identities, storage, resolver := r.identities, r.storage, r.resolver
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.diskHost, r.network, r.networkServices, r.firewall, r.identities, r.storage, r.resolver = physical, disks, network, dns, firewall, identities, storage, resolver
	client = registryTestClient(t, r)
	defer client.Close()
	if _, err := client.CleanupMachineStorage(t.Context(), parent.ID, request); err == nil {
		t.Fatal("failed final journal acknowledgement reported success")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_storage_ack"); err != nil {
		t.Fatal(err)
	}
	ready, err := client.CleanupMachineStorage(t.Context(), parent.ID, request)
	if err != nil || ready.Stage != "ready" || len(ready.Objects) != 2 {
		t.Fatal(ready, err)
	}
	effectsBefore := effects
	replay, err := client.CleanupMachineStorage(t.Context(), parent.ID, request)
	if err != nil || !reflect.DeepEqual(replay, ready) || effects != effectsBefore {
		t.Fatal("completed replay repeated native deletion", replay, err)
	}
	var rootAfter, checkpointAfter []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM root_disks WHERE machine_id=?", machine.ID).Scan(&rootAfter); err != nil {
		t.Fatal(err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM root_checkpoints WHERE id=?", checkpoint.ID).Scan(&checkpointAfter); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rootBefore, rootAfter) || !bytes.Equal(checkpointBefore, checkpointAfter) {
		t.Fatal("cleanup rewrote historical receipts")
	}
	observed, err := client.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range observed.Machines {
		if item.Machine.ID == machine.ID {
			found = true
			if item.State != "destroying" || item.StorageCleanup == nil || item.StorageCleanup.Stage != "ready" || item.StorageCleanup.ReviewedObjects != 2 || item.RootDisk == nil || item.RootDisk.GUID != checkpoint.Root.GUID {
				t.Fatal("storage absence hidden behind retained root metadata", item)
			}
		}
	}
	if !found {
		t.Fatal("retired machine history disappeared")
	}
	disks.roots[checkpoint.Root.ID] = diskVolume{GUID: "999999", Bytes: checkpoint.Root.CapacityBytes}
	if _, err := client.CleanupMachineStorage(t.Context(), parent.ID, request); err == nil || disks.roots[checkpoint.Root.ID].GUID != "999999" || effects != effectsBefore {
		t.Fatal("completed cleanup removed replacement volume", err)
	}
	if _, err := r.PrepareRootDisk(t.Context(), machine.ID, 123); err == nil {
		t.Fatal("historical root retry recreated destroyed storage")
	}
}

func TestStorageCleanupRetainsCompletedRestoreRollback(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	disks := r.diskHost.(*diskHostDouble)
	checkpoint := restoreCheckpoint(t, r, machine, disks)
	restored, err := r.RestoreRoot(t.Context(), machine.ID, checkpoint.ID, strings.Repeat("1", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	parent := readyNetworkCleanup(t, r, machine)
	before := len(disks.checkpoints)
	if _, err := r.CleanupMachineStorage(t.Context(), parent.ID, strings.Repeat("f", 32), 123); err == nil {
		t.Fatal("completed restore's rollback retention was silently discarded")
	}
	if len(disks.checkpoints) != before || disks.checkpoints[restored.PreservationCheckpointID] == "" || len(disks.roots) != 1 {
		t.Fatal("retention refusal changed native storage")
	}
}

func cleanupNativeFixture(t *testing.T) (nativeDisks, StorageCleanupPlan, string) {
	t.Helper()
	native, store, template, root, path := diskNativeFixture(t)
	root.Stage = "ready"
	machine := Machine{ID: root.MachineID, Spec: MachineSpec{Name: "storage-fixture", DiskGiB: 8, ImageSHA256: template.ImageSHA256}}
	cp := RootCheckpoint{ID: strings.Repeat("d", 32), RequestID: strings.Repeat("a", 32), Machine: machine, Root: root, Stage: "ready", SnapshotGUID: "5001"}
	return native, StorageCleanupPlan{Machine: machine, Store: &store, Root: &root, Template: &template, Checkpoints: []RootCheckpoint{cp}}, path
}

func cleanupNativeReplies(p StorageCleanupPlan, path string, rootPresent, snapshotPresent bool, foreign string) []runner.FakeResult {
	replies := diskParentFixture(*p.Store, path, "machines")
	lines := []string{"forge\t101\tfilesystem\t-\t-"}
	rootName, _ := rootVolumeName("", *p.Root)
	physicalRoot := *p.Root
	if physicalRoot.GUID == "" {
		physicalRoot.GUID = "1001"
	}
	actualBytes := p.Root.CapacityBytes
	if p.Root.Stage == "planned" {
		actualBytes = p.Template.CapacityBytes
	}
	if rootPresent {
		lines = append(lines, fmt.Sprintf("%s\t%s\tvolume\t%s\t%s", rootName, physicalRoot.GUID, p.Machine.ID, p.Root.ID))
	}
	cp := RootCheckpoint{}
	if len(p.Checkpoints) != 0 {
		cp = p.Checkpoints[0]
	}
	cpName, _ := checkpointName("", cp)
	if snapshotPresent {
		lines = append(lines, fmt.Sprintf("%s\t%s\tsnapshot\t%s\t%s", cpName, cp.SnapshotGUID, p.Machine.ID, cp.ID))
	}
	if foreign != "" {
		lines = append(lines, foreign)
	}
	replies = append(replies, networkReplies(strings.Join(lines, "\n")+"\n")...)
	if rootPresent {
		replies = append(replies, diskVolumeFixture(*p.Store, *p.Template, physicalRoot, actualBytes, false), diskSnapshotFixture(*p.Store, *p.Template), diskPropertiesFixture(map[string]string{"defer_destroy": "off"}))
	}
	if snapshotPresent {
		replies = append(replies, diskParentFixture(*p.Store, path, "machines")...)
		replies = append(replies, checkpointProperties(*p.Store, cp, cp.SnapshotGUID), diskPropertiesFixture(map[string]string{"clones": "-", "userrefs": "0", "defer_destroy": "off"}))
	}
	return replies
}

func TestNativeStorageCleanupDeletesOnlyReviewedObjectsAndRecoversLostReply(t *testing.T) {
	t.Parallel()
	native, plan, path := cleanupNativeFixture(t)
	replies := cleanupNativeReplies(plan, path, true, true, "")
	replies = append(replies, cleanupNativeReplies(plan, path, true, true, "")...)
	replies = append(replies, cleanupNativeReplies(plan, path, true, true, "")...)
	replies = append(replies, runner.FakeResult{}) // snapshot destroy
	replies = append(replies, cleanupNativeReplies(plan, path, true, false, "")...)
	replies = append(replies, runner.FakeResult{}) // root destroy
	replies = append(replies, runner.FakeResult{}) // pool sync
	replies = append(replies, cleanupNativeReplies(plan, path, false, false, "")...)
	fake := &runner.Fake{Responses: replies}
	native.storage.runner = fake
	objects, err := native.ReviewStorageCleanup(t.Context(), plan)
	if err != nil || len(objects) != 2 {
		t.Fatal(objects, err)
	}
	if err := native.RemoveStorageCleanup(t.Context(), plan, objects); err != nil {
		t.Fatal(err)
	}
	calls, _ := fake.Snapshot()
	deletes := []string{}
	for _, call := range calls {
		if call.Args[0] == "destroy" {
			if len(call.Args) != 2 {
				t.Fatal("recursive or forced destruction", call)
			}
			deletes = append(deletes, call.Args[1])
		} else if call.Args[0] != "get" && call.Args[0] != "list" && call.Args[0] != "status" && call.Args[0] != "sync" {
			t.Fatal("unexpected native mutation", call)
		}
	}
	rootName, _ := rootVolumeName("", *plan.Root)
	cpName, _ := checkpointName("", plan.Checkpoints[0])
	if !reflect.DeepEqual(deletes, []string{cpName, rootName}) {
		t.Fatal("deleted wrong objects or order", deletes)
	}
	replies = cleanupNativeReplies(plan, path, false, false, "")
	for range 2 {
		replies = append(replies, cleanupNativeReplies(plan, path, false, false, "")...)
	}
	replies = append(replies, runner.FakeResult{})
	replies = append(replies, cleanupNativeReplies(plan, path, false, false, "")...)
	fake = &runner.Fake{Responses: replies}
	native.storage.runner = fake
	if err := native.RemoveStorageCleanup(t.Context(), plan, objects); err != nil {
		t.Fatal("lost-reply replay could not accept positive absence", err)
	}
	calls, _ = fake.Snapshot()
	for _, call := range calls {
		if call.Args[0] == "destroy" {
			t.Fatal("lost reply repeated absent deletion", call)
		}
	}
}

func TestNativeStorageCleanupRefusesUnknownChildrenRenamesAndConsumers(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"extra-volume", "unknown-snapshot", "bookmark", "renamed-guid", "snapshot-clone", "snapshot-hold", "deferred-snapshot", "deferred-origin"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			native, plan, path := cleanupNativeFixture(t)
			name, _ := rootVolumeName("", *plan.Root)
			foreign := ""
			switch scenario {
			case "extra-volume":
				foreign = name + "/unaccounted\t9000\tvolume\t" + plan.Machine.ID + "\tunknown"
			case "unknown-snapshot":
				foreign = name + "@unaccounted\t9000\tsnapshot\t-\t-"
			case "bookmark":
				foreign = name + "#unaccounted\t9000\tbookmark\t-\t-"
			case "renamed-guid":
				foreign = "forge/machines/renamed\t" + plan.Root.GUID + "\tvolume\t-\t-"
			}
			replies := cleanupNativeReplies(plan, path, true, true, foreign)
			if foreign == "" {
				props := map[string]string{"clones": "-", "userrefs": "0", "defer_destroy": "off"}
				switch scenario {
				case "snapshot-clone":
					props["clones"] = "forge/machines/another"
				case "snapshot-hold":
					props["userrefs"] = "1"
				case "deferred-snapshot":
					props["defer_destroy"] = "on"
				}
				if scenario == "deferred-origin" {
					replies[7] = diskPropertiesFixture(map[string]string{"defer_destroy": "on"})
				} else {
					replies[len(replies)-1] = diskPropertiesFixture(props)
				}
			}
			fake := &runner.Fake{Responses: replies}
			native.storage.runner = fake
			if _, err := native.ReviewStorageCleanup(t.Context(), plan); err == nil {
				t.Fatal("unsafe native graph admitted")
			}
			calls, _ := fake.Snapshot()
			for _, call := range calls {
				if call.Args[0] == "destroy" {
					t.Fatal("effect before complete graph review", call)
				}
			}
		})
	}
}

func TestNativeStorageCleanupPinsUnpublishedCloneIdentityBeforeRemoval(t *testing.T) {
	t.Parallel()
	native, plan, path := cleanupNativeFixture(t)
	plan.Root.Stage, plan.Root.GUID = "planned", ""
	plan.Checkpoints = []RootCheckpoint{}
	native.storage.runner = &runner.Fake{Responses: cleanupNativeReplies(plan, path, true, false, "")}
	reviewed, err := native.ReviewStorageCleanup(t.Context(), plan)
	if err != nil || len(reviewed) != 1 || reviewed[0].GUID != "1001" || reviewed[0].Bytes != plan.Template.CapacityBytes {
		t.Fatal("interrupted clone identity not captured", reviewed, err)
	}
	// Both the current list and detailed properties now describe a same-name
	// replacement. The earlier unpublished GUID cannot become fresh authority.
	changed := plan
	root := *plan.Root
	root.GUID = "9999"
	changed.Root = &root
	fake := &runner.Fake{Responses: cleanupNativeReplies(changed, path, true, false, "")}
	native.storage.runner = fake
	if err := native.RemoveStorageCleanup(t.Context(), plan, reviewed); err == nil {
		t.Fatal("reviewed clone identity replaced on retry")
	}
	calls, _ := fake.Snapshot()
	for _, call := range calls {
		if call.Args[0] == "destroy" {
			t.Fatal("replacement clone deleted", call)
		}
	}
}
