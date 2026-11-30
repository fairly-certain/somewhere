package machined

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func dataVolumeFixture(store StoragePool, machine string) DataVolume {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	return DataVolume{ID: strings.Repeat("7", 32), MachineID: machine, StoreID: store.ID, Key: "database", CapacityBytes: 32 << 20, GUID: "7001", Stage: "ready", ActorUID: 123, RequestID: strings.Repeat("8", 32), CreatedAt: now, UpdatedAt: now}
}

func dataVolumeProperties(store StoragePool, v DataVolume, changes map[string]string) runner.FakeResult {
	properties := map[string]string{"type": "volume", "guid": "7001", "volsize": "33554432", "readonly": "off", "origin": "-", "sync": "standard", "volmode": "dev", "snapdev": "hidden", "refreservation": "0", storageOwnerProperty: store.ID, storageRoleProperty: "data", diskResourceProperty: v.ID, diskImageProperty: "none", diskMachineProperty: v.MachineID}
	for key, value := range changes {
		properties[key] = value
	}
	return diskPropertiesFixture(properties)
}

func TestNativeDataVolumeCreationAndRecoveryBindOwnedIndependentStorage(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"create", "recover", "foreign-machine", "changed-guid", "readonly", "cloned"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			native, store, _, root, path := diskNativeFixture(t)
			v := dataVolumeFixture(store, root.MachineID)
			replies := diskParentFixture(store, path, "machines")
			changes := map[string]string{}
			if kind == "create" || kind == "recover" {
				v.Stage, v.GUID = "planned", ""
				listed := "forge\nforge/images\nforge/machines\nforge/states\n"
				if kind == "recover" {
					listed += "forge/machines/" + v.ID + "\n"
				}
				replies = append(replies, runner.FakeResult{Result: runner.Result{Stdout: []byte(listed)}})
				if kind == "create" {
					available, err := storageAvailable(native.storage.directory)
					if err != nil {
						t.Fatal(err)
					}
					if available < uint64(v.CapacityBytes)+(64<<30) {
						t.Skip("native creation contract also checks actual host headroom")
					}
					replies = append(replies, diskPropertiesFixture(map[string]string{"available": "8589934592"}), runner.FakeResult{})
				}
				replies = append(replies, runner.FakeResult{}) // pool sync
			}
			switch kind {
			case "foreign-machine":
				changes[diskMachineProperty] = strings.Repeat("9", 32)
			case "changed-guid":
				changes["guid"] = "999999"
			case "readonly":
				changes["readonly"] = "on"
			case "cloned":
				changes["origin"] = "forge/foreign@source"
			}
			replies = append(replies, dataVolumeProperties(store, v, changes))
			fake := &runner.Fake{Responses: replies}
			native.storage.runner = fake
			var actual diskVolume
			var err error
			if v.Stage == "planned" {
				actual, err = native.PrepareDataVolume(t.Context(), store, v)
			} else {
				actual, err = native.InspectDataVolume(t.Context(), store, v)
			}
			good := kind == "create" || kind == "recover"
			if good && (err != nil || actual.GUID != "7001" || actual.Bytes != 32<<20) || !good && err == nil {
				t.Fatal(kind, actual, err)
			}
			calls, _ := fake.Snapshot()
			creates := 0
			for _, call := range calls {
				if len(call.Args) == 0 || call.Args[0] != "create" {
					continue
				}
				creates++
				want := []string{"create", "-s", "-b", "16384", "-V", "33554432", "-o", storageOwnerProperty + "=" + store.ID, "-o", storageRoleProperty + "=data", "-o", diskResourceProperty + "=" + v.ID, "-o", diskImageProperty + "=none", "-o", diskMachineProperty + "=" + v.MachineID, "-o", "sync=standard", "-o", "volmode=dev", "-o", "snapdev=hidden", "forge/machines/" + v.ID}
				if kind != "create" || !reflect.DeepEqual(call.Args, want) {
					t.Fatal("native creation widened ownership or reintroduced the unsafe readonly setter", call)
				}
			}
			if kind == "create" && creates != 1 || kind != "create" && creates != 0 {
				t.Fatal("recovery repeated native creation", creates)
			}
		})
	}
}

func dataCleanupReplies(p StorageCleanupPlan, path string, rootPresent, dataPresent bool) []runner.FakeResult {
	line := ""
	v := p.DataVolumes[0]
	if dataPresent {
		line = fmt.Sprintf("forge/machines/%s\t7001\tvolume\t%s\t%s", v.ID, p.Machine.ID, v.ID)
	}
	replies := cleanupNativeReplies(p, path, rootPresent, false, line)
	if dataPresent {
		replies = append(replies, dataVolumeProperties(*p.Store, v, nil))
	}
	return replies
}

func TestNativeDataCleanupReviewsUnacknowledgedGUIDAndDeletesExactObjects(t *testing.T) {
	t.Parallel()
	native, plan, path := cleanupNativeFixture(t)
	plan.Checkpoints = nil
	v := dataVolumeFixture(*plan.Store, plan.Machine.ID)
	v.Stage, v.GUID = "planned", ""
	plan.DataVolumes = []DataVolume{v}
	replies := dataCleanupReplies(plan, path, true, true)
	for range 2 {
		replies = append(replies, dataCleanupReplies(plan, path, true, true)...)
	}
	replies = append(replies, runner.FakeResult{}) // data destroy
	replies = append(replies, dataCleanupReplies(plan, path, true, false)...)
	replies = append(replies, runner.FakeResult{}, runner.FakeResult{}) // root destroy, pool sync
	replies = append(replies, dataCleanupReplies(plan, path, false, false)...)
	fake := &runner.Fake{Responses: replies}
	native.storage.runner = fake
	objects, err := native.ReviewStorageCleanup(t.Context(), plan)
	if err != nil || len(objects) != 2 || objects[0].Role != "data" || objects[0].GUID != "7001" {
		t.Fatal("unacknowledged allocation did not receive checked removal identity", objects, err)
	}
	if err := native.RemoveStorageCleanup(t.Context(), plan, objects); err != nil {
		t.Fatal(err)
	}
	calls, _ := fake.Snapshot()
	var deleted []string
	for _, call := range calls {
		if call.Args[0] == "destroy" {
			if len(call.Args) != 2 {
				t.Fatal("recursive or forced destruction", call)
			}
			deleted = append(deleted, call.Args[1])
		}
	}
	if !reflect.DeepEqual(deleted, []string{"forge/machines/" + v.ID, "forge/machines/" + plan.Root.ID}) {
		t.Fatal("destruction omitted data or widened its scope", deleted)
	}
}
