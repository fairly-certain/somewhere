package machined

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func checkpointProperties(store StoragePool, item RootCheckpoint, guid string) runner.FakeResult {
	return diskPropertiesFixture(map[string]string{"type": "snapshot", "guid": guid, "volsize": fmt.Sprint(item.Root.CapacityBytes), storageOwnerProperty: store.ID, storageRoleProperty: "root-checkpoint", diskResourceProperty: item.ID, diskMachineProperty: item.Machine.ID, diskImageProperty: item.Machine.Spec.ImageSHA256, checkpointRootProperty: item.Root.GUID})
}

func TestNativeRootCheckpointRetryChecksSnapshotBindingsWithoutRecreation(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"none", "snapshot-owner", "source-root", "capacity", "guid", "missing"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			native, store, template, root, path := diskNativeFixture(t)
			root.Stage = "ready"
			item := RootCheckpoint{ID: strings.Repeat("d", 32), RequestID: strings.Repeat("e", 32), Machine: Machine{ID: root.MachineID, Spec: MachineSpec{DiskGiB: 8, ImageSHA256: template.ImageSHA256}}, Root: root, Stage: "ready", SnapshotGUID: "5001"}
			observed := item
			observedStore := store
			switch failure {
			case "snapshot-owner":
				observedStore.ID = strings.Repeat("f", 32)
			case "source-root":
				observed.Root.GUID = "999"
			case "capacity":
				observed.Root.CapacityBytes += 16384
			case "guid":
				observed.SnapshotGUID = "999"
			}
			responses := diskParentFixture(store, path, "machines")
			if failure == "missing" {
				responses = append(responses, runner.FakeResult{Err: fmt.Errorf("snapshot unavailable")})
			} else {
				responses = append(responses, checkpointProperties(observedStore, observed, observed.SnapshotGUID))
			}
			fake := &runner.Fake{Responses: responses}
			native.storage.runner = fake
			guid, err := native.InspectCheckpoint(t.Context(), store, item)
			if failure == "none" {
				if err != nil || guid != "5001" {
					t.Fatal(guid, err)
				}
			} else if err == nil {
				t.Fatal("accepted changed snapshot binding", failure, guid)
			}
			calls, _ := fake.Snapshot()
			for _, call := range calls {
				if call.Args[0] != "list" && call.Args[0] != "get" && call.Args[0] != "status" {
					t.Fatal("inspection mutated storage", call)
				}
			}
		})
	}
}
