package machined

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestNativeRestoreCleanupDeletesOnlyCheckedScratchAndRetainsBothSnapshots(t *testing.T) {
	t.Parallel()
	for _, damage := range []string{"none", "owner", "machine", "origin", "capacity", "guid", "readonly", "snapshot-marker", "source-snapshot", "destroy-refused", "already-removed"} {
		t.Run(damage, func(t *testing.T) {
			t.Parallel()
			native, store, template, root, path := diskNativeFixture(t)
			root.Stage = "ready"
			machine := Machine{ID: root.MachineID, Spec: MachineSpec{DiskGiB: 8, ImageSHA256: template.ImageSHA256}}
			source := RootCheckpoint{ID: strings.Repeat("1", 32), RequestID: strings.Repeat("2", 32), Machine: machine, Root: root, Stage: "ready", SnapshotGUID: "9001"}
			item := RootRestore{ID: strings.Repeat("3", 32), RequestID: strings.Repeat("4", 32), Machine: machine, Root: root, Source: source, PreservationCheckpointID: strings.Repeat("5", 32), Stage: "preparing", ScratchGUID: "8001"}
			name := "forge/states/restore-" + item.ID
			values := map[string]string{"type": "volume", "guid": "8001", "volsize": fmt.Sprint(root.CapacityBytes), "readonly": "off", "origin": "forge/machines/" + root.ID + "@forge-" + source.ID, "sync": "standard", "volmode": "dev", "snapdev": "hidden", "refreservation": "0", storageOwnerProperty: store.ID, storageRoleProperty: "restore-source", diskResourceProperty: item.ID, diskMachineProperty: machine.ID, diskImageProperty: machine.Spec.ImageSHA256}
			switch damage {
			case "owner":
				values[storageOwnerProperty] = strings.Repeat("9", 32)
			case "machine":
				values[diskMachineProperty] = strings.Repeat("9", 32)
			case "origin":
				values["origin"] = "forge/machines/foreign@other"
			case "capacity":
				values["volsize"] = fmt.Sprint(root.CapacityBytes + 16384)
			case "guid":
				values["guid"] = "8002"
			case "readonly":
				values["readonly"] = "on"
			}
			listing := name + "\n"
			if damage == "already-removed" {
				listing = "forge\n"
			}
			responses := diskParentFixture(store, path, "states")
			responses = append(responses, runner.FakeResult{Result: runner.Result{Stdout: []byte(listing)}})
			if damage != "already-removed" {
				responses = append(responses, diskParentFixture(store, path, "states")...)
				responses = append(responses, diskPropertiesFixture(values))
				marker := source.SnapshotGUID
				if damage == "snapshot-marker" {
					marker = "9999"
				}
				responses = append(responses, diskPropertiesFixture(map[string]string{restoreSnapshotProperty: marker}))
				responses = append(responses, diskParentFixture(store, path, "machines")...)
				guid := source.SnapshotGUID
				if damage == "source-snapshot" {
					guid = "9999"
				}
				responses = append(responses, checkpointProperties(store, source, guid))
				if damage == "destroy-refused" {
					responses = append(responses, runner.FakeResult{Err: fmt.Errorf("unexpected dependent snapshot")})
				} else {
					responses = append(responses, runner.FakeResult{}, runner.FakeResult{}, runner.FakeResult{Result: runner.Result{Stdout: []byte("forge\n")}})
				}
			}
			fake := &runner.Fake{Responses: responses}
			native.storage.runner = fake
			err := native.CleanupRestoreSource(t.Context(), store, item)
			if (damage == "none" || damage == "already-removed") != (err == nil) {
				t.Fatal(damage, err)
			}
			calls, _ := fake.Snapshot()
			destroys := 0
			for _, call := range calls {
				switch call.Args[0] {
				case "destroy":
					destroys++
					if !reflect.DeepEqual(call.Args, []string{"destroy", name}) {
						t.Fatal("cleanup widened destruction", call)
					}
				case "list", "get", "status", "sync":
				default:
					t.Fatal("cleanup mutated another resource", call)
				}
			}
			want := 0
			if damage == "none" || damage == "destroy-refused" {
				want = 1
			}
			if destroys != want {
				t.Fatal("changed ownership reached deletion", damage, destroys)
			}
		})
	}
}

func TestNativeRestoreScratchCreationKeepsWritableZvolAndExactSnapshot(t *testing.T) {
	t.Parallel()
	native, store, template, root, path := diskNativeFixture(t)
	root.Stage = "ready"
	available, err := storageAvailable(native.storage.directory)
	if err != nil {
		t.Fatal(err)
	}
	if available < uint64(root.CapacityBytes)+(64<<30) {
		t.Skip("native command contract also checks actual host headroom")
	}
	machine := Machine{ID: root.MachineID, Spec: MachineSpec{DiskGiB: 8, ImageSHA256: template.ImageSHA256}}
	source := RootCheckpoint{ID: strings.Repeat("1", 32), RequestID: strings.Repeat("2", 32), Machine: machine, Root: root, Stage: "ready", SnapshotGUID: "9001"}
	item := RootRestore{ID: strings.Repeat("3", 32), RequestID: strings.Repeat("4", 32), Machine: machine, Root: root, Source: source, PreservationCheckpointID: strings.Repeat("5", 32), Stage: "preparing"}
	responses := diskParentFixture(store, path, "machines")
	responses = append(responses, diskVolumeFixture(store, template, root, root.CapacityBytes, false), diskSnapshotFixture(store, template))
	responses = append(responses, diskParentFixture(store, path, "machines")...)
	responses = append(responses, checkpointProperties(store, source, source.SnapshotGUID))
	responses = append(responses, diskParentFixture(store, path, "states")...)
	responses = append(responses, runner.FakeResult{Result: runner.Result{Stdout: []byte("forge\n")}}, diskPropertiesFixture(map[string]string{"available": "107374182400"}), runner.FakeResult{Err: fmt.Errorf("clone reply lost")})
	fake := &runner.Fake{Responses: responses}
	native.storage.runner = fake
	if _, err := native.PrepareRestoreSource(t.Context(), store, diskOrigin{ImageTemplate: template}, item); err == nil {
		t.Fatal("lost clone reply acknowledged")
	}
	calls, _ := fake.Snapshot()
	clones := 0
	for _, call := range calls {
		switch call.Args[0] {
		case "clone":
			clones++
			if call.Args[len(call.Args)-2] != "forge/machines/"+root.ID+"@forge-"+source.ID || call.Args[len(call.Args)-1] != "forge/states/restore-"+item.ID {
				t.Fatal("clone selected another snapshot or root", call.Args)
			}
			for _, arg := range call.Args {
				if strings.HasPrefix(arg, "readonly=") {
					t.Fatal("creation reintroduced readonly minor race", call.Args)
				}
			}
		case "list", "get", "status":
		default:
			t.Fatal("scratch preparation mutated another resource", call.Args)
		}
	}
	if clones != 1 {
		t.Fatal("test did not reach native clone boundary", clones)
	}
}
