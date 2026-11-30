package machined

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func storageVolumeRow(name string, volume PersistentVolume, machine string) string {
	return fmt.Sprintf("%s\t%s\t%d\t%s\t%s\t%s\t%s", name, volume.GUID, volume.Bytes, volume.StoreID, volume.ID, volume.Role, machine)
}

func TestNativeStorageInspectionRequiresTheWholeOwnedDeviceSet(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"complete", "missing", "extra", "duplicate", "moved-lost-tag", "changed-guid", "foreign-store", "unrelated", "aliased-guid"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			native, store, _, root, path := diskNativeFixture(t)
			storage := rootStorage(root)
			storage.Layout = 2
			first := PersistentVolume{ID: strings.Repeat("7", 32), Key: "database", StoreID: store.ID, GUID: "7001", Bytes: 32 << 20, Role: "data"}
			second := PersistentVolume{ID: strings.Repeat("8", 32), Key: "containers", StoreID: store.ID, GUID: "8001", Bytes: 32 << 20, Role: "data"}
			// Device order belongs to the publication, not zfs list's ordering.
			storage.Volumes = append(storage.Volumes, second, first)
			rows := []string{storageVolumeRow("forge/machines/"+first.ID, first, root.MachineID), storageVolumeRow("forge/machines/"+root.ID, storage.Volumes[0], root.MachineID), storageVolumeRow("forge/machines/"+second.ID, second, root.MachineID)}
			switch kind {
			case "missing":
				rows = rows[:2]
			case "extra":
				foreign := first
				foreign.ID, foreign.GUID = strings.Repeat("9", 32), "9001"
				rows = append(rows, storageVolumeRow("forge/states/unregistered", foreign, root.MachineID))
			case "duplicate":
				rows = append(rows, rows[0])
			case "moved-lost-tag":
				rows[2] = storageVolumeRow("forge/states/moved", second, "-")
			case "changed-guid":
				changed := first
				changed.GUID = "999999"
				rows[0] = storageVolumeRow("forge/machines/"+first.ID, changed, root.MachineID)
			case "foreign-store":
				changed := first
				changed.StoreID = strings.Repeat("9", 32)
				rows[0] = storageVolumeRow("forge/machines/"+first.ID, changed, root.MachineID)
			case "unrelated":
				foreign := first
				foreign.ID, foreign.GUID = strings.Repeat("9", 32), "9001"
				rows = append(rows, storageVolumeRow("forge/machines/"+foreign.ID, foreign, strings.Repeat("9", 32)))
			case "aliased-guid":
				alias := first
				alias.ID = strings.Repeat("9", 32)
				rows = append(rows, storageVolumeRow("forge/states/alias", alias, "-"))
			}
			replies := append(diskParentFixture(store, path, "machines"), runner.FakeResult{Result: runner.Result{Stdout: []byte(strings.Join(rows, "\n") + "\n")}})
			fake := &runner.Fake{Responses: replies}
			native.storage.runner = fake
			err := native.InspectStorageLayout(t.Context(), store, storageInspection{Storage: storage})
			good := kind == "complete" || kind == "unrelated"
			if good && err != nil || !good && err == nil {
				t.Fatal(kind, err)
			}
			calls, _ := fake.Snapshot()
			last := calls[len(calls)-1]
			if last.Name != "/usr/sbin/zfs" || last.Args[0] != "list" || last.Args[len(last.Args)-1] != "forge" {
				t.Fatal("inventory narrowed to a subtree and could hide moved resources", last)
			}
		})
	}
}

func TestNativeStorageInspectionVerifiesRegisteredCheckpointReaders(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"registered", "unacknowledged", "unregistered", "changed-guid", "changed-snapshot", "duplicate", "moved-lost-tag"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			native, store, template, root, path := diskNativeFixture(t)
			root.Stage = "ready"
			machine := Machine{ID: root.MachineID, Spec: MachineSpec{DiskGiB: 8, ImageSHA256: template.ImageSHA256}}
			source := RootCheckpoint{ID: strings.Repeat("1", 32), RequestID: strings.Repeat("2", 32), Machine: machine, Root: root, Stage: "ready", SnapshotGUID: "9001"}
			reader := checkpointReader{ID: strings.Repeat("3", 32), Purpose: "backup", Source: source, GUID: "8001"}
			name := "forge/states/backup-" + reader.ID
			readerVolume := PersistentVolume{ID: reader.ID, StoreID: store.ID, GUID: "8001", Bytes: root.CapacityBytes, Role: "backup-source"}
			rows := []string{storageVolumeRow("forge/machines/"+root.ID, rootStorage(root).Volumes[0], machine.ID), storageVolumeRow(name, readerVolume, machine.ID)}
			inspection := storageInspection{Storage: rootStorage(root)}
			if kind == "unacknowledged" {
				reader.GUID = ""
			}
			if kind == "changed-guid" {
				reader.GUID = "8999"
			}
			if kind != "unregistered" {
				inspection.Readers = []checkpointReader{reader}
			}
			if kind == "duplicate" {
				rows = append(rows, rows[1])
			}
			if kind == "moved-lost-tag" {
				rows[1] = storageVolumeRow("forge/states/moved", readerVolume, "-")
			}
			replies := append(diskParentFixture(store, path, "machines"), runner.FakeResult{Result: runner.Result{Stdout: []byte(strings.Join(rows, "\n") + "\n")}})
			if kind != "unregistered" && kind != "moved-lost-tag" {
				replies = append(replies, diskParentFixture(store, path, "states")...)
				replies = append(replies, diskPropertiesFixture(map[string]string{"type": "volume", "guid": "8001", "volsize": fmt.Sprint(root.CapacityBytes), "readonly": "off", "origin": "forge/machines/" + root.ID + "@forge-" + source.ID, "sync": "standard", "volmode": "dev", "snapdev": "hidden", "refreservation": "0", storageOwnerProperty: store.ID, storageRoleProperty: "backup-source", diskResourceProperty: reader.ID, diskMachineProperty: machine.ID, diskImageProperty: template.ImageSHA256}))
				marker := "9001"
				if kind == "changed-snapshot" {
					marker = "999999"
				}
				replies = append(replies, diskPropertiesFixture(map[string]string{"dev.fairlycertain.somewhere:backup-snapshot": marker}))
				replies = append(replies, diskParentFixture(store, path, "machines")...)
				replies = append(replies, checkpointProperties(store, source, "9001"))
			}
			fake := &runner.Fake{Responses: replies}
			native.storage.runner = fake
			err := native.InspectStorageLayout(t.Context(), store, inspection)
			good := kind == "registered" || kind == "unacknowledged"
			if good && err != nil || !good && err == nil {
				t.Fatal(kind, err)
			}
			calls, _ := fake.Snapshot()
			for _, call := range calls {
				if call.Args[0] != "get" && call.Args[0] != "list" && call.Args[0] != "status" {
					t.Fatal("passive accounting changed a checkpoint reader", call)
				}
			}
		})
	}
}
