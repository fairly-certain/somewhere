package machined

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestNativeGenerationReadersPinEachSnapshotAndWritableCloneIdentity(t *testing.T) {
	t.Parallel()
	for _, position := range []int{0, 1} {
		for _, change := range []string{"none", "reader-guid", "origin", "reader-owner", "snapshot-guid", "source-volume", "generation", "layout"} {
			t.Run(fmt.Sprintf("volume-%d-%s", position, change), func(t *testing.T) {
				t.Parallel()
				native, p, g, path := generationNativeFixture(t)
				g.Stage = "ready"
				g.Snapshots[0].GUID, g.Snapshots[1].GUID = "9001", "9002"
				store := *p.Store
				reader := checkpointReader{ID: strings.Repeat("8", 32), Purpose: "backup", Disks: &g, Index: position, GUID: "91001"}
				v := g.Layout.Storage.Volumes[position]
				source := "forge/machines/" + v.ID + "@forge-" + g.Snapshots[position].ID
				properties := map[string]string{"type": "volume", "guid": "91001", "volsize": fmt.Sprint(v.Bytes), "readonly": "off", "origin": source, "sync": "standard", "volmode": "dev", "snapdev": "hidden", "refreservation": "0", storageOwnerProperty: store.ID, storageRoleProperty: "backup-source", diskResourceProperty: reader.ID, diskImageProperty: g.Machine.Spec.ImageSHA256, diskMachineProperty: g.Machine.ID}
				snapshot := map[string]string{}
				switch change {
				case "reader-guid":
					properties["guid"] = "99999"
				case "origin":
					properties["origin"] = "forge/machines/" + v.ID + "@forge-" + strings.Repeat("9", 32)
				case "reader-owner":
					properties[diskMachineProperty] = strings.Repeat("9", 32)
				case "snapshot-guid":
					snapshot["guid"] = "99999"
				case "source-volume":
					snapshot[checkpointVolumeProperty] = "99999"
				case "generation":
					snapshot[checkpointGenerationProperty] = strings.Repeat("9", 32)
				case "layout":
					snapshot[checkpointLayoutProperty] = strings.Repeat("9", 32)
				}
				replies := diskParentFixture(store, path, "states")
				replies = append(replies, diskPropertiesFixture(properties), diskPropertiesFixture(map[string]string{"dev.fairlycertain.somewhere:backup-snapshot": g.Snapshots[position].GUID}))
				replies = append(replies, diskParentFixture(store, path, "machines")...)
				replies = append(replies, generationSnapshotProperties(store, g, position, snapshot))
				fake := &runner.Fake{Responses: replies}
				native.storage.runner = fake
				got, err := native.inspectCheckpointReader(t.Context(), store, reader)
				if change == "none" && (err != nil || got.GUID != "91001" || got.Bytes != v.Bytes) || change != "none" && err == nil {
					t.Fatal("complete reader ignored its selected snapshot or clone identity", position, change, err)
				}
				calls, _ := fake.Snapshot()
				for _, call := range calls {
					if len(call.Args) == 0 || call.Args[0] != "get" && call.Args[0] != "list" && call.Args[0] != "status" {
						t.Fatal("reader inspection performed native mutation", call)
					}
				}
			})
		}
	}
}
