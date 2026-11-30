package machined

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestNativeGenerationClonesBindSourcesAndRecoverExactWritableDestinations(t *testing.T) {
	t.Parallel()
	for _, variant := range []string{"root", "root-candidate", "data"} {
		role := variant
		if variant == "root-candidate" {
			role = "root"
		}
		for _, kind := range []string{"create", "recover", "source-guid", "source-owner", "source-generation", "source-layout", "source-volume", "deferred", "destination-origin", "destination-marker", "destination-candidate"} {
			if kind == "destination-candidate" && variant != "root-candidate" {
				continue
			}
			t.Run(variant+"-"+kind, func(t *testing.T) {
				t.Parallel()
				n, p, g, path := generationNativeFixture(t)
				store := *p.Store
				g.Stage = "ready"
				for i := range g.Snapshots {
					g.Snapshots[i].GUID = fmt.Sprint(9001 + i)
				}
				index := 0
				if role == "data" {
					index = 1
				}
				origin := cloneVolumeOrigin(g, index)
				source := "forge/machines/" + g.Layout.Storage.Volumes[index].ID + "@forge-" + g.Snapshots[index].ID
				destination := "forge/machines/" + strings.Repeat("8", 32)
				changes := map[string]string{"defer_destroy": "off"}
				switch kind {
				case "source-guid":
					changes["guid"] = "999999"
				case "source-owner":
					changes[storageOwnerProperty] = strings.Repeat("0", 32)
				case "source-generation":
					changes[checkpointGenerationProperty] = strings.Repeat("0", 32)
				case "source-layout":
					changes[checkpointLayoutProperty] = strings.Repeat("0", 32)
				case "source-volume":
					changes[checkpointVolumeProperty] = "999999"
				case "deferred":
					changes["defer_destroy"] = "on"
				}
				sourceReplies := func() []runner.FakeResult {
					return append(diskParentFixture(store, path, "machines"), generationSnapshotProperties(store, g, index, changes))
				}
				var replies []runner.FakeResult
				root := *p.Root
				root.ID, root.MachineID, root.GUID, root.Stage, root.OriginGUID, root.CloneSource = strings.Repeat("8", 32), strings.Repeat("9", 32), "", "planned", origin.SnapshotGUID, origin
				template := *p.Template
				candidate := ""
				if variant == "root-candidate" {
					candidate = strings.Repeat("c", 32)
					root.GenerationID = candidate
				}
				if role == "root" {
					replies = append(replies, diskParentFixture(store, path, "images")...)
					replies = append(replies, diskVolumeFixture(store, template, RootDisk{}, template.CapacityBytes, true), diskSnapshotFixture(store, template))
					replies = append(replies, sourceReplies()...)
					replies = append(replies, diskParentFixture(store, path, "machines")...)
				} else {
					replies = append(replies, diskParentFixture(store, path, "machines")...)
					replies = append(replies, sourceReplies()...)
				}
				listed := "forge\nforge/machines\n"
				creates := kind == "create" || strings.HasPrefix(kind, "source-") || kind == "deferred"
				if !creates {
					listed += destination + "\n"
				}
				replies = append(replies, runner.FakeResult{Result: runner.Result{Stdout: []byte(listed)}})
				if creates {
					available, err := storageAvailable(n.storage.directory)
					if err != nil {
						t.Fatal(err)
					}
					if available < 64<<30 {
						t.Skip("native creation also checks actual host headroom")
					}
					replies = append(replies, diskPropertiesFixture(map[string]string{"available": "8589934592"}), runner.FakeResult{})
				}
				markers := map[string]string{cloneGenerationProperty: g.ID, cloneSnapshotProperty: g.Snapshots[index].ID}
				if kind == "destination-marker" {
					markers[cloneSnapshotProperty] = strings.Repeat("0", 32)
				}
				actualOrigin := source
				if kind == "destination-origin" {
					actualOrigin = "forge/machines/foreign@other"
				}
				data := dataVolumeFixture(store, root.MachineID)
				data.ID, data.Stage, data.GUID, data.CloneSource = strings.Repeat("8", 32), "planned", "", origin
				if role == "data" {
					replies = append(replies, runner.FakeResult{})
					replies = append(replies, sourceReplies()...)
					replies = append(replies, diskPropertiesFixture(markers), dataVolumeProperties(store, data, map[string]string{"origin": actualOrigin}))
				} else {
					actual := root
					actual.GUID = "9100"
					values := map[string]string{"type": "volume", "guid": actual.GUID, "volsize": fmt.Sprint(root.CapacityBytes), "readonly": "off", "origin": actualOrigin, "sync": "standard", "volmode": "dev", "snapdev": "hidden", "refreservation": "0", storageOwnerProperty: store.ID, storageRoleProperty: "root", diskResourceProperty: root.ID, diskImageProperty: template.ImageSHA256, diskMachineProperty: root.MachineID}
					replies = append(replies, diskPropertiesFixture(values))
					if candidate != "" {
						value := candidate
						if kind == "destination-candidate" {
							value = g.ID
						}
						replies = append(replies, diskPropertiesFixture(map[string]string{diskGenerationProperty: value}))
					}
					replies = append(replies, diskPropertiesFixture(markers))
					replies = append(replies, sourceReplies()...)
				}
				fake := &runner.Fake{Responses: replies}
				n.storage.runner = fake
				var actual diskVolume
				var err error
				if role == "data" {
					actual, err = n.PrepareDataVolume(t.Context(), store, data)
				} else {
					actual, err = n.CloneRoot(t.Context(), store, diskOrigin{ImageTemplate: template, CloneSource: origin, GenerationID: candidate}, root)
				}
				good := kind == "create" || kind == "recover"
				if good && (err != nil || actual.OriginGUID != origin.SnapshotGUID || actual.Bytes != origin.Bytes || actual.Readonly) || !good && err == nil {
					t.Fatal("native source/destination binding differs", actual, err)
				}
				calls, _ := fake.Snapshot()
				mutations := 0
				for _, call := range calls {
					if len(call.Args) == 0 || call.Args[0] == "get" || call.Args[0] == "list" || call.Args[0] == "status" || call.Args[0] == "sync" {
						continue
					}
					mutations++
					if call.Args[0] != "clone" || call.Args[len(call.Args)-2] != source || call.Args[len(call.Args)-1] != destination || strings.Contains(strings.Join(call.Args, " "), "readonly=") {
						t.Fatal("native mutation widened source, destination or safe properties", call)
					}
					if candidate != "" && !strings.Contains(strings.Join(call.Args, " "), diskGenerationProperty+"="+candidate) {
						t.Fatal("candidate lineage was omitted or aliased to snapshot generation", call)
					}
					for _, property := range []string{storageOwnerProperty + "=" + store.ID, storageRoleProperty + "=" + role, diskResourceProperty + "=" + strings.Repeat("8", 32), diskMachineProperty + "=" + strings.Repeat("9", 32), cloneGenerationProperty + "=" + g.ID, cloneSnapshotProperty + "=" + g.Snapshots[index].ID} {
						if !strings.Contains(strings.Join(call.Args, " "), property) {
							t.Fatal("missing exact local clone ownership", property, call)
						}
					}
				}
				expected := 0
				if kind == "create" {
					expected = 1
				}
				if mutations != expected {
					t.Fatal("source refusal or recovery mutated native storage", mutations, expected)
				}
			})
		}
	}
}
