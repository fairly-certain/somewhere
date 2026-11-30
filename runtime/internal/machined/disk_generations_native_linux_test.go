package machined

import (
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"reflect"
	"strings"
	"testing"
	"time"
)

func generationNativeFixture(t *testing.T) (nativeDisks, StorageCleanupPlan, DiskGeneration, string) {
	t.Helper()
	native, p, path := cleanupNativeFixture(t)
	p.Checkpoints = nil
	data := dataVolumeFixture(*p.Store, p.Machine.ID)
	p.DataVolumes = []DataVolume{data}
	storage := rootStorage(*p.Root)
	storage.Layout = 2
	storage.Volumes = append(storage.Volumes, PersistentVolume{ID: data.ID, Role: "data", Key: data.Key, StoreID: data.StoreID, GUID: data.GUID, Bytes: data.CapacityBytes})
	now := time.Date(2026, 10, 30, 18, 0, 0, 0, time.UTC)
	layout := StorageLayout{ID: strings.Repeat("1", 32), MachineID: p.Machine.ID, RequestID: strings.Repeat("2", 32), Storage: storage, PublishedAt: now}
	g := DiskGeneration{ID: strings.Repeat("3", 32), Machine: p.Machine, Layout: layout, RequestID: strings.Repeat("4", 32), Stage: "planned", Snapshots: []VolumeCheckpoint{{ID: strings.Repeat("5", 32)}, {ID: strings.Repeat("6", 32)}}, CreatedAt: now, UpdatedAt: now}
	p.DiskGenerations = []DiskGeneration{g}
	return native, p, g, path
}
func generationSnapshotProperties(store StoragePool, g DiskGeneration, index int, changes map[string]string) runner.FakeResult {
	properties := map[string]string{"type": "snapshot", "guid": fmt.Sprint(9001 + index), "volsize": fmt.Sprint(g.Layout.Storage.Volumes[index].Bytes), storageOwnerProperty: store.ID, storageRoleProperty: "volume-checkpoint", diskResourceProperty: g.Snapshots[index].ID, diskMachineProperty: g.Machine.ID, checkpointVolumeProperty: g.Layout.Storage.Volumes[index].GUID, checkpointGenerationProperty: g.ID, checkpointLayoutProperty: g.Layout.ID}
	for k, v := range changes {
		properties[k] = v
	}
	return diskPropertiesFixture(properties)
}
func TestNativeStorageSnapshotCreationAndUnacknowledgedAdoptionPinEveryIdentity(t *testing.T) {
	t.Parallel()
	for _, index := range []int{0, 1} {
		for _, kind := range []string{"create", "adopt", "source-guid", "snapshot-generation", "snapshot-layout", "snapshot-source"} {
			t.Run(fmt.Sprintf("%d-%s", index, kind), func(t *testing.T) {
				t.Parallel()
				native, p, g, path := generationNativeFixture(t)
				store := *p.Store
				name := "forge/machines/" + g.Layout.Storage.Volumes[index].ID + "@forge-" + g.Snapshots[index].ID
				replies := diskParentFixture(store, path, "machines")

				v := g.Layout.Storage.Volumes[index]
				image := g.Machine.Spec.ImageSHA256
				if index == 1 {
					image = "none"
				}
				properties := map[string]string{"type": "volume", "guid": v.GUID, "volsize": fmt.Sprint(v.Bytes), "readonly": "off", "volmode": "dev", "sync": "standard", storageOwnerProperty: store.ID, storageRoleProperty: v.Role, diskResourceProperty: v.ID, diskMachineProperty: g.Machine.ID, diskImageProperty: image}
				if kind == "source-guid" {
					properties["guid"] = "99999"
				}
				source := diskPropertiesFixture(properties)

				replies = append(replies, source)
				list := ""
				if kind != "create" {
					list = name + "\n"
				}
				replies = append(replies, runner.FakeResult{Result: runner.Result{Stdout: []byte(list)}})
				if kind == "create" {
					available, err := storageAvailable(native.storage.directory)
					if err != nil {
						t.Fatal(err)
					}
					if available < 64<<30 {
						t.Skip("native creation also checks actual host headroom")
					}
					replies = append(replies, diskPropertiesFixture(map[string]string{"available": "8589934592"}), runner.FakeResult{})
				}
				replies = append(replies, runner.FakeResult{})
				replies = append(replies, diskParentFixture(store, path, "machines")...)
				changes := map[string]string{}
				switch kind {
				case "snapshot-generation":
					changes[checkpointGenerationProperty] = strings.Repeat("9", 32)
				case "snapshot-layout":
					changes[checkpointLayoutProperty] = strings.Repeat("9", 32)
				case "snapshot-source":
					changes[checkpointVolumeProperty] = "99999"
				}
				replies = append(replies, generationSnapshotProperties(store, g, index, changes))
				fake := &runner.Fake{Responses: replies}
				native.storage.runner = fake
				guid, err := native.CreateStorageSnapshot(t.Context(), store, g, index)
				good := kind == "create" || kind == "adopt"
				if good && (err != nil || guid != fmt.Sprint(9001+index)) || !good && err == nil {
					t.Fatal("snapshot creation or adoption ignored an identity boundary", kind, guid, err)
				}
				calls, _ := fake.Snapshot()
				creates := 0
				for _, call := range calls {
					if len(call.Args) == 0 || call.Args[0] != "snapshot" {
						continue
					}
					creates++
					expected := []string{"snapshot", "-o", storageOwnerProperty + "=" + store.ID, "-o", storageRoleProperty + "=volume-checkpoint", "-o", diskResourceProperty + "=" + g.Snapshots[index].ID, "-o", diskMachineProperty + "=" + g.Machine.ID, "-o", checkpointVolumeProperty + "=" + g.Layout.Storage.Volumes[index].GUID, "-o", checkpointGenerationProperty + "=" + g.ID, "-o", checkpointLayoutProperty + "=" + g.Layout.ID, name}
					if !reflect.DeepEqual(call.Args, expected) || call.Name != "/usr/sbin/zfs" {
						t.Fatal("snapshot command widened the checked member", call)
					}
				}
				if kind == "create" && creates != 1 || kind != "create" && creates != 0 {
					t.Fatal("adoption recreated or mutated a retained snapshot", kind, creates)
				}
			})
		}
	}
}
func generationCleanupReplies(p StorageCleanupPlan, path string, present map[string]bool, consumer bool) []runner.FakeResult {
	replies := diskParentFixture(*p.Store, path, "machines")
	lines := []string{"forge\t101\tfilesystem\t-\t-"}
	rootName := "forge/machines/" + p.Root.ID
	data := p.DataVolumes[0]
	dataName := "forge/machines/" + data.ID
	if present[rootName] {
		lines = append(lines, fmt.Sprintf("%s\t%s\tvolume\t%s\t%s", rootName, p.Root.GUID, p.Machine.ID, p.Root.ID))
	}
	if present[dataName] {
		lines = append(lines, fmt.Sprintf("%s\t%s\tvolume\t%s\t%s", dataName, data.GUID, p.Machine.ID, data.ID))
	}
	g := p.DiskGenerations[0]
	for i, s := range g.Snapshots {
		name := "forge/machines/" + g.Layout.Storage.Volumes[i].ID + "@forge-" + s.ID
		if present[name] {
			lines = append(lines, fmt.Sprintf("%s\t%d\tsnapshot\t%s\t%s", name, 9001+i, p.Machine.ID, s.ID))
		}
	}
	replies = append(replies, networkReplies(strings.Join(lines, "\n")+"\n")...)
	if present[rootName] {
		replies = append(replies, diskVolumeFixture(*p.Store, *p.Template, *p.Root, p.Root.CapacityBytes, false), diskSnapshotFixture(*p.Store, *p.Template), diskPropertiesFixture(map[string]string{"defer_destroy": "off"}))
	}
	if present[dataName] {
		replies = append(replies, dataVolumeProperties(*p.Store, data, nil))
	}
	for i, s := range g.Snapshots {
		name := "forge/machines/" + g.Layout.Storage.Volumes[i].ID + "@forge-" + s.ID
		if !present[name] {
			continue
		}
		replies = append(replies, diskParentFixture(*p.Store, path, "machines")...)
		userrefs := "0"
		if consumer {
			userrefs = "1"
		}
		replies = append(replies, generationSnapshotProperties(*p.Store, g, i, nil), diskPropertiesFixture(map[string]string{"clones": "-", "userrefs": userrefs, "defer_destroy": "off"}))
	}
	return replies
}
func TestNativeDiskGenerationCleanupPinsUnacknowledgedSnapshotsAndRemovesChildrenFirst(t *testing.T) {
	t.Parallel()
	native, p, g, path := generationNativeFixture(t)
	rootName := "forge/machines/" + p.Root.ID
	dataName := "forge/machines/" + p.DataVolumes[0].ID
	rootSnapshot := rootName + "@forge-" + g.Snapshots[0].ID
	dataSnapshot := dataName + "@forge-" + g.Snapshots[1].ID
	present := map[string]bool{rootName: true, dataName: true, rootSnapshot: true, dataSnapshot: true}
	fake := &runner.Fake{Responses: generationCleanupReplies(p, path, present, false)}
	native.storage.runner = fake
	reviewed, err := native.ReviewStorageCleanup(t.Context(), p)
	if err != nil || len(reviewed) != 4 {
		t.Fatal("complete cleanup omitted a generation member", reviewed, err)
	}
	snapshots := 0
	for _, o := range reviewed {
		if o.Role == "volume-checkpoint" {
			snapshots++
			if o.GUID != "9001" && o.GUID != "9002" {
				t.Fatal("unacknowledged snapshot identity was not pinned", o)
			}
		}
	}
	if snapshots != 2 {
		t.Fatal("snapshot set disappeared from cleanup", reviewed)
	}
	native.storage.runner = &runner.Fake{Responses: generationCleanupReplies(p, path, present, true)}
	if _, err := native.ReviewStorageCleanup(t.Context(), p); err == nil {
		t.Fatal("snapshot consumers were ignored")
	}
	order := []string{dataSnapshot, rootSnapshot, dataName, rootName}
	replies := generationCleanupReplies(p, path, present, false)
	for _, name := range order {
		replies = append(replies, generationCleanupReplies(p, path, present, false)...)
		replies = append(replies, runner.FakeResult{})
		delete(present, name)
	}
	replies = append(replies, runner.FakeResult{})
	replies = append(replies, generationCleanupReplies(p, path, present, false)...)
	fake = &runner.Fake{Responses: replies}
	native.storage.runner = fake
	if err := native.RemoveStorageCleanup(t.Context(), p, reviewed); err != nil {
		t.Fatal("complete generation cleanup failed", err)
	}
	calls, _ := fake.Snapshot()
	var removed []string
	for _, call := range calls {
		if len(call.Args) == 0 || call.Args[0] != "destroy" {
			continue
		}
		if len(call.Args) != 2 {
			t.Fatal("cleanup introduced recursive or forced authority", call)
		}
		removed = append(removed, call.Args[1])
	}
	if !reflect.DeepEqual(removed, order) {
		t.Fatal("volume deletion preceded its snapshots or omitted a member", removed)
	}
}
