package machined

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

func diskPropertiesFixture(values map[string]string) runner.FakeResult {
	var output strings.Builder
	for key, value := range values {
		fmt.Fprintf(&output, "%s\t%s\tlocal\n", key, value)
	}
	return runner.FakeResult{Result: runner.Result{Stdout: []byte(output.String())}}
}
func diskParentFixture(store StoragePool, path, role string) []runner.FakeResult {
	return []runner.FakeResult{poolListFixture(store.GUID), poolPropertiesFixture(store.ID, "local"), poolTopologyFixture(path, false), diskPropertiesFixture(map[string]string{"guid": store.Datasets[role], storageOwnerProperty: store.ID, storageRoleProperty: role, "type": "filesystem", "readonly": "off"})}
}
func diskVolumeFixture(store StoragePool, template ImageTemplate, root RootDisk, size int64, readonly bool) runner.FakeResult {
	role, resource, guid, machine, origin := "image", template.ID, template.GUID, "-", "-"
	if root.ID != "" {
		role, resource, guid, machine, origin = "root", root.ID, root.GUID, root.MachineID, "forge/images/"+template.ID+"@bootstrap"
	}
	ro := "off"
	if readonly {
		ro = "on"
	}
	return diskPropertiesFixture(map[string]string{"type": "volume", "guid": guid, "volsize": fmt.Sprint(size), "readonly": ro, "origin": origin, "sync": "standard", "volmode": "dev", "snapdev": "hidden", "refreservation": "0", storageOwnerProperty: store.ID, storageRoleProperty: role, diskResourceProperty: resource, diskImageProperty: template.ImageSHA256, diskMachineProperty: machine})
}
func diskSnapshotFixture(store StoragePool, template ImageTemplate) runner.FakeResult {
	return diskPropertiesFixture(map[string]string{"type": "snapshot", "guid": template.SnapshotGUID, storageOwnerProperty: store.ID, storageRoleProperty: "image-snapshot", diskResourceProperty: template.ID, diskImageProperty: template.ImageSHA256})
}
func diskNativeFixture(t *testing.T) (nativeDisks, StoragePool, ImageTemplate, RootDisk, string) {
	t.Helper()
	storage, store, path := nativeStorageFixture(t)
	store.GUID = "101"
	store.Stage = "ready"
	store.Datasets = map[string]string{"images": "102", "machines": "103", "states": "104"}
	template := ImageTemplate{ID: strings.Repeat("b", 32), StoreID: store.ID, ImageSHA256: strings.Repeat("c", 64), CapacityBytes: 16384, GUID: "201", SnapshotGUID: "301", Stage: "ready", Source: runtimeimage.File{Path: "rootfs.ext4", Bytes: 4096, SHA256: strings.Repeat("d", 64)}}
	root := RootDisk{ID: strings.Repeat("e", 32), MachineID: strings.Repeat("f", 32), TemplateID: template.ID, StoreID: store.ID, CapacityBytes: 8 << 30, GUID: "1001", OriginGUID: "301", Stage: "cloned"}
	return nativeDisks{storage: storage}, store, template, root, path
}

func TestNativeRootExpansionBindsGUIDAndNeverShrinksOrResets(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"grow", "already-grown", "oversized", "readonly", "changed-guid", "changed-origin"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			native, store, template, root, path := diskNativeFixture(t)
			actualSize := template.CapacityBytes
			actualRoot := root
			actualTemplate := template
			switch scenario {
			case "already-grown":
				actualSize = root.CapacityBytes
			case "oversized":
				actualSize = root.CapacityBytes + 16384
			case "changed-guid":
				actualRoot.GUID = "999"
			case "changed-origin":
				actualTemplate.SnapshotGUID = "999"
			}
			responses := diskParentFixture(store, path, "machines")
			responses = append(responses, diskVolumeFixture(store, template, actualRoot, actualSize, scenario == "readonly"), diskSnapshotFixture(store, actualTemplate))
			if scenario == "grow" {
				responses = append(responses, runner.FakeResult{})
			}
			if scenario == "grow" || scenario == "already-grown" {
				responses = append(responses, runner.FakeResult{}, diskVolumeFixture(store, template, root, root.CapacityBytes, false), diskSnapshotFixture(store, template))
			}
			fake := &runner.Fake{Responses: responses}
			native.storage.runner = fake
			observed, err := native.GrowRoot(t.Context(), store, diskOrigin{ImageTemplate: template}, root)
			good := scenario == "grow" || scenario == "already-grown"
			if good && (err != nil || observed.Bytes != root.CapacityBytes || observed.GUID != root.GUID) {
				t.Fatalf("checked expansion: %+v %v", observed, err)
			}
			if !good && err == nil {
				t.Fatal("unsafe expansion reported success")
			}
			calls, _ := fake.Snapshot()
			sets := 0
			for _, call := range calls {
				if call.Args[0] == "set" {
					sets++
					want := []string{"set", fmt.Sprintf("volsize=%d", root.CapacityBytes), "forge/machines/" + root.ID}
					if !reflect.DeepEqual(call.Args, want) {
						t.Fatalf("expansion changed another target or property: %+v", call)
					}
				} else if call.Args[0] != "get" && call.Args[0] != "list" && call.Args[0] != "status" && call.Args[0] != "sync" {
					t.Fatalf("expansion ran another mutation: %+v", call)
				}
			}
			wantSets := 0
			if scenario == "grow" {
				wantSets = 1
			}
			if sets != wantSets {
				t.Fatalf("idempotent or rejected expansion wrote properties: %d", sets)
			}
		})
	}
}

func TestNativeImageCreationUsesOwnedSparseUnpartitionedVolume(t *testing.T) {
	t.Parallel()
	native, store, template, _, path := diskNativeFixture(t)
	requireNativeDiskHeadroom(t, native, 16384)
	template.Stage = "planned"
	responses := diskParentFixture(store, path, "images")
	responses = append(responses, runner.FakeResult{Result: runner.Result{Stdout: []byte("forge\nforge/images\nforge/machines\nforge/states\n")}}, diskPropertiesFixture(map[string]string{"available": "8589934592"}), runner.FakeResult{}, diskVolumeFixture(store, template, RootDisk{}, template.CapacityBytes, false))
	fake := &runner.Fake{Responses: responses}
	native.storage.runner = fake
	observation, err := native.CreateTemplate(t.Context(), store, template)
	if err != nil || observation.GUID != template.GUID || observation.Bytes != template.CapacityBytes {
		t.Fatalf("image creation contract: %+v %v", observation, err)
	}
	calls, _ := fake.Snapshot()
	want := []string{"create", "-s", "-b", "16384", "-V", "16384", "-o", storageOwnerProperty + "=" + store.ID, "-o", storageRoleProperty + "=image", "-o", diskResourceProperty + "=" + template.ID, "-o", diskImageProperty + "=" + template.ImageSHA256, "-o", "sync=standard", "-o", "volmode=dev", "-o", "snapdev=hidden", "forge/images/" + template.ID}
	if !reflect.DeepEqual(calls[6].Args, want) {
		t.Fatalf("image creation widened device or ownership policy: %+v", calls[6])
	}
}

func TestNativeCandidateCloneBindsImmediateSnapshotAndGenerationMarker(t *testing.T) {
	t.Parallel()
	for _, damage := range []string{"none", "bootstrap-origin", "generation-marker"} {
		t.Run(damage, func(t *testing.T) {
			t.Parallel()
			native, store, template, sourceRoot, path := diskNativeFixture(t)
			requireNativeDiskHeadroom(t, native, 0)
			sourceRoot.Stage = "ready"
			cp := RootCheckpoint{ID: strings.Repeat("a", 32), RequestID: strings.Repeat("a", 32), Machine: Machine{ID: sourceRoot.MachineID, Spec: MachineSpec{DiskGiB: 8, ImageSHA256: template.ImageSHA256}}, Root: sourceRoot, Stage: "ready", SnapshotGUID: "9001"}
			origin := diskOrigin{ImageTemplate: template, GenerationID: strings.Repeat("d", 32), Checkpoint: &cp}
			destination := RootDisk{ID: strings.Repeat("9", 32), MachineID: strings.Repeat("8", 32), StoreID: store.ID, TemplateID: template.ID, GenerationID: origin.GenerationID, CapacityBytes: 12 << 30, OriginGUID: cp.SnapshotGUID, Stage: "planned", GUID: "1002"}
			responses := diskParentFixture(store, path, "images")
			responses = append(responses, diskVolumeFixture(store, template, RootDisk{}, template.CapacityBytes, true), diskSnapshotFixture(store, template))
			responses = append(responses, diskParentFixture(store, path, "machines")...)
			responses = append(responses, checkpointProperties(store, cp, cp.SnapshotGUID))
			responses = append(responses, diskParentFixture(store, path, "machines")...)
			responses = append(responses, runner.FakeResult{Result: runner.Result{Stdout: []byte("forge\nforge/images\nforge/machines\nforge/states\n")}}, diskPropertiesFixture(map[string]string{"available": "8589934592"}), runner.FakeResult{})
			volume := diskVolumeFixture(store, template, destination, sourceRoot.CapacityBytes, false)
			source := "forge/machines/" + sourceRoot.ID + "@forge-" + cp.ID
			if damage != "bootstrap-origin" {
				volume.Result.Stdout = []byte(strings.ReplaceAll(string(volume.Result.Stdout), "forge/images/"+template.ID+"@bootstrap", source))
			}
			marker := origin.GenerationID
			if damage == "generation-marker" {
				marker = strings.Repeat("f", 32)
			}
			responses = append(responses, volume, diskPropertiesFixture(map[string]string{diskGenerationProperty: marker}))
			responses = append(responses, diskParentFixture(store, path, "machines")...)
			responses = append(responses, checkpointProperties(store, cp, cp.SnapshotGUID))
			fake := &runner.Fake{Responses: responses}
			native.storage.runner = fake
			observed, err := native.CloneRoot(t.Context(), store, origin, destination)
			if damage == "none" {
				if err != nil || observed.OriginGUID != cp.SnapshotGUID || observed.Bytes != sourceRoot.CapacityBytes {
					t.Fatal("candidate clone lost source", observed, err)
				}
			} else if err == nil {
				t.Fatal("candidate clone accepted changed physical provenance", damage)
			}
			calls, _ := fake.Snapshot()
			clones := 0
			for _, call := range calls {
				if call.Args[0] == "clone" {
					clones++
					if call.Args[len(call.Args)-2] != source {
						t.Fatal("clone selected bootstrap or another snapshot", call.Args)
					}
					for _, arg := range call.Args {
						if strings.HasPrefix(arg, "readonly=") {
							t.Fatal("clone reintroduced ZFS creation race", call.Args)
						}
					}
				}
			}
			if clones != 1 {
				t.Fatal("unexpected native clone count", clones)
			}
		})
	}
}

// readonly must come from the checked writable parent. Passing it alongside
// volmode can race minor removal inside ZFS (openzfs/zfs#19269).
func TestNativeRootCloneDoesNotRaceReadonlyWithMinorCreation(t *testing.T) {
	t.Parallel()
	for _, readonly := range []bool{false, true} {
		t.Run(fmt.Sprintf("readonly-%t", readonly), func(t *testing.T) {
			t.Parallel()
			native, store, template, root, path := diskNativeFixture(t)
			requireNativeDiskHeadroom(t, native, 0)
			root.Stage = "planned"
			responses := diskParentFixture(store, path, "images")
			responses = append(responses, diskVolumeFixture(store, template, RootDisk{}, template.CapacityBytes, true), diskSnapshotFixture(store, template))
			responses = append(responses, diskParentFixture(store, path, "machines")...)
			responses = append(responses, runner.FakeResult{Result: runner.Result{Stdout: []byte("forge\nforge/images\nforge/machines\nforge/states\n")}}, diskPropertiesFixture(map[string]string{"available": "8589934592"}), runner.FakeResult{}, diskVolumeFixture(store, template, root, template.CapacityBytes, readonly), diskSnapshotFixture(store, template))
			fake := &runner.Fake{Responses: responses}
			native.storage.runner = fake
			observed, err := native.CloneRoot(t.Context(), store, diskOrigin{ImageTemplate: template}, root)
			if readonly {
				if err == nil {
					t.Fatal("read-only clone was accepted as writable")
				}
				return
			}
			if err != nil || observed.GUID != root.GUID || observed.Readonly || observed.OriginGUID != template.SnapshotGUID {
				t.Fatalf("writable clone from sealed source: %+v %v", observed, err)
			}
			calls, _ := fake.Snapshot()
			clones := 0
			for _, call := range calls {
				if call.Args[0] == "clone" {
					clones++
					for _, arg := range call.Args {
						if strings.HasPrefix(arg, "readonly=") {
							t.Fatalf("clone races readonly with volmode during minor creation: %v", call.Args)
						}
					}
				}
			}
			if clones != 1 {
				t.Fatalf("expected one clone, got %d", clones)
			}
		})
	}
}

func requireNativeDiskHeadroom(t *testing.T, native nativeDisks, bytes uint64) {
	t.Helper()
	available, err := storageAvailable(native.storage.directory)
	if err != nil {
		t.Fatal(err)
	}
	if available < 64<<30+bytes {
		t.Skip("native command contract also checks actual host headroom")
	}
}
