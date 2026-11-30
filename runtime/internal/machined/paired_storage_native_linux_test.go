package machined

import (
	"encoding/json"
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"strings"
	"testing"
)

func TestNativeCompleteStorageResumeChecksWritesRemovalsAndSnapshotIdentityOnEveryMember(t *testing.T) {
	t.Parallel()
	for _, position := range []int{0, 1} {
		for _, change := range []string{"none", "intent-log-claim", "writes", "discard", "source-guid", "snapshot-replaced"} {
			t.Run(fmt.Sprintf("volume-%d-%s", position, change), func(t *testing.T) {
				t.Parallel()
				native, p, g, path := generationNativeFixture(t)
				g.Stage = "ready"
				g.Snapshots[0].GUID = "9001"
				g.Snapshots[1].GUID = "9002"
				var replies []runner.FakeResult
				for i, s := range g.Snapshots {
					replies = append(replies, diskParentFixture(*p.Store, path, "machines")...)
					replies = append(replies, generationSnapshotProperties(*p.Store, g, i, nil), runner.FakeResult{})
					current := map[string]string{"guid": g.Layout.Storage.Volumes[i].GUID, "written@forge-" + s.ID: "0", "referenced": "65536"}
					snapshot := map[string]string{"guid": s.GUID, "referenced": "65536"}
					replacement := map[string]string{}
					if i == position {
						switch change {
						case "writes":
							current["written@forge-"+s.ID] = "65536"
						case "intent-log-claim":
							// One metadata block written at pool import, no new guest data.
							current["written@forge-"+s.ID] = "8192"
						case "discard":
							current["referenced"] = "61440"
						case "source-guid":
							current["guid"] = "998877"
						case "snapshot-replaced":
							replacement["guid"] = "998877"
						}
					}
					replies = append(replies, diskPropertiesFixture(current), diskPropertiesFixture(snapshot))
					replies = append(replies, diskParentFixture(*p.Store, path, "machines")...)
					replies = append(replies, generationSnapshotProperties(*p.Store, g, i, replacement))
				}
				fake := &runner.Fake{Responses: replies}
				native.storage.runner = fake
				err := native.VerifyStorageGeneration(t.Context(), *p.Store, g)
				tolerated := change == "none" || change == "intent-log-claim"
				if tolerated && err != nil || !tolerated && err == nil {
					t.Fatal("complete storage verification ignored a changed member", position, change, err)
				}
				calls, _ := fake.Snapshot()
				for _, call := range calls {
					if len(call.Args) == 0 || call.Args[0] != "get" && call.Args[0] != "list" && call.Args[0] != "status" && call.Args[0] != "sync" {
						t.Fatal("resume repaired or rewound a disk during inspection", call)
					}
				}
			})
		}
	}
}

func TestNativeCompleteSnapshotConfigurationRefusesMissingExtraOrChangedDrives(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _ := diskGenerationFixture(t)
	t.Cleanup(func() { _ = r.Close() })
	plan, err := r.ReviewLaunch(t.Context(), machine.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	source := LaunchAttempt{Plan: plan}
	for _, kind := range []string{"complete", "missing", "extra", "order", "path"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			raw, err := json.Marshal(plan.BootConfig)
			if err != nil {
				t.Fatal(err)
			}
			var config map[string]any
			if err := json.Unmarshal(raw, &config); err != nil {
				t.Fatal(err)
			}
			drives := config["drives"].([]any)
			switch kind {
			case "missing":
				config["drives"] = drives[:2]
			case "extra":
				config["drives"] = append(drives, drives[1])
			case "order":
				drives[1], drives[2] = drives[2], drives[1]
			case "path":
				drives[1].(map[string]any)["path_on_host"] = "/root.disk"
			}
			raw, err = json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			err = expectedSnapshotConfig(source, raw)
			if kind == "complete" && err != nil || kind != "complete" && err == nil {
				t.Fatal("snapshot API accepted a different drive set", kind, err)
			}
		})
	}
}

func TestCleanupAcceptsOnlyBlockAliasesDeclaredInTheFrozenLayout(t *testing.T) {
	t.Parallel()
	_, p, g, _ := generationNativeFixture(t)
	a := LaunchAttempt{Plan: LaunchReview{Root: *p.Root, StorageLayout: &g.Layout, Identity: HostIdentity{UID: 12345, GID: 12345}}}
	item := CleanupFileIdentity{Path: "root/data-" + p.DataVolumes[0].ID + ".disk", Kind: "block", UID: 12345, GID: 12345, Mode: 0o600, Rdev: 1793, Inode: 1, Links: 1}
	if err := checkCleanupJailFile(a, item); err != nil {
		t.Fatal("declared private block alias was refused", err)
	}
	item.Path = "root/data-" + strings.Repeat("9", 32) + ".disk"
	if err := checkCleanupJailFile(a, item); err == nil {
		t.Fatal("cleanup accepted an undeclared block alias")
	}
	item.Path = "root/data-" + p.DataVolumes[0].ID + ".disk"
	a.Plan.StorageLayout = nil
	if err := checkCleanupJailFile(a, item); err == nil {
		t.Fatal("a legacy root-only launch acquired data-node removal authority")
	}
}

func TestCompleteSnapshotArtifactsBindTheCapturedStorageLayout(t *testing.T) {
	t.Parallel()
	r, machine, _, _, q := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	a, err := r.StartMachine(t.Context(), machine.ID, q.RequestID, 123)
	if err != nil {
		t.Fatal(err)
	}
	host := &snapshotHostDouble{}
	artifacts, err := host.Capture(t.Context(), a, MemoryCapture{ID: strings.Repeat("a", 32), SuspensionID: strings.Repeat("b", 32)}, nil)
	if err != nil || snapshotArtifactsForSource(a, artifacts) != nil {
		t.Fatal("complete source rejected its captured storage binding", err)
	}
	changed := artifacts
	changed.Compatibility.StorageSHA256 = strings.Repeat("9", 64)
	if err := snapshotArtifactsForSource(a, changed); err == nil {
		t.Fatal("RAM accepted a different complete storage layout")
	}
	changed = artifacts
	changed.Format, changed.Compatibility.StorageSHA256 = 1, ""
	if err := snapshotArtifactsForSource(a, changed); err == nil {
		t.Fatal("complete source accepted a downgraded root-only RAM format")
	}
}
