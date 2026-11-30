package machined

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestCompleteStorageUnixCapturesEveryDiskAndResumesOneBoundRAMPair(t *testing.T) {
	t.Parallel()
	r, machine, disks, directory, q := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	physical := r.launcher.(*launchHostDouble)
	capture := &snapshotHostDouble{physical: physical}
	restore := &resumeHostDouble{physical: physical, failRunReply: true}
	r.snapshots, r.restorer, r.memoryFiles = capture, restore, &memoryCleanupDouble{}
	client := registryTestClient(t, r)
	started, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("5", 32))
	if err != nil || started.Stage != "running" || started.Plan.StorageLayout == nil || started.Plan.StorageLayout.ID != q.LayoutID {
		t.Fatal("complete layout did not reach a durable cold boot", started, err)
	}
	var layout, sha string
	if err := r.db.QueryRowContext(t.Context(), "SELECT storage_layout_id,storage_layout_sha256 FROM launch_attempts WHERE id=?", started.ID).Scan(&layout, &sha); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(started.Plan.StorageLayout)
	if layout != q.LayoutID || sha != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatal("launch did not freeze the complete layout", layout, sha)
	}
	disks.fail = "storage-snapshot"
	suspendRequest := strings.Repeat("6", 32)
	if _, err := client.SuspendMachine(t.Context(), machine.ID, suspendRequest); err == nil || capture.creates != 1 || physical.stops != 1 {
		t.Fatal("unacknowledged disk snapshot did not retain captured RAM", err)
	}
	operations, err := client.Suspensions(t.Context())
	if err != nil || len(operations) != 1 || operations[0].Stage != "checkpointing" || operations[0].Generation != nil {
		t.Fatal("partial disks published a RAM pair", operations, err)
	}
	pending := operations[0]
	groups, err := client.DiskGenerations(t.Context())
	if err != nil || len(groups) != 1 || groups[0].SuspensionID != pending.ID || groups[0].Stage != "planned" || len(groups[0].Snapshots) != 3 {
		t.Fatal("suspension did not own every disk intent", groups, err)
	}
	var roots, pairs int
	if err := r.db.QueryRowContext(t.Context(), "SELECT (SELECT count(*) FROM root_checkpoints),(SELECT count(*) FROM saved_generations)").Scan(&roots, &pairs); err != nil || roots != 0 || pairs != 0 {
		t.Fatal("partial set invented a root-only or saved receipt", roots, pairs, err)
	}
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("7", 32)); err == nil {
		t.Fatal("an incomplete disk/RAM pair released writer exclusion")
	}
	owned := DiskGenerationRequest{RequestID: pending.CheckpointRequestID, LayoutID: q.LayoutID}
	if _, err := client.CheckpointStorage(t.Context(), machine.ID, owned); err == nil {
		t.Fatal("standalone checkpoint request acquired suspension-owned progress")
	}
	disks.fail = ""
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_complete_pair BEFORE INSERT ON saved_generations BEGIN SELECT RAISE(ABORT,'pair acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SuspendMachine(t.Context(), machine.ID, suspendRequest); err == nil || capture.creates != 1 || disks.storageSnapshotCreates != 3 {
		t.Fatal("failed pair publication lost or repeated a producer", err)
	}
	groups, err = client.DiskGenerations(t.Context())
	if err != nil || groups[0].Stage != "ready" {
		t.Fatal("complete disk set was not retained independently of RAM publication", groups, err)
	}
	network, dns, firewall := r.network, r.networkServices, r.firewall
	identities, storage, resolver, memory := r.identities, r.storage, r.resolver, r.memoryFiles
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.network, r.networkServices, r.firewall, r.identities, r.storage, r.resolver, r.diskHost, r.snapshots, r.restorer, r.memoryFiles = physical, network, dns, firewall, identities, storage, resolver, disks, capture, restore, memory
	client = registryTestClient(t, r)
	defer client.Close()
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_complete_pair"); err != nil {
		t.Fatal(err)
	}
	transport := client.http.Transport
	client.http.Transport = runtimeResponseTransport{base: transport, change: func(q *http.Request, response *http.Response) error {
		if q.Method == http.MethodPost && strings.HasSuffix(q.URL.Path, "/suspend") && response.StatusCode == http.StatusOK {
			return io.ErrUnexpectedEOF
		}
		return nil
	}}
	if _, err := client.SuspendMachine(t.Context(), machine.ID, suspendRequest); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("complete pair publication reply was not lost", err)
	}
	client.http.Transport = transport
	saved, err := client.SuspendMachine(t.Context(), machine.ID, suspendRequest)
	if err != nil || saved.Generation == nil || saved.Generation.Disks == nil || saved.Generation.Checkpoint != (RootCheckpoint{}) || saved.Generation.Artifacts.Format != 2 || saved.Generation.Artifacts.Compatibility.StorageSHA256 != sha {
		t.Fatal("restarted suspension did not recover the complete RAM pair", saved, err)
	}
	var checkpoint, diskID sql.NullString
	if err := r.db.QueryRowContext(t.Context(), "SELECT checkpoint_id,disk_generation_id FROM saved_generations WHERE id=?", saved.ID).Scan(&checkpoint, &diskID); err != nil || checkpoint.Valid || !diskID.Valid || diskID.String != groups[0].ID {
		t.Fatal("saved pair lacks its complete relational disk reference", checkpoint, diskID, err)
	}
	if _, err := client.CheckpointStorage(t.Context(), machine.ID, owned); err == nil {
		t.Fatal("public checkpoint replay stole completed suspension ownership")
	}
	resumeRequest := strings.Repeat("8", 32)
	if _, err := client.ResumeMachine(t.Context(), machine.ID, resumeRequest); err == nil || restore.loads != 1 || restore.runs != 1 {
		t.Fatal("CPU execution acknowledgement was not lost after one restore", err)
	}
	restored, err := client.ResumeMachine(t.Context(), machine.ID, resumeRequest)
	if err != nil || restored.Stage != "ready" || restored.Result == nil || restored.Result.Plan.StorageLayout == nil || !reflect.DeepEqual(*restored.Result.Plan.StorageLayout, *started.Plan.StorageLayout) || restore.loads != 1 || restore.runs != 1 || disks.storageVerifications < 3 {
		t.Fatal("resume did not recover one complete storage lineage", restored, err)
	}
	var authority int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machine_resume_authorities WHERE generation_id=?", saved.ID).Scan(&authority); err != nil || authority != 1 {
		t.Fatal("complete RAM pair has ambiguous execution ownership", authority, err)
	}
	if _, err := client.ResumeMachine(t.Context(), machine.ID, strings.Repeat("9", 32)); err == nil || restore.runs != 1 {
		t.Fatal("another request replayed consumed RAM")
	}
	if _, err := client.DestroyMachine(t.Context(), machine.ID, strings.Repeat("a", 32), true); err != nil {
		t.Fatal("complete storage and memory lineage could not retire", err)
	}
	if len(disks.roots) != 0 || len(disks.data) != 0 || len(disks.storageSnapshots) != 0 {
		t.Fatal("destruction omitted an attached volume or paired snapshot")
	}
	history, err := client.Suspensions(t.Context())
	if err != nil || len(history) != 1 || !reflect.DeepEqual(history[0].Generation, saved.Generation) {
		t.Fatal("retirement rewrote the saved generation", history, err)
	}
}

func TestCompleteLaunchLayoutDigestAndSelectionRemainImmutable(t *testing.T) {
	t.Parallel()
	r, machine, _, _, q := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	head, err := r.StorageHead(t.Context(), machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	first := *head.Layout
	second, err := r.PublishStorageLayout(t.Context(), machine.ID, StorageLayoutRequest{RequestID: strings.Repeat("b", 32), ExpectedLayoutID: first.ID, DataVolumeIDs: []string{first.Storage.Volumes[2].ID, first.Storage.Volumes[1].ID}}, 123)
	if err != nil {
		t.Fatal(err)
	}
	a, err := r.StartMachine(t.Context(), machine.ID, q.RequestID, 123)
	if err != nil {
		t.Fatal(err)
	}
	if a.Plan.StorageLayout == nil || a.Plan.StorageLayout.ID != second.ID {
		t.Fatal("cold boot did not use the selected complete layout", a)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	observed, err := client.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal("observations dropped a complete launch's frozen storage binding", err)
	}
	found := false
	for _, item := range observed.Machines {
		if item.Machine.ID == machine.ID && item.AttemptID == a.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("complete launch disappeared from observations")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET storage_layout_id=?,storage_layout_sha256=? WHERE id=?", first.ID, layoutDigest(&first), a.ID); err == nil {
		t.Fatal("an existing launch changed its frozen storage selection")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET storage_layout_sha256=NULL WHERE id=?", a.ID); err == nil {
		t.Fatal("a complete launch lost its digest binding")
	}
	var original []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM launch_attempts WHERE id=?", a.ID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	a.Plan.StorageLayout.Storage.Volumes[1].Key = "changed-key"
	changed, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET record=? WHERE id=?", changed, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Launches(t.Context()); !errors.Is(err, ErrLaunchConflict) {
		t.Fatal("retained launch accepted a changed storage field outside its digest", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET record=? WHERE id=?", original, a.ID); err != nil {
		t.Fatal(err)
	}
	valid, err := r.Launches(t.Context())
	if err != nil || len(valid) != 1 || valid[0].Plan.StorageLayout.ID != second.ID {
		t.Fatal("refused mutation changed the original launch", valid, err)
	}
}

func TestCompleteResumeRefusesAnyChangedVolumeBeforeLoadOrExecution(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"before-preflight", "before-load", "before-run"} {
		for _, position := range []int{0, 1, 2} {
			t.Run(fmt.Sprintf("%s-volume-%d", boundary, position), func(t *testing.T) {
				t.Parallel()
				r, machine, disks, _, _ := diskGenerationFixture(t)
				defer func() { _ = r.Close() }()
				physical := r.launcher.(*launchHostDouble)
				capture := &snapshotHostDouble{physical: physical}
				restore := &resumeHostDouble{physical: physical}
				r.snapshots, r.restorer, r.memoryFiles = capture, restore, &memoryCleanupDouble{}
				client := registryTestClient(t, r)
				defer client.Close()
				if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("5", 32)); err != nil {
					t.Fatal(err)
				}
				saved, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("6", 32))
				if err != nil {
					t.Fatal(err)
				}
				target := saved.Generation.Disks.Layout.Storage.Volumes[position].ID
				disks.savedVolumeChanges = map[string]bool{}
				if boundary == "before-preflight" {
					disks.savedVolumeChanges[target] = true
				}
				restore.hook = func(phase string, _ LaunchAttempt) {
					if boundary == "before-load" && phase == "copy" || boundary == "before-run" && phase == "load" {
						disks.savedVolumeChanges[target] = true
					}
				}
				var before string
				if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM saved_generations WHERE id=?", saved.ID).Scan(&before); err != nil {
					t.Fatal(err)
				}
				if _, err := client.ResumeMachine(t.Context(), machine.ID, strings.Repeat("7", 32)); err == nil {
					t.Fatal("resume accepted a changed member of the disk/RAM pair", boundary, position)
				}
				if boundary == "before-preflight" && (restore.checks != 0 || restore.copies != 0) {
					t.Fatal("changed storage reached native restoration preparation", restore.checks, restore.copies)
				}
				expectedLoads := 0
				if boundary == "before-run" {
					expectedLoads = 1
				}
				if restore.loads != expectedLoads || restore.runs != 0 {
					t.Fatal("changed storage crossed its load or execution boundary", restore.loads, restore.runs)
				}
				var grants int
				var held, after string
				if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machine_resume_authorities WHERE generation_id=?", saved.ID).Scan(&grants); err != nil || grants != 0 {
					t.Fatal("changed storage acquired execution authority", grants, err)
				}
				if err := r.db.QueryRowContext(t.Context(), "SELECT state FROM machine_suspension_allocations WHERE suspension_id=?", saved.ID).Scan(&held); err != nil || held != "held" {
					t.Fatal("changed storage released exclusion", held, err)
				}
				if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM saved_generations WHERE id=?", saved.ID).Scan(&after); err != nil || before != after {
					t.Fatal("failed restore rewrote recovery data", err)
				}
				if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("8", 32)); err == nil {
					t.Fatal("failed all-disk restore fell back to a cold boot")
				}
				if _, err := client.DestroyMachine(t.Context(), machine.ID, strings.Repeat("9", 32), true); err != nil {
					t.Fatal("retained all-disk restore could not transfer to checked destruction", err)
				}
				if len(disks.roots) != 0 || len(disks.data) != 0 || len(disks.storageSnapshots) != 0 {
					t.Fatal("retained restore leaked a disk or snapshot")
				}
			})
		}
	}
}

func TestCompleteStorageDestructionTransfersPartiallyPublishedDiskRAMSets(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"capture-incomplete", "native-unacknowledged", "snapshot-partial", "pair-unpublished"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, machine, disks, _, _ := diskGenerationFixture(t)
			defer func() { _ = r.Close() }()
			physical := r.launcher.(*launchHostDouble)
			r.snapshots = &snapshotHostDouble{physical: physical, failedCapture: kind == "capture-incomplete"}
			r.memoryFiles = &memoryCleanupDouble{}
			client := registryTestClient(t, r)
			defer client.Close()
			if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("5", 32)); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "native-unacknowledged":
				disks.fail = "storage-snapshot"
			case "snapshot-partial":
				disks.storageSnapshotHook = func(_ DiskGeneration, index int) {
					if index == 1 {
						disks.fail = "storage-snapshot-before"
					}
				}
			case "pair-unpublished":
				if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_transfer_pair BEFORE INSERT ON saved_generations BEGIN SELECT RAISE(ABORT,'pair unavailable'); END"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("6", 32)); err == nil {
				t.Fatal("fixture did not retain partial paired state", kind)
			}
			disks.fail = ""
			disks.storageSnapshotHook = nil
			if _, err := client.DestroyMachine(t.Context(), machine.ID, strings.Repeat("7", 32), true); err != nil {
				t.Fatal("partial disk/RAM ownership could not retire", kind, err)
			}
			if len(disks.roots) != 0 || len(disks.data) != 0 || len(disks.storageSnapshots) != 0 {
				t.Fatal("partial pair retirement omitted storage", kind)
			}
		})
	}
}
