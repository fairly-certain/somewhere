package machined

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestSelectedLaunchReviewUnixDerivesTheSameDrivesAsExecution(t *testing.T) {
	t.Parallel()
	r, machine, disks, directory, volumes := storageLayoutFixture(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.ReviewLaunch(t.Context(), machine.ID, true); err == nil {
		t.Fatal("unpublished staged storage disappeared from the review")
	}
	q := StorageLayoutRequest{RequestID: strings.Repeat("3", 32), DataVolumeIDs: []string{volumes[1].ID, volumes[0].ID}}
	layout, err := client.PublishStorageLayout(t.Context(), machine.ID, q)
	if err != nil {
		t.Fatal(err)
	}
	var before int
	if err := r.db.QueryRowContext(t.Context(), "SELECT total_changes()").Scan(&before); err != nil {
		t.Fatal(err)
	}
	physical := r.launcher.(*launchHostDouble)
	network := r.network.(*networkHostDouble)
	creates := network.creates
	review, err := client.ReviewLaunch(t.Context(), machine.ID, true)
	if err != nil || review.StorageLayout == nil || !reflect.DeepEqual(*review.StorageLayout, layout) || review.Network == nil {
		t.Fatal("review did not bind the published complete selection", review, err)
	}
	raw, err := json.Marshal(review.BootConfig["drives"])
	if err != nil {
		t.Fatal(err)
	}
	expected := `[{"cache_type":"Writeback","drive_id":"root","is_read_only":false,"is_root_device":true,"path_on_host":"/root.disk"},{"cache_type":"Writeback","drive_id":"data-` + volumes[1].ID + `","is_read_only":false,"is_root_device":false,"path_on_host":"/data-` + volumes[1].ID + `.disk"},{"cache_type":"Writeback","drive_id":"data-` + volumes[0].ID + `","is_read_only":false,"is_root_device":false,"path_on_host":"/data-` + volumes[0].ID + `.disk"}]`
	if string(raw) != expected {
		t.Fatal("guest drive order or jailed mapping differs", string(raw))
	}
	var permissions []string
	for line := range strings.SplitSeq(review.Unit, "\n") {
		if strings.HasPrefix(line, "DeviceAllow=") {
			permissions = append(permissions, line)
		}
	}
	expectedPermissions := []string{"DeviceAllow=/dev/kvm rwm", "DeviceAllow=/dev/net/tun rwm", "DeviceAllow=/dev/userfaultfd m", "DeviceAllow=/dev/zvol/forge/machines/" + review.Root.ID + " rw", "DeviceAllow=/dev/zvol/forge/machines/" + volumes[1].ID + " rw", "DeviceAllow=/dev/zvol/forge/machines/" + volumes[0].ID + " rw"}
	if !reflect.DeepEqual(permissions, expectedPermissions) {
		t.Fatal("device permissions do not match the complete ordered set", permissions)
	}
	if !reflect.DeepEqual(disks.storageInspectionLast.Storage, layout.Storage) {
		t.Fatal("review did not inspect the whole layout", disks.storageInspectionLast)
	}
	var after int
	if err := r.db.QueryRowContext(t.Context(), "SELECT total_changes()").Scan(&after); err != nil || after != before {
		t.Fatal("read-only review wrote registry state", before, after, err)
	}
	if physical.preparations != 0 || physical.activations != 0 || network.creates != creates {
		t.Fatal("review prepared or activated native resources")
	}
	if _, err := os.Stat(filepath.Join(directory, "j")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("review created a jail", err)
	}

	boot, err := client.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("4", 32), true)
	if err != nil || boot.Stage != "running" || canonicalLaunchJSON(boot.Plan.BootConfig["drives"]) != canonicalLaunchJSON(review.BootConfig["drives"]) {
		t.Fatal("bootstrap execution differs from the complete reviewed drive set", boot, err)
	}
	if _, err := client.StopBootstrapCanary(t.Context(), machine.ID, true); err != nil {
		t.Fatal(err)
	}
	cold, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("5", 32))
	if err != nil || cold.Stage != "running" || cold.Plan.StorageLayout == nil || cold.Plan.StorageLayout.ID != layout.ID {
		t.Fatal("ordinary cold execution lost the selected layout", cold, err)
	}
	if _, err := client.StopMachine(t.Context(), machine.ID, true); err != nil {
		t.Fatal(err)
	}
	launches, err := r.Launches(t.Context())
	if err != nil || len(launches) != 2 || physical.preparations != 2 || physical.activations != 2 {
		t.Fatal("complete storage execution lost its durable generations", launches, err)
	}
	q.RequestID, q.ExpectedLayoutID = strings.Repeat("6", 32), layout.ID
	q.DataVolumeIDs = []string{volumes[0].ID, volumes[1].ID}
	next, err := client.PublishStorageLayout(t.Context(), machine.ID, q)
	if err != nil {
		t.Fatal(err)
	}
	current, err := client.ReviewLaunch(t.Context(), machine.ID, false)
	if err != nil || current.StorageLayout == nil || current.StorageLayout.ID != next.ID || current.StorageLayout.Storage.Volumes[1].ID != volumes[0].ID {
		t.Fatal("review reused an obsolete selection", current, err)
	}
	if review.StorageLayout.ID != layout.ID || review.StorageLayout.Storage.Volumes[1].ID != volumes[1].ID {
		t.Fatal("later selection mutated the earlier review")
	}
}

func TestSelectedLaunchReviewRefusesIncompleteOrChangedPhysicalSet(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"missing", "replaced", "readonly", "origin", "native-inventory", "new-candidate"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, machine, disks, _, volumes := storageLayoutFixture(t)
			defer func() { _ = r.Close() }()
			layout, err := r.PublishStorageLayout(t.Context(), machine.ID, StorageLayoutRequest{RequestID: strings.Repeat("3", 32), DataVolumeIDs: []string{volumes[0].ID, volumes[1].ID}}, 123)
			if err != nil {
				t.Fatal(err)
			}
			actual := disks.data[volumes[1].ID]
			switch name {
			case "missing":
				delete(disks.data, volumes[1].ID)
			case "replaced":
				actual.GUID = "998877"
				disks.data[volumes[1].ID] = actual
			case "readonly":
				actual.Readonly = true
				disks.data[volumes[1].ID] = actual
			case "origin":
				actual.OriginGUID = "998877"
				disks.data[volumes[1].ID] = actual
			case "native-inventory":
				disks.storageInspectionError = errors.New("unregistered owned device")
			case "new-candidate":
				if _, err := r.PrepareDataVolume(t.Context(), machine.ID, DataVolumeRequest{RequestID: strings.Repeat("4", 32), Key: "later", CapacityBytes: 32 << 20}, 123); err != nil {
					t.Fatal(err)
				}
			}
			client := registryTestClient(t, r)
			defer client.Close()
			var before, after int
			if err := r.db.QueryRowContext(t.Context(), "SELECT total_changes()").Scan(&before); err != nil {
				t.Fatal(err)
			}
			if _, err := client.ReviewLaunch(t.Context(), machine.ID, false); err == nil {
				t.Fatal("review accepted incomplete or changed storage", name)
			}
			if err := r.db.QueryRowContext(t.Context(), "SELECT total_changes()").Scan(&after); err != nil || before != after {
				t.Fatal("failed review repaired persistent state", before, after, err)
			}
			head, err := client.StorageHead(t.Context(), machine.ID)
			if err != nil || head.Layout == nil || !reflect.DeepEqual(*head.Layout, layout) {
				t.Fatal("failed review replaced its published evidence", head, err)
			}
		})
	}
}

func TestRootOnlyLaunchCannotClaimACompleteStorageLayout(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _, _, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	attempt, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("1", 32), 123, false)
	if err != nil || attempt.Stage != "running" {
		t.Fatal(err)
	}
	attempt, err = r.StopBootstrapCanary(t.Context(), machine.ID, true, 123)
	if err != nil {
		t.Fatal(err)
	}
	native := nativeLauncher{directory: directory}
	if err := native.validate(attempt); err != nil {
		t.Fatal("control attempt was invalid before adding a review-only layout", err)
	}
	var volumes []string
	for i, key := range []string{"database", "containers"} {
		v, err := r.PrepareDataVolume(t.Context(), machine.ID, DataVolumeRequest{RequestID: strings.Repeat(string(rune('2'+i)), 32), Key: key, CapacityBytes: 32 << 20}, 123)
		if err != nil {
			t.Fatal(err)
		}
		volumes = append(volumes, v.ID)
	}
	layout, err := r.PublishStorageLayout(t.Context(), machine.ID, StorageLayoutRequest{RequestID: strings.Repeat("4", 32), DataVolumeIDs: volumes}, 123)
	if err != nil {
		t.Fatal(err)
	}
	attempt.Plan.StorageLayout = &layout
	if err := r.saveLaunch(t.Context(), attempt, false); !errors.Is(err, ErrLaunchConflict) {
		t.Fatal("a preview became an executable receipt", err)
	}
	if err := native.validate(attempt); !errors.Is(err, ErrLaunchConflict) {
		t.Fatal("native execution accepted an unbound storage selection", err)
	}
	original, err := r.Launches(t.Context())
	if err != nil || len(original) != 1 || original[0].Plan.StorageLayout != nil {
		t.Fatal("refused receipt changed launch history", original, err)
	}
	raw, err := json.Marshal(attempt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET record=? WHERE id=?", raw, attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Launches(t.Context()); !errors.Is(err, ErrLaunchConflict) {
		t.Fatal("history accepted an unbound selected layout", err)
	}
}

// The server and registry remain real. Mutate only responses in transit so the
// client must reject an internally inconsistent review from a mixed-version peer.
func TestSelectedLaunchReviewClientRejectsChangedWireContract(t *testing.T) {
	r, machine, _, _, volumes := storageLayoutFixture(t)
	defer func() { _ = r.Close() }()
	layout, err := r.PublishStorageLayout(t.Context(), machine.ID, StorageLayoutRequest{RequestID: strings.Repeat("3", 32), DataVolumeIDs: []string{volumes[0].ID, volumes[1].ID}}, 123)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"control", "capability", "root-guid", "drive-path", "drive-order", "extra-drive"} {
		t.Run(kind, func(t *testing.T) {
			client := registryTestClient(t, r)
			defer client.Close()
			client.http.Transport = runtimeResponseTransport{base: client.http.Transport, change: func(q *http.Request, response *http.Response) error {
				if q.URL.Path == "/v1/status" && kind == "capability" {
					var status Status
					if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
						return err
					}
					status.Capabilities = slices.DeleteFunc(status.Capabilities, func(s string) bool { return s == storageLayoutReviewCapability })
					return replaceRuntimeResponse(response, status)
				}
				if !strings.HasSuffix(q.URL.Path, "/launch-review") {
					return nil
				}
				var review LaunchReview
				if err := json.NewDecoder(response.Body).Decode(&review); err != nil {
					return err
				}
				drives := review.BootConfig["drives"].([]any)
				switch kind {
				case "root-guid":
					review.StorageLayout.Storage.Volumes[0].GUID = "998877"
				case "drive-path":
					drives[1].(map[string]any)["path_on_host"] = "/root.disk"
				case "drive-order":
					drives[1], drives[2] = drives[2], drives[1]
				case "extra-drive":
					review.BootConfig["drives"] = append(drives, drives[1])
				}
				return replaceRuntimeResponse(response, review)
			}}
			review, err := client.ReviewLaunch(t.Context(), machine.ID, false)
			if kind == "control" {
				if err != nil || review.StorageLayout == nil || review.StorageLayout.ID != layout.ID {
					t.Fatal("unmodified response failed its real handshake", review, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "inconsistent storage layout review") {
				t.Fatal("client accepted a changed storage contract", kind, err)
			}
		})
	}
}
