package machined

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestPersistentStorageRefusesUnaccountedLaunchDevices(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"known", "extra-drive", "changed-root", "foreign-machine-record", "foreign-plan-record", "foreign-root-record"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			r, machine, _, _, _ := canaryRegistry(t)
			defer func() { _ = r.Close() }()
			if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("b", 32), 123, false); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "extra-drive", "changed-root", "foreign-machine-record", "foreign-plan-record", "foreign-root-record":
				attempts, err := r.Launches(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				attempt := attempts[0]
				switch change {
				case "foreign-machine-record":
					attempt.MachineID = strings.Repeat("e", 32)
				case "foreign-plan-record":
					attempt.Plan.MachineID = strings.Repeat("e", 32)
				case "foreign-root-record":
					attempt.Plan.Root.MachineID = strings.Repeat("e", 32)
				case "extra-drive":
					attempt.Plan.BootConfig["drives"] = []map[string]any{{"drive_id": "root", "path_on_host": "/root.disk", "is_root_device": true, "is_read_only": false, "cache_type": "Writeback"}, {"drive_id": "unknown", "path_on_host": "/extra.disk", "is_root_device": false}}
				case "changed-root":
					attempt.Plan.Root.GUID = "999999"
				}
				raw, err := json.Marshal(attempt)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET record=? WHERE id=?", raw, attempt.ID); err != nil {
					t.Fatal(err)
				}
			}
			inventory, err := r.PersistentStorage(t.Context(), machine.ID)
			if change == "known" {
				if err != nil || inventory.MachineID != machine.ID || len(inventory.Volumes) != 1 || inventory.Volumes[0].Role != "root" {
					t.Fatal(inventory, err)
				}
			} else if !errors.Is(err, ErrPersistentStorage) {
				t.Fatalf("unaccounted layout %s accepted: %v", change, err)
			}
		})
	}
}
func TestNativePersistentStorageIncludesAllMachineTaggedVolumes(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"root", "extra", "nested", "bad-row"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			native, store, _, root, path := diskNativeFixture(t)
			machine := Machine{ID: root.MachineID}
			name, _ := rootVolumeName("", root)
			output := name + "\t" + root.GUID + "\t8589934592\t" + store.ID + "\t" + root.ID + "\troot\t" + machine.ID + "\n"
			switch change {
			case "extra":
				output += "forge/machines/" + strings.Repeat("4", 32) + "\t202\t512\t" + store.ID + "\t" + strings.Repeat("4", 32) + "\tdata\t" + machine.ID + "\n"
			case "nested":
				output += name + "/hidden\t202\t512\t" + store.ID + "\tunknown\tdata\t-\n"
			case "bad-row":
				output += "unbounded malformed list\n"
			}
			responses := append(diskParentFixture(store, path, "machines"), runner.FakeResult{Result: runner.Result{Stdout: []byte(output)}})
			native.storage.runner = &runner.Fake{Responses: responses}
			err := native.InspectStorageLayout(t.Context(), store, storageInspection{Storage: rootStorage(root)})
			if change == "root" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatalf("ignored %s device", change)
			}
		})
	}
}

func TestPersistentStorageProtocolReturnsConflictOnErrPersistentStorage(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("b", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	attempts, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	attempt := attempts[0]
	attempt.Plan.Root.GUID = "999999"
	raw, err := json.Marshal(attempt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET record=? WHERE id=?", raw, attempt.ID); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/machines/"+machine.ID+"/persistent-storage", nil)
	req.Header.Set(protocolHeader, strconv.Itoa(ProtocolVersion))
	req = req.WithContext(context.WithValue(req.Context(), peerKey{}, uint32(123)))
	rec := httptest.NewRecorder()
	runtimeHandler(r).ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d (%s)", rec.Code, http.StatusConflict, rec.Body.String())
	}
	var apiErr apiError
	if err := json.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil {
		t.Fatal(err)
	}
	if apiErr.Code != "portable-export-incomplete" {
		t.Fatalf("code = %q, want %q", apiErr.Code, "portable-export-incomplete")
	}
}
