package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

type suppressLayoutReply struct{ next http.RoundTripper }

func (s suppressLayoutReply) RoundTrip(q *http.Request) (*http.Response, error) {
	response, err := s.next.RoundTrip(q)
	if err == nil && q.Method == http.MethodPost && strings.HasSuffix(q.URL.Path, "/storage-layouts") && response.StatusCode == http.StatusOK {
		_ = response.Body.Close()
		return nil, io.ErrUnexpectedEOF
	}
	return response, err
}

func storageLayoutFixture(t *testing.T) (*Registry, Machine, *diskHostDouble, string, []DataVolume) {
	t.Helper()
	r, machine, _, _, _, _, directory := networkedCanaryRegistry(t)
	var volumes []DataVolume
	for i, key := range []string{"database", "containers"} {
		v, err := r.PrepareDataVolume(t.Context(), machine.ID, DataVolumeRequest{RequestID: strings.Repeat(string(rune('1'+i)), 32), Key: key, CapacityBytes: 32 << 20}, 123)
		if err != nil {
			_ = r.Close()
			t.Fatal(err)
		}
		volumes = append(volumes, v)
	}
	return r, machine, r.diskHost.(*diskHostDouble), directory, volumes
}

func TestStorageLayoutUnixPublishesWholeOrderedSetAndPreservesHistoricalReplay(t *testing.T) {
	t.Parallel()
	r, machine, disks, directory, volumes := storageLayoutFixture(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	q := StorageLayoutRequest{RequestID: strings.Repeat("3", 32), DataVolumeIDs: []string{volumes[1].ID, volumes[0].ID}}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_layout_head BEFORE INSERT ON machine_storage_heads BEGIN SELECT RAISE(ABORT,'head unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PublishStorageLayout(t.Context(), machine.ID, q); err == nil {
		t.Fatal("publication reported success before head acknowledgement")
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT (SELECT count(*) FROM storage_layouts)+(SELECT count(*) FROM storage_layout_members)+(SELECT count(*) FROM machine_storage_heads)").Scan(&count); err != nil || count != 0 {
		t.Fatal("failed head transaction leaked a partial selection", count, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_layout_head"); err != nil {
		t.Fatal(err)
	}
	disks.storageInspectionError = errors.New("native device inventory unavailable")
	if _, err := client.PublishStorageLayout(t.Context(), machine.ID, q); err == nil {
		t.Fatal("publication ignored native inventory refusal")
	}
	disks.storageInspectionError = nil
	transport := client.http.Transport
	client.http.Transport = suppressLayoutReply{next: transport}
	if _, err := client.PublishStorageLayout(t.Context(), machine.ID, q); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("publication reply was not lost after its successful status", err)
	}
	client.http.Transport = transport
	head, err := client.StorageHead(t.Context(), machine.ID)
	if err != nil || head.Layout == nil {
		t.Fatal("lost reply lost the committed selection", head, err)
	}
	first := *head.Layout
	if first.Storage.Layout != 2 || len(first.Storage.Volumes) != 3 || first.Storage.Volumes[0].Role != "root" || first.Storage.Volumes[1].ID != volumes[1].ID || first.Storage.Volumes[2].ID != volumes[0].ID || first.Storage.Volumes[1].Key != "containers" || first.Storage.Volumes[2].Key != "database" {
		t.Fatal("publication lost the requested device order", first, err)
	}
	var rawBefore string
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM storage_layouts WHERE id=?", first.ID).Scan(&rawBefore); err != nil {
		t.Fatal(err)
	}
	inspections := disks.storageInspections
	physical, network, dns, firewall := r.launcher, r.network, r.networkServices, r.firewall
	identities, storage, resolver := r.identities, r.storage, r.resolver
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.network, r.networkServices, r.firewall, r.identities, r.storage, r.resolver, r.diskHost = physical, network, dns, firewall, identities, storage, resolver, disks
	client = registryTestClient(t, r)
	replay, err := client.PublishStorageLayout(t.Context(), machine.ID, q)
	if err != nil || !reflect.DeepEqual(first, replay) || disks.storageInspections != inspections {
		t.Fatal("restart replay changed publication or repeated native inspection", replay, err)
	}
	head, err = client.StorageHead(t.Context(), machine.ID)
	if err != nil || head.Layout == nil || !reflect.DeepEqual(*head.Layout, first) {
		t.Fatal(head, err)
	}
	secondRequest := StorageLayoutRequest{RequestID: strings.Repeat("4", 32), ExpectedLayoutID: first.ID, DataVolumeIDs: []string{volumes[0].ID, volumes[1].ID}}
	second, err := client.PublishStorageLayout(t.Context(), machine.ID, secondRequest)
	if err != nil || second.PreviousLayoutID != first.ID || second.Storage.Volumes[1].ID != volumes[0].ID {
		t.Fatal(second, err)
	}
	inspections = disks.storageInspections
	replay, err = client.PublishStorageLayout(t.Context(), machine.ID, q)
	if err != nil || !reflect.DeepEqual(replay, first) || disks.storageInspections != inspections {
		t.Fatal("historical replay was reinterpreted as a new selection", replay, err)
	}
	head, err = client.StorageHead(t.Context(), machine.ID)
	if err != nil || head.Layout == nil || head.Layout.ID != second.ID {
		t.Fatal("historical replay reset the selected head", head, err)
	}
	changed := q
	changed.ExpectedLayoutID = second.ID
	if _, err := client.PublishStorageLayout(t.Context(), machine.ID, changed); err == nil || disks.storageInspections != inspections {
		t.Fatal("changed request reused an earlier publication", err)
	}
	stale := secondRequest
	stale.RequestID = strings.Repeat("5", 32)
	if _, err := client.PublishStorageLayout(t.Context(), machine.ID, stale); err == nil || disks.storageInspections != inspections {
		t.Fatal("stale head reached native inspection", err)
	}
	// Change the head inside the insert transaction after admission checked it.
	// The conditional update must fail and roll the entire transaction back.
	if _, err := r.db.ExecContext(t.Context(), `CREATE TRIGGER move_layout_head BEFORE INSERT ON storage_layouts BEGIN
UPDATE machine_storage_heads SET layout_id=(SELECT id FROM storage_layouts WHERE machine_id=NEW.machine_id AND previous_layout_id IS NULL) WHERE machine_id=NEW.machine_id;
END`); err != nil {
		t.Fatal(err)
	}
	stale.ExpectedLayoutID = second.ID
	if _, err := client.PublishStorageLayout(t.Context(), machine.ID, stale); err == nil {
		t.Fatal("publication overwrote a head changed after admission")
	}
	head, err = client.StorageHead(t.Context(), machine.ID)
	if err != nil || head.Layout == nil || head.Layout.ID != second.ID {
		t.Fatal("failed comparison did not roll back the head transaction", head, err)
	}
	items, err := client.StorageLayouts(t.Context())
	if err != nil || len(items) != 2 {
		t.Fatal("failed comparison leaked a layout", items, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER move_layout_head"); err != nil {
		t.Fatal(err)
	}
	third, err := client.PublishStorageLayout(t.Context(), machine.ID, stale)
	if err != nil || third.PreviousLayoutID != second.ID {
		t.Fatal(third, err)
	}
	boot, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("6", 32))
	if err != nil || boot.Stage != "running" || boot.Plan.StorageLayout == nil || boot.Plan.StorageLayout.ID != third.ID {
		t.Fatal("execution did not freeze the selected complete layout", boot, err)
	}
	if _, err := client.PersistentStorage(t.Context(), machine.ID); err == nil {
		t.Fatal("publication enabled a partial root-only backup")
	}
	parent := readyNetworkCleanup(t, r, machine)
	if _, err := client.CleanupMachineStorage(t.Context(), parent.ID, strings.Repeat("7", 32)); err != nil || len(disks.roots) != 0 || len(disks.data) != 0 {
		t.Fatal("published references escaped machine storage retirement", err)
	}
	inspections = disks.storageInspections
	replay, err = client.PublishStorageLayout(t.Context(), machine.ID, q)
	if err != nil || !reflect.DeepEqual(replay, first) || disks.storageInspections != inspections {
		t.Fatal("historical receipt could not be read after retirement", replay, err)
	}
	var rawAfter string
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM storage_layouts WHERE id=?", first.ID).Scan(&rawAfter); err != nil || rawBefore != rawAfter {
		t.Fatal("later publication or retirement rewrote history", err)
	}
}

func TestStorageLayoutRejectsIncompleteAndForeignSelectionsBeforePublication(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"subset", "duplicate", "foreign", "native-replacement", "unpublished", "payload-order"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, machine, disks, _, volumes := storageLayoutFixture(t)
			defer func() { _ = r.Close() }()
			q := StorageLayoutRequest{RequestID: strings.Repeat("3", 32), DataVolumeIDs: []string{volumes[0].ID, volumes[1].ID}}
			switch kind {
			case "subset":
				q.DataVolumeIDs = q.DataVolumeIDs[:1]
			case "duplicate":
				q.DataVolumeIDs[1] = q.DataVolumeIDs[0]
			case "foreign":
				q.DataVolumeIDs[1] = strings.Repeat("f", 32)
			case "native-replacement":
				v := disks.data[volumes[0].ID]
				v.GUID = "999999"
				disks.data[volumes[0].ID] = v
			case "unpublished":
				disks.fail = "data-before-create"
				if _, err := r.PrepareDataVolume(t.Context(), machine.ID, DataVolumeRequest{RequestID: strings.Repeat("8", 32), Key: "pending", CapacityBytes: 1 << 20}, 123); err == nil {
					t.Fatal("pending allocation fault was not exercised")
				}
			case "payload-order":
				p, err := r.PublishStorageLayout(t.Context(), machine.ID, q, 123)
				if err != nil {
					t.Fatal(err)
				}
				p.Storage.Volumes[1], p.Storage.Volumes[2] = p.Storage.Volumes[2], p.Storage.Volumes[1]
				raw, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := r.db.ExecContext(t.Context(), "UPDATE storage_layouts SET record=? WHERE id=?", raw, p.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := r.StorageHead(t.Context(), machine.ID); err == nil {
					t.Fatal("payload hid a member's recorded attachment position")
				}
				return
			}
			if _, err := r.PublishStorageLayout(t.Context(), machine.ID, q, 123); err == nil {
				t.Fatal("incomplete or inconsistent storage was published", kind)
			}
			items, err := r.StorageLayouts(t.Context())
			if err != nil || len(items) != 0 {
				t.Fatal("refusal changed publication history", items, err)
			}
		})
	}
}
