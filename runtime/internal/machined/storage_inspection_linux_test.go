package machined

import (
	"reflect"
	"strings"
	"testing"
)

func TestStorageAccountingRetainsExportReadersAndExcludesNewStaging(t *testing.T) {
	t.Parallel()
	r, machine, checkpoint, host, _ := exportRegistry(t)
	defer func() { _ = r.Close() }()
	operation, err := r.reservePortableExport(t.Context(), PortableExport{Source: checkpoint}, strings.Repeat("9", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	storage, err := r.PersistentStorage(t.Context(), machine.ID)
	if err != nil || len(storage.Volumes) != 1 || storage.Volumes[0].Role != "root" {
		t.Fatal("an export reader became a guest attachment", storage, err)
	}
	inspection := host.storageInspectionLast
	if len(inspection.Readers) != 1 || inspection.Readers[0].ID != operation.ID || inspection.Readers[0].Purpose != "backup" || inspection.Readers[0].Source != checkpoint || inspection.Readers[0].GUID != "" {
		t.Fatal("accounting lost the committed, unacknowledged export reader", inspection.Readers)
	}
	if _, err := r.PrepareDataVolume(t.Context(), machine.ID, DataVolumeRequest{RequestID: strings.Repeat("a", 32), Key: "blocked", CapacityBytes: 1 << 20}, 123); err == nil || len(host.data) != 0 {
		t.Fatal("new staging invalidated an unfinished root-only export", err)
	}
	ops, err := r.PortableExports(t.Context())
	if err != nil || len(ops) != 1 || !reflect.DeepEqual(ops[0], operation) {
		t.Fatal("admission refusal changed the export journal", ops, err)
	}
}
