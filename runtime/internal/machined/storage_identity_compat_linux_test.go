package machined

import (
	"bytes"
	"encoding/json"
	"testing"
)

// Reuse the lifecycle's actual completed clone graph. Only its storage-check
// representation changes to the schema-52 record shape before the reopen.
func reopenLegacyCloneReceipt(t *testing.T, r *Registry, directory string, raw []byte, id string) *Registry {
	t.Helper()
	var record GenerationClone
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	record.StorageCheck.Schema = 0
	for i := range record.StorageCheck.Devices {
		record.StorageCheck.Devices[i].Serial = ""
	}
	before, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE generation_clones SET record=? WHERE id=?", before, id); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	var after []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM generation_clones WHERE id=?", id).Scan(&after); err != nil || !bytes.Equal(before, after) {
		t.Fatal("reopen rewrote the legacy storage check", err)
	}
	return r
}
