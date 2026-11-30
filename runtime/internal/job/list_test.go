package job

import (
	"path/filepath"
	"testing"
)

func TestStoreListEmptyRootReturnsEmptySlice(t *testing.T) {
	store := Store{Root: filepath.Join(t.TempDir(), "missing")}
	records, err := store.List()
	if err != nil {
		t.Fatalf("Store.List: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("Store.List = %d records, want 0", len(records))
	}
}
