package machined

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The embedded schema is not empty, and a new registry is created from it at the compiled
// version with its tables.
func TestRegistryIsCreatedFromTheEmbeddedSchema(t *testing.T) {
	t.Parallel()
	if !strings.Contains(registrySchema, "CREATE TABLE") {
		t.Fatalf("the embedded registry schema holds no table: %d bytes", len(registrySchema))
	}
	directory := filepath.Join(t.TempDir(), "state")
	r, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	var version, tables int
	if err := r.db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM sqlite_master WHERE type = 'table'").Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if version != registryVersion || tables == 0 {
		t.Fatalf("a new registry is at schema %d with %d tables, want schema %d with its tables", version, tables, registryVersion)
	}
}

// A store below the floor or above this build is refused by its version, and
// the refusal leaves the file exactly as it was.
func TestRegistryRefusesSchemaOutsideFloorAndVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		version int
		want    string
	}{
		{registryFloor - 1, fmt.Sprintf("runtime registry schema %d is older than schema %d, the oldest this build opens", registryFloor-1, registryFloor)},
		{1, fmt.Sprintf("runtime registry schema 1 is older than schema %d", registryFloor)},
		{registryVersion + 1, fmt.Sprintf("unsupported runtime registry schema %d, this build supports %d", registryVersion+1, registryVersion)},
	} {
		t.Run(fmt.Sprint(tc.version), func(t *testing.T) {
			t.Parallel()
			directory := filepath.Join(t.TempDir(), "state")
			r, err := OpenRegistry(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.db.ExecContext(t.Context(), fmt.Sprintf("PRAGMA user_version=%d", tc.version)); err != nil {
				t.Fatal(err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			before := registryFileSchema(t, directory)
			if r, err := OpenRegistry(t.Context(), directory); err == nil || !strings.Contains(err.Error(), tc.want) {
				if r != nil {
					_ = r.Close()
				}
				t.Fatalf("schema %d: want refusal %q, got %v", tc.version, tc.want, err)
			}
			if after := registryFileSchema(t, directory); after != before {
				t.Fatalf("schema %d: the refused open changed the store\nbefore %s\nafter %s", tc.version, before, after)
			}
		})
	}
}

// registryFileSchema reads a registry's version and schema through a second,
// read-only handle.
func registryFileSchema(t *testing.T, directory string) string {
	t.Helper()
	if _, err := os.Stat(filepath.Join(directory, "runtime.db")); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "runtime.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var version int
	if err := db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := db.QueryRowContext(t.Context(), "SELECT group_concat(type||' '||name||' '||coalesce(sql,''),char(10)) FROM (SELECT * FROM sqlite_master ORDER BY rowid)").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("version %d, schema sha %s", version, digest([]byte(schema)))
}
