package machined

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestPortableStorageImportRefusesOlderRuntimeBeforeReservationAndUnknownRetainedState(t *testing.T) {
	t.Parallel()
	filename, receipt, _ := portableImportFixture(t, 2)
	r, err := OpenRegistry(t.Context(), artifactRuntimeDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.exportFiles = &exportStorageDouble{space: 2 << 40}
	client := registryTestClient(t, r)
	defer client.Close()
	transport := client.http.Transport
	client.http.Transport = runtimeResponseTransport{base: transport, change: func(q *http.Request, response *http.Response) error {
		if q.URL.Path != "/v1/status" {
			return nil
		}
		var status Status
		if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
			return err
		}
		status.Capabilities = slices.DeleteFunc(status.Capabilities, func(c string) bool { return c == portableStorageCapability })
		return replaceRuntimeResponse(response, status)
	}}
	request := strings.Repeat("d", 32)
	if _, err := client.ImportPortableBackup(t.Context(), filename, receipt.ArchiveSHA256, request); err == nil {
		t.Fatal("complete archive crossed an older runtime capability boundary")
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM portable_imports").Scan(&count); err != nil || count != 0 {
		t.Fatal("capability refusal followed an import reservation", count, err)
	}
	if _, err := os.Stat(filepath.Join(r.directory, "portable-imports")); !os.IsNotExist(err) {
		t.Fatal("capability refusal created private transfer state", err)
	}
	client.http.Transport = transport
	item, err := client.ImportPortableBackup(t.Context(), filename, receipt.ArchiveSHA256, request)
	if err != nil || item.Stage != "ready" || !reflect.DeepEqual(item.Archive, receipt) {
		t.Fatal("compatible runtime failed to retain the complete archive", err)
	}
	var original []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM portable_imports WHERE id=?", item.ID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_imports SET record=json_set(record,'$.archive.manifest.storage.attachments[1].unexpected',1) WHERE id=?", item.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PortableImports(t.Context()); err == nil {
		t.Fatal("retained import ignored unknown attachment state")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_imports SET record=? WHERE id=?", original, item.ID); err != nil {
		t.Fatal(err)
	}
	items, err := client.PortableImports(t.Context())
	if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], item) {
		t.Fatal("retained-state refusal changed the original import", items, err)
	}
}
