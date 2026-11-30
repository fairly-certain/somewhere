package machined

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestRestoreCancellationUnixRejectsOldCapabilitiesAndCallerPathsBeforeIntent(t *testing.T) {
	t.Parallel()
	r, p, _ := cancellationIntentFixture(t)
	defer func() { _ = r.Close() }()
	// Use a second untouched restore to keep refusal distinct from replay.
	q := PortableRestoreRequest{ImportID: p.ImportID, RequestID: strings.Repeat("a", 32), Name: "cancel-protocol", StorageLayoutID: p.Archive.Manifest.Storage.LayoutID}
	p, err := r.reservePortableRestore(t.Context(), q, p.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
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
		if err := response.Body.Close(); err != nil {
			return err
		}
		status.Capabilities = slices.DeleteFunc(status.Capabilities, func(s string) bool { return s == restoreCancellationCapability })
		raw, err := json.Marshal(status)
		if err != nil {
			return err
		}
		response.Body = io.NopCloser(bytes.NewReader(raw))
		response.ContentLength = int64(len(raw))
		return nil
	}}
	if _, err := client.CancelPortableRestore(t.Context(), p.ID, strings.Repeat("f", 32), false); err == nil {
		t.Fatal("old capability crossed cancellation admission")
	}
	client.http.Transport = transport
	var result PortableRestoreCancellation
	if err := client.request(t.Context(), http.MethodPost, "/v1/portable-restores/"+p.ID+"/cancel", map[string]any{"request_id": strings.Repeat("f", 32), "force": false, "path": "/"}, &result); err == nil {
		t.Fatal("caller-selected path accepted")
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM portable_restore_cancellations WHERE restore_id=?", p.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("protocol refusal followed cancellation intent", count, err)
	}
}
