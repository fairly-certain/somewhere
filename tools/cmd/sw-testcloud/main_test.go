package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

type client struct {
	t      *testing.T
	server *httptest.Server
	token  string
}

func (c client) do(method, path, key string, body any) (int, map[string]any, http.Header) {
	c.t.Helper()
	var reader *bytes.Reader
	if body != nil {
		text, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		reader = bytes.NewReader(text)
	} else {
		reader = bytes.NewReader(nil)
	}
	request, err := http.NewRequest(method, c.server.URL+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	response, err := c.server.Client().Do(request)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	var answer map[string]any
	_ = json.NewDecoder(response.Body).Decode(&answer)
	return response.StatusCode, answer, response.Header
}

func open(t *testing.T, dir string) client {
	t.Helper()
	c, err := openCloud(filepath.Join(dir, "state.json"), filepath.Join(dir, "machines"), "secret-token")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(c.handler())
	t.Cleanup(server.Close)
	return client{t: t, server: server, token: "secret-token"}
}

func TestEveryRequestNeedsTheToken(t *testing.T) {
	c := open(t, t.TempDir())
	c.token = ""
	if status, answer, _ := c.do("GET", "/v1/machines", "", nil); status != http.StatusUnauthorized || answer["error"] != "unauthorized" {
		t.Fatalf("no token: %d %v", status, answer)
	}
	c.token = "wrong"
	if status, _, _ := c.do("GET", "/v1/machines", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("a wrong token: %d", status)
	}
}

func TestAWriteUnderOneKeyHappensOnceAndItsRecordIsKept(t *testing.T) {
	c := open(t, t.TempDir())
	if status, answer, _ := c.do("POST", "/v1/machines", "", map[string]any{"name": "a"}); status != http.StatusBadRequest || answer["error"] != "key_required" {
		t.Fatalf("a write with no key: %d %v", status, answer)
	}
	if status, answer, _ := c.do("GET", "/v1/operations/k1", "", nil); status != http.StatusNotFound || answer["error"] != "operation_absent" {
		t.Fatalf("a key never used: %d %v", status, answer)
	}
	status, first, _ := c.do("POST", "/v1/machines", "k1", map[string]any{"name": "a", "labels": map[string]string{"owner": "x"}})
	if status != http.StatusCreated || first["state"] != "stopped" {
		t.Fatalf("create: %d %v", status, first)
	}
	status, again, header := c.do("POST", "/v1/machines", "k1", map[string]any{"name": "a", "labels": map[string]string{"owner": "x"}})
	if status != http.StatusCreated || again["id"] != first["id"] || header.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("the same key again: %d %v %v", status, again, header)
	}
	if status, answer, _ := c.do("POST", "/v1/machines", "k1", map[string]any{"name": "b"}); status != http.StatusUnprocessableEntity || answer["error"] != "key_conflict" {
		t.Fatalf("the key for another request: %d %v", status, answer)
	}
	status, record, _ := c.do("GET", "/v1/operations/k1", "", nil)
	if status != http.StatusOK || record["status"] != float64(201) {
		t.Fatalf("the record: %d %v", status, record)
	}
	if status, answer, _ := c.do("POST", "/v1/machines", "k2", map[string]any{"name": "a"}); status != http.StatusConflict || answer["error"] != "name_taken" {
		t.Fatalf("a taken name: %d %v", status, answer)
	}
	if status, answer, _ := c.do("GET", "/v1/machines?label=owner=x", "", nil); status != http.StatusOK || len(answer["machines"].([]any)) != 1 {
		t.Fatalf("listed by label: %d %v", status, answer)
	}
	if status, answer, _ := c.do("GET", "/v1/machines?label=owner=y", "", nil); status != http.StatusOK || len(answer["machines"].([]any)) != 0 {
		t.Fatalf("another label: %d %v", status, answer)
	}
}

func TestMachinesStartRunStopCaptureRestoreAndRetire(t *testing.T) {
	dir := t.TempDir()
	c := open(t, dir)
	_, m, _ := c.do("POST", "/v1/machines", "create", map[string]any{"name": "box"})
	if status, answer, _ := c.do("POST", "/v1/machines/box/run", "run-0", map[string]any{"argv": []string{"true"}}); status != http.StatusConflict || answer["error"] != "not_running" {
		t.Fatalf("a run in a stopped machine: %d %v", status, answer)
	}
	status, started, _ := c.do("POST", "/v1/machines/box/start", "start", nil)
	if status != http.StatusOK || started["changed"] != true {
		t.Fatalf("start: %d %v", status, started)
	}
	if _, again, _ := c.do("POST", "/v1/machines/box/start", "start-2", nil); again["changed"] != false {
		t.Fatalf("a second start changed it: %v", again)
	}
	status, ran, _ := c.do("POST", "/v1/machines/box/run", "run-1", map[string]any{"argv": []string{"sh", "-c", "echo hi > f; cat f; exit 3"}, "dir": "work"})
	if status != http.StatusOK || ran["status"] != float64(3) || ran["stdout"] != "hi\n" {
		t.Fatalf("run: %d %v", status, ran)
	}
	if status, answer, _ := c.do("POST", "/v1/machines/box/captures", "capture-0", nil); status != http.StatusConflict || answer["error"] != "machine_running" {
		t.Fatalf("a capture of a running machine: %d %v", status, answer)
	}
	if status, answer, _ := c.do("DELETE", "/v1/machines/box", "delete-0", nil); status != http.StatusConflict || answer["error"] != "machine_running" {
		t.Fatalf("a delete of a running machine: %d %v", status, answer)
	}
	c.do("POST", "/v1/machines/box/stop", "stop", nil)
	status, k, _ := c.do("POST", "/v1/machines/box/captures", "capture", nil)
	if status != http.StatusCreated || k["machine"] != "box" {
		t.Fatalf("capture: %d %v", status, k)
	}
	id := k["id"].(string)
	status, copied, _ := c.do("POST", "/v1/captures/"+id+"/restore", "restore", map[string]any{"name": "copy"})
	if status != http.StatusCreated || copied["id"] == m["id"] {
		t.Fatalf("restore: %d %v", status, copied)
	}
	_, box, _ := c.do("GET", "/v1/machines/box", "", nil)
	if status, answer, _ := c.do("POST", "/v1/captures/"+id+"/restore", "in-place-old", map[string]any{"name": "box", "in_place": true, "generation": 1}); status != http.StatusConflict || answer["error"] != "generation_changed" {
		t.Fatalf("a restore in place at an old generation: %d %v", status, answer)
	}
	status, back, _ := c.do("POST", "/v1/captures/"+id+"/restore", "in-place", map[string]any{"name": "box", "in_place": true, "generation": box["generation"]})
	if status != http.StatusOK || back["id"] != box["id"] || back["generation"] == box["generation"] {
		t.Fatalf("restore in place: %d %v", status, back)
	}
	if status, _, _ := c.do("DELETE", "/v1/captures/"+id, "retire", nil); status != http.StatusOK {
		t.Fatalf("retire: %d", status)
	}
	if status, answer, _ := c.do("POST", "/v1/captures/"+id+"/restore", "restore-2", map[string]any{"name": "copy-2"}); status != http.StatusNotFound || answer["error"] != "capture_absent" {
		t.Fatalf("a restore from a retired capture: %d %v", status, answer)
	}
	_, now, _ := c.do("GET", "/v1/machines/box", "", nil)
	if status, answer, _ := c.do("DELETE", "/v1/machines/box?generation=1", "delete-old", nil); status != http.StatusConflict || answer["error"] != "generation_changed" {
		t.Fatalf("a delete at an old generation: %d %v", status, answer)
	}
	if status, _, _ := c.do("DELETE", "/v1/machines/box?generation="+jsonNumber(now["generation"]), "delete", nil); status != http.StatusOK {
		t.Fatalf("delete: %d", status)
	}
	// A restart keeps the machines and every write's record.
	again := open(t, dir)
	if status, _, _ := again.do("GET", "/v1/machines/copy", "", nil); status != http.StatusOK {
		t.Fatalf("after a restart the copy is gone: %d", status)
	}
	if status, record, _ := again.do("GET", "/v1/operations/delete", "", nil); status != http.StatusOK || record["status"] != float64(200) {
		t.Fatalf("after a restart the delete's record: %d %v", status, record)
	}
}

func jsonNumber(v any) string {
	text, _ := json.Marshal(v)
	return string(text)
}
