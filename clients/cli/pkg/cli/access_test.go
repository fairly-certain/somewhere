package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestAccessRowsShowEachGrantWithItsUseAndTheLastRefusal(t *testing.T) {
	var rows []accessGrantRow
	for _, raw := range []string{
		`{"key":"grant:machine:docker/a/gitlab","kind":"grant","principal":"machine:docker/a","destination":"gitlab","state":"active","methods":["GET"],"paths":["/api/v4/"]}`,
		`{"key":"grant:machine:docker/b/model","kind":"grant","principal":"machine:docker/b","destination":"model","state":"active","methods":["POST"],"paths":["/v1/"]}`,
		`{"key":"usage:machine:docker/a/gitlab","kind":"usage","grant":"machine:docker/a/gitlab","standing":"in force","requests":5,"refused":{"SW_ACCESS_PATH":1},"bytes":2048}`,
		`{"key":"usage:machine:docker/b/model","kind":"usage","grant":"machine:docker/b/model","standing":"ended: the machine it was made for is gone","requests":0}`,
		`{"key":"principal:machine:docker/a","kind":"principal","principal":"machine:docker/a","listening":true,"refusals":[{"at":"2026-11-14T12:00:00Z","destination":"gitlab","method":"GET","path":"/admin","reason":"SW_ACCESS_PATH"}]}`,
	} {
		var row accessGrantRow
		if err := json.Unmarshal([]byte(raw), &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	var out bytes.Buffer
	if err := brokeredAccessRows(&out, rows); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"docker/a  gitlab       active",
		"5         1        2048",
		"ended: the machine it was made for is gone",
		"docker/a: 1 refusals kept, the last SW_ACCESS_PATH GET gitlab/admin",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the table lacks %q:\n%s", want, text)
		}
	}
}

func TestAccessGrantAndRevokeSayWhatStands(t *testing.T) {
	var out bytes.Buffer
	if err := renderAccessGrant(&out, map[string]any{"principal": "machine:docker/a", "destination": "gitlab", "state": "active", "methods": []any{"GET"}, "paths": []any{"/api/v4/"}}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "machine:docker/a may reach gitlab: GET under /api/v4/\n" {
		t.Errorf("grant: %q", got)
	}
	out.Reset()
	if err := renderAccessGrant(&out, map[string]any{"principal": "machine:docker/a", "destination": "gitlab", "state": "revoked"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "its next request is refused") {
		t.Errorf("revoke: %q", out.String())
	}
}
