package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	referencePath  = "../../../../docs/cli/config.md"
	referenceBegin = "<!-- settings:begin -->\n"
	referenceEnd   = "<!-- settings:end -->\n"
)

// TestReferenceDocumentMatchesTheFieldTable keeps docs/cli/config.md
// generated from the same metadata as the binary. Run with
// UPDATE_REFERENCE=1 to rewrite the table between the markers.
func TestReferenceDocumentMatchesTheFieldTable(t *testing.T) {
	path := filepath.Clean(referencePath)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	start := strings.Index(body, referenceBegin)
	end := strings.Index(body, referenceEnd)
	if start < 0 || end < start {
		t.Fatalf("%s lacks the settings markers", path)
	}
	want := referenceBegin + ReferenceMarkdown()
	got := body[start:end]
	if got == want {
		return
	}
	if os.Getenv("UPDATE_REFERENCE") == "1" {
		if err := os.WriteFile(path, []byte(body[:start]+want+body[end:]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("%s is out of date with the field table; run UPDATE_REFERENCE=1 go test ./internal/config -run TestReferenceDocumentMatchesTheFieldTable", path)
}

func TestSchemaListsEveryKeyAndRejectsUnknownKeys(t *testing.T) {
	schema, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	text := string(schema)
	for _, field := range Fields() {
		segment := field.Key[strings.LastIndex(field.Key, ".")+1:]
		if !strings.Contains(text, `"`+segment+`": {`) {
			t.Errorf("%s is missing from the schema", field.Key)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal(schema, &parsed); err != nil {
		t.Fatal(err)
	}
	database := parsed["properties"].(map[string]any)["database"].(map[string]any)
	password := database["properties"].(map[string]any)["local_password"].(map[string]any)
	if _, has := password["default"]; has || password["writeOnly"] != true || database["additionalProperties"] != false {
		t.Fatalf("sensitive property %v in %v", password, database)
	}
}

func TestNearestKeysSuggestTypos(t *testing.T) {
	if got := Nearest("machines.idle_timout", 3); len(got) == 0 || got[0] != "machines.idle_timeout" {
		t.Fatalf("nearest = %v", got)
	}
	if got := Nearest("fleet.locl_name", 3); len(got) == 0 || got[0] != "fleet.local_name" {
		t.Fatalf("nearest = %v", got)
	}
	if got := Nearest("zzzzzzzzzzzzzzzzzzzz", 3); len(got) != 0 {
		t.Fatalf("nearest = %v, want none", got)
	}
}
