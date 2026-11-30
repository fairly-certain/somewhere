package output

import (
	"bytes"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for input, want := range map[string]Format{
		"": Table, "TABLE": Table, "json": JSON, " yaml ": YAML, "quiet": Quiet,
	} {
		got, err := Parse(input)
		if err != nil || got != want {
			t.Fatalf("Parse(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := Parse("xml"); err == nil {
		t.Fatal("Parse(xml) unexpectedly succeeded")
	}
}

func TestEncodeJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := Encode(&buf, JSON, map[string]string{"status": "ok"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"status": "ok"`) {
		t.Fatalf("unexpected JSON: %s", buf.String())
	}
}

func TestEncodeQuietIsCompactJSON(t *testing.T) {
	var buffer bytes.Buffer
	if err := Encode(&buffer, Quiet, map[string]any{"name": "forge", "count": 2}); err != nil {
		t.Fatal(err)
	}
	if buffer.String() != "{\"count\":2,\"name\":\"forge\"}\n" {
		t.Fatalf("quiet output = %q", buffer.String())
	}
}
