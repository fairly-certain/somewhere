package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// The tests of reading a retained evidence document whole (evidence_read.go), against a
// fake that answers as swd's kernel does: a row over the View's budget comes back as a
// preview, and only its own selector reads it whole.

// TestKernelEvidenceFakeReproducesTheReportedPreview pins the fake to what the live swd
// answered in the report: a 32768-byte stdout read through the document's root comes back
// as 1117 characters around the kernel's notice (1119 bytes: the notice holds a dash of
// three). Without this the tests below could pass against a fake that never shortens
// anything.
func TestKernelEvidenceFakeReproducesTheReportedPreview(t *testing.T) {
	f := startWorkspaceIntentFakeDaemon(t)
	stdout := base64Lines(32 << 10)
	f.evidence.retain(t, "ev_run", map[string]any{
		"machine": "firecracker/int-9054", "root": "~", "ok": true, "exit_code": 0, "duration_ms": 7,
		"steps": []any{map[string]any{"argv": []any{"sh", "-c", "produce"}, "exit_code": 0, "stdout": stdout, "stderr": "", "stdout_truncated": false}},
	})
	access := newDaemonAccess(f.socket, f.intents, io.Discard)

	read, err := access.client.viewWithArgs(t.Context(), "evidence", map[string]string{"ref": "ev_run", "selector": "/"})
	if err != nil {
		t.Fatal(err)
	}
	var preview string
	for _, raw := range read.Rows {
		var row struct {
			Selector string `json:"selector"`
			Value    []struct {
				Stdout string `json:"stdout"`
			} `json:"value"`
		}
		if json.Unmarshal(raw, &row) == nil && row.Selector == "/steps" && len(row.Value) == 1 {
			preview = row.Value[0].Stdout
		}
	}
	const notice = "[truncated; 31744 bytes omitted — read selector /steps/0/stdout for chunked output]"
	if utf8.RuneCountInString(preview) != 1117 || !strings.Contains(preview, notice) {
		t.Fatalf("the fake answered a stdout of %d characters, want the preview of 1117 around %q", utf8.RuneCountInString(preview), notice)
	}
}

// TestReadEvidenceObjectAnswersTheDocumentWhole checks the reader against documents of
// every shape a preview distorts: long strings, long arrays, wide objects and values too
// large for any preview, at every depth.
func TestReadEvidenceObjectAnswersTheDocumentWhole(t *testing.T) {
	wide := map[string]any{}
	for i := range 300 {
		wide[fmt.Sprintf("script:%03d/run~it", i)] = fmt.Sprintf("pnpm run task-%03d --filter ./packages/*", i)
	}
	// Twelve members named as an array's items would be: an object's rows come sorted as
	// text (0, 1, 10, 11, 2), so it does not read as an array.
	numbered := map[string]any{}
	for i := range 12 {
		numbered[fmt.Sprint(i)] = wide
	}
	long := make([]any, 0, 30)
	for i := range 30 {
		long = append(long, map[string]any{"index": float64(i), "wide": wide, "text": base64Lines(2000 + i)})
	}
	doc := map[string]any{
		"scalar":       float64(42),
		"flag":         true,
		"nothing":      nil,
		"short":        "a short string",
		"empty_string": "",
		"empty_list":   []any{},
		"empty_object": map[string]any{},
		"at_half":      base64Lines(4096),
		"over_half":    base64Lines(4097),
		"long_text":    base64Lines(70 << 10),
		"wide":         wide,
		"numbered":     numbered,
		"long_list":    long,
		"nested":       map[string]any{"a": map[string]any{"b": []any{map[string]any{"c": base64Lines(9 << 10)}, "tail"}}},
		"with/slash~":  []any{base64Lines(9 << 10)},
		"ints":         []any{float64(1), float64(2), float64(3), float64(4), float64(5), float64(6), float64(7), float64(8), float64(9), float64(10)},
	}
	f := startWorkspaceIntentFakeDaemon(t)
	f.evidence.retain(t, "ev_doc", doc)
	access := newDaemonAccess(f.socket, f.intents, io.Discard)

	got, err := access.client.readEvidenceObject(t.Context(), "ev_doc")
	if err != nil {
		t.Fatalf("readEvidenceObject: %v", err)
	}
	for key, want := range doc {
		if !reflect.DeepEqual(got[key], want) {
			gotRaw, _ := json.Marshal(got[key])
			wantRaw, _ := json.Marshal(want)
			t.Errorf("%s: read %d bytes of JSON, the document holds %d", key, len(gotRaw), len(wantRaw))
		}
	}
	if len(got) != len(doc) {
		t.Errorf("read %d members, the document holds %d", len(got), len(doc))
	}
}

// TestReadEvidenceReadsASmallDocumentOnce pins the cost: a document swd answers whole is
// one read, as before, and one string is read whole from its own selector.
func TestReadEvidenceReadsASmallDocumentOnce(t *testing.T) {
	f := startWorkspaceIntentFakeDaemon(t)
	doc := map[string]any{"bundle": "acme", "notes": strings.Repeat("n", 6000), "steps": []any{map[string]any{"stdout": "ok\n"}}}
	f.evidence.retain(t, "ev_small", doc)
	access := newDaemonAccess(f.socket, f.intents, io.Discard)

	got, err := access.client.readEvidenceObject(t.Context(), "ev_small")
	if err != nil || !reflect.DeepEqual(got, doc) {
		t.Fatalf("readEvidenceObject: %v %v", got, err)
	}
	if reads := f.evidence.readCount("ev_small", ""); reads != 1 {
		t.Fatalf("a document that fits one page was read %d times", reads)
	}

	f.evidence.retain(t, "ev_stream", map[string]any{"stdout": base64Lines(20 << 10), "escaped": strings.Repeat("\x00", 3000)})
	for _, member := range []string{"stdout", "escaped"} {
		text, err := access.client.readEvidenceString(t.Context(), "ev_stream", "/"+member)
		want := f.evidence.docs["ev_stream"].(map[string]any)[member]
		if err != nil || text != want {
			t.Fatalf("readEvidenceString /%s: %d bytes, err=%v", member, len(text), err)
		}
	}
}
