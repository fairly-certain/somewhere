package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// kernelEvidenceView answers GET /v1/views/evidence as swd's kernel does, ported from
// core/kernel-types/src/evidence.rs (rows, chunks), core/kernel/src/evidence_bound.rs
// (bound_row) and core/kernel-types/src/fold/page.rs (cut). The other fakes in this
// package answer every row whole, which no swd does for a row over the View's budget, so
// they cannot show a reader taking a preview for the value.
type kernelEvidenceView struct {
	mu   sync.Mutex
	docs map[string]any
	// reads is every page read, as "ref selector".
	reads []string
	// neverChunk answers a long string in one row, as a daemon that had no chunked read
	// would: the row is over the budget and comes back as a preview at every budget.
	neverChunk bool
	// dropChunk leaves the chunk at this index out of a chunked string (0 is no drop).
	dropChunk int
	// stuck answers every page with the continuation it was asked for, as no swd does.
	stuck bool
}

// kernelEvidenceBudget is Budget::PACKET, the most an evidence read is granted.
const kernelEvidenceBudget = 8 << 10

func newKernelEvidenceView() *kernelEvidenceView {
	return &kernelEvidenceView{docs: map[string]any{}}
}

// retain stores doc under ref as swd would: the JSON document, not the Go value.
func (v *kernelEvidenceView) retain(t *testing.T, ref string, doc any) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var stored any
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	v.mu.Lock()
	v.docs[ref] = stored
	v.mu.Unlock()
}

// readCount is how many pages were read of ref at selector; an empty selector counts all.
func (v *kernelEvidenceView) readCount(ref, selector string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for _, read := range v.reads {
		if read == ref+" "+selector || (selector == "" && strings.HasPrefix(read, ref+" ")) {
			n++
		}
	}
	return n
}

type kernelEvidenceRow struct {
	selector string
	hasValue bool
	value    any
	offset   int
	text     *string
}

func (r kernelEvidenceRow) wire() map[string]any {
	out := map[string]any{"selector": r.selector}
	if r.hasValue {
		out["value"] = r.value
	}
	if r.text != nil {
		out["offset"] = r.offset
		out["text"] = *r.text
	}
	return out
}

func kernelJSONLen(value any) int {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(value)
	return buf.Len() - 1
}

func (r kernelEvidenceRow) size() int { return kernelJSONLen(r.wire()) }

func kernelEscapeToken(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
}

// kernelPointer is serde_json's Value::pointer.
func kernelPointer(doc any, selector string) (any, bool) {
	if selector == "" {
		return doc, true
	}
	if !strings.HasPrefix(selector, "/") {
		return nil, false
	}
	current := doc
	for _, token := range strings.Split(selector[1:], "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return nil, false
			}
			current = next
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || strconv.Itoa(index) != token || index < 0 || index >= len(node) {
				return nil, false
			}
			current = node[index]
		default:
			return nil, false
		}
	}
	return current, true
}

func (v *kernelEvidenceView) rows(doc any, selector string, budget int) ([]kernelEvidenceRow, bool) {
	if selector == "/" {
		selector = ""
	}
	value, ok := kernelPointer(doc, selector)
	if !ok {
		return nil, false
	}
	part := func(selector string, value any) kernelEvidenceRow {
		return kernelEvidenceRow{selector: selector, hasValue: true, value: value}
	}
	switch node := value.(type) {
	case []any:
		rows := make([]kernelEvidenceRow, 0, len(node))
		for i, item := range node {
			rows = append(rows, part(selector+"/"+strconv.Itoa(i), item))
		}
		return rows, true
	case map[string]any:
		names := make([]string, 0, len(node))
		for name := range node {
			names = append(names, name)
		}
		sort.Strings(names)
		rows := make([]kernelEvidenceRow, 0, len(names))
		for _, name := range names {
			rows = append(rows, part(selector+"/"+kernelEscapeToken(name), node[name]))
		}
		return rows, true
	case string:
		if len(node) > budget/2 && !v.neverChunk {
			return v.chunks(selector, node, max(budget/2, 1)), true
		}
	}
	return []kernelEvidenceRow{part(selector, value)}, true
}

func (v *kernelEvidenceView) chunks(selector, text string, size int) []kernelEvidenceRow {
	var rows []kernelEvidenceRow
	start := 0
	for start < len(text) {
		end := min(start+size, len(text))
		for end > start+1 && end < len(text) && !utf8.RuneStart(text[end]) {
			end--
		}
		for end < len(text) && !utf8.RuneStart(text[end]) {
			end++
		}
		chunk := text[start:end]
		rows = append(rows, kernelEvidenceRow{selector: selector, offset: start, text: &chunk})
		start = end
	}
	if v.dropChunk > 0 && v.dropChunk < len(rows) {
		rows = append(rows[:v.dropChunk:v.dropChunk], rows[v.dropChunk+1:]...)
	}
	return rows
}

func kernelTruncateString(text, ptr string, maxBytes int) string {
	if len(text) <= maxBytes {
		return text
	}
	half := max(maxBytes/2, 32)
	headEnd := min(half, len(text))
	for headEnd > 0 && headEnd < len(text) && !utf8.RuneStart(text[headEnd]) {
		headEnd--
	}
	tailStart := max(len(text)-half, 0)
	for tailStart < len(text) && !utf8.RuneStart(text[tailStart]) {
		tailStart++
	}
	if tailStart <= headEnd {
		return text
	}
	hint := ""
	if ptr != "" {
		hint = " — read selector " + ptr + " for chunked output"
	}
	return fmt.Sprintf("%s\n... [truncated; %d bytes omitted%s] ...\n%s", text[:headEnd], tailStart-headEnd, hint, text[tailStart:])
}

func kernelCompact(value any, ptr string, maxString, maxItems int) any {
	switch node := value.(type) {
	case string:
		return kernelTruncateString(node, ptr, maxString)
	case []any:
		out := make([]any, 0, min(len(node), maxItems)+1)
		for i, item := range node {
			if i >= maxItems {
				break
			}
			out = append(out, kernelCompact(item, ptr+"/"+strconv.Itoa(i), maxString, maxItems))
		}
		if len(node) > maxItems {
			out = append(out, map[string]any{"truncated": true, "omitted_items": len(node) - maxItems, "selector": ptr})
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(node))
		for name, item := range node {
			out[name] = kernelCompact(item, ptr+"/"+kernelEscapeToken(name), maxString, maxItems)
		}
		return out
	}
	return value
}

// bound is bound_row: it replaces the value of a row over the budget by a preview, and
// answers the bytes it took out.
func kernelBound(row *kernelEvidenceRow, budget int) int {
	raw := row.size()
	if raw <= budget || !row.hasValue {
		return 0
	}
	original := row.value
	row.value = kernelCompact(original, row.selector, min(max(budget/4, 128), 1024), 8)
	if row.size() > budget {
		row.value = kernelCompact(original, row.selector, 128, 3)
	}
	if row.size() > budget {
		row.value = map[string]any{
			"truncated": true, "original_bytes": raw, "omitted_bytes": raw,
			"hint": fmt.Sprintf("Value exceeds the %d-byte inline budget; read a narrower selector.", budget),
		}
	}
	return max(raw-row.size(), 0)
}

func (v *kernelEvidenceView) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	ref, selector := query.Get("ref"), query.Get("selector")
	budget := kernelEvidenceBudget
	if asked, err := strconv.Atoi(query.Get("bytes")); err == nil && asked > 0 {
		budget = min(asked, kernelEvidenceBudget)
	}
	offset, _ := strconv.Atoi(query.Get("cursor"))
	v.mu.Lock()
	doc, known := v.docs[ref]
	v.reads = append(v.reads, ref+" "+selector)
	var rows []kernelEvidenceRow
	selected := false
	if known {
		rows, selected = v.rows(doc, selector, budget)
	}
	seq, stuck := len(v.reads), v.stuck
	v.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if !known || !selected {
		reason, message := "SW_EVIDENCE_UNKNOWN", "no evidence "+ref+" is visible"
		if known {
			reason, message = "SW_EVIDENCE_SELECTOR", selector+" selects nothing in "+ref
		}
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "failed", "reason": reason, "message": message}})
		return
	}
	omitted := make([]int, len(rows))
	for i := range rows {
		omitted[i] = kernelBound(&rows[i], budget)
	}
	// cut: rows are kept in order until the next would pass the budget, and a page always
	// holds one row.
	var kept []map[string]any
	omissions := map[string]any{"rows": 0, "bytes": 0, "continuation": nil}
	used, cutRows, cutBytes, keptOmitted := 0, 0, 0, 0
	continued := false
	for position := offset; position < len(rows); position++ {
		size := rows[position].size()
		if !continued && (len(kept) == 0 || used+size <= budget) {
			kept = append(kept, rows[position].wire())
			used += size
			keptOmitted += omitted[position]
			continue
		}
		if !continued {
			continued = true
			omissions["continuation"] = strconv.Itoa(position)
		}
		cutRows++
		cutBytes += size
	}
	var detail []string
	if continued {
		detail = append(detail, "Parts of "+ref+" past the budget; read on from the continuation.")
	}
	if keptOmitted > 0 {
		detail = append(detail, fmt.Sprintf("Inline evidence exceeded the %d-byte budget (%d bytes omitted); read sw://evidence/%s with a narrower selector for chunked output.", budget, keptOmitted, ref))
	}
	omissions["rows"], omissions["bytes"] = cutRows, cutBytes+keptOmitted
	if stuck && continued {
		omissions["continuation"] = "1"
	}
	if len(detail) > 0 {
		omissions["detail"] = strings.Join(detail, " ")
	}
	if kept == nil {
		kept = []map[string]any{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"contract_version": 9, "view": "evidence", "cursor": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:1:" + strconv.Itoa(seq),
		"budget": map[string]any{"bytes": budget}, "rows": kept, "omissions": omissions,
		"coverage": []any{map[string]any{
			"source": "op_01JBQB3C4D5E6F7G8H9J0K1M01", "status": "checked", "freshness": "current",
			"complete": !continued && keptOmitted == 0,
		}},
	})
}

// base64Lines is n bytes shaped like `base64` output: 76 characters to a line.
func base64Lines(n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		if i%77 == 76 {
			b.WriteByte('\n')
			continue
		}
		b.WriteByte(alphabet[(i*7+i/77)%len(alphabet)])
	}
	return b.String()[:n]
}
