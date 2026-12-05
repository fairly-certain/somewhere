package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// Reading a retained evidence document whole.
//
// swd's evidence View answers a selector with one row per member of the selected object or
// array, and fits every row to the View's byte budget (8 KiB for an evidence read, whatever
// the caller asks for). A row over the budget is not cut from the page: its value is
// replaced by a preview, with long strings reduced to a head and a tail around a
// "[truncated; N bytes omitted ...]" notice, long arrays to their first items and a
// sentinel, and anything still too large to a stub object. The page says so only for the
// page as a whole: omitted bytes, a detail line and an incomplete coverage.
//
// A reader that wants the document must therefore never take the value of a row from a
// page that left bytes out of its rows. It reads that row's own selector instead, where an
// object or an array answers its members and a long string answers lossless chunks, and
// goes on down until every page it has taken a value from is whole. The readers below do
// that, and fail with SW_EVIDENCE_TRUNCATED rather than hand back a preview as the value.
//
// A page that is only cut, with whole rows and the rest on the next page, reports omitted
// bytes and an incomplete coverage too: the rows after it. Its one difference is the detail
// line, which is then exactly evidencePagedOnly's sentence and nothing more. Only that
// exact line clears a cut page. Any other wording, or none, leaves its rows suspect, which
// costs reads and never a byte.

// evidenceReadBudgets are the byte budgets a read asks for, in order. The first is more
// than swd grants, so swd's own cap applies. A string is cut into lossless chunks only when
// it is longer than half the budget, so a shorter one whose JSON escapes still push its row
// over the budget comes back as a preview at that budget and as chunks at a smaller one.
var evidenceReadBudgets = []int{1 << 20, 2 << 10, 512}

// evidenceDepthLimit bounds how far below a selector a read follows previews.
const evidenceDepthLimit = 128

// evidencePageLimit bounds the pages of one selector's read: 256 MiB of chunks at swd's cap.
const evidencePageLimit = 1 << 16

// evidencePagedOnly is the detail line swd writes for a page it cut between whole rows
// (record_omissions in core/kernel/src/evidence_bound.rs). A page that also shortened a
// row appends a second sentence to it.
func evidencePagedOnly(ref string) string {
	return "Parts of " + ref + " past the budget; read on from the continuation."
}

// evidenceOwnRow reports whether a row is the selected value itself, in one row, and not
// one of its members. swd names the document's root "", which a reader may write "/".
func evidenceOwnRow(rowSelector, selector string) bool {
	if selector == "/" {
		selector = ""
	}
	return rowSelector == selector
}

// evidencePart is one row of an evidence read, and whether the page it came on left bytes
// out of its rows, which makes its value a possible preview.
type evidencePart struct {
	evidenceRow
	partial bool
}

// evidenceParts reads every row the evidence View answers for selector in ref, page after
// page, at the given byte budget.
func (c daemonClient) evidenceParts(ctx context.Context, ref, selector string, budget int) ([]evidencePart, error) {
	if selector == "" {
		selector = "/"
	}
	var parts []evidencePart
	continuation := ""
	for range evidencePageLimit {
		query := url.Values{
			"rows":     {"1000"},
			"bytes":    {strconv.Itoa(budget)},
			"ref":      {ref},
			"selector": {selector},
		}
		if continuation != "" {
			query.Set("cursor", continuation)
		}
		var page struct {
			Coverage  []contract.CoverageEntry `json:"coverage"`
			Rows      []json.RawMessage        `json:"rows"`
			Omissions struct {
				Bytes        int64  `json:"bytes"`
				Continuation string `json:"continuation"`
				Detail       string `json:"detail"`
			} `json:"omissions"`
		}
		if _, err := c.do(ctx, http.MethodGet, "/v1/views/evidence?"+query.Encode(), nil, &page); err != nil {
			return nil, err
		}
		// swd reports what a page left out for the page, never for a row. A page that is cut
		// counts the rows after it in the same figures as the bytes taken out of the rows it
		// kept, so those figures say nothing there and only the exact detail line clears it.
		partial := page.Omissions.Detail != evidencePagedOnly(ref)
		if page.Omissions.Continuation == "" {
			partial = page.Omissions.Bytes > 0 || page.Omissions.Detail != ""
			for _, coverage := range page.Coverage {
				partial = partial || !coverage.Complete
			}
		}
		for _, raw := range page.Rows {
			var row evidenceRow
			if err := json.Unmarshal(raw, &row); err != nil {
				return nil, fmt.Errorf("decode evidence row for %s%s: %w", ref, selector, err)
			}
			parts = append(parts, evidencePart{evidenceRow: row, partial: partial})
		}
		if page.Omissions.Continuation == "" {
			return parts, nil
		}
		if len(page.Rows) == 0 {
			return nil, evidenceTruncated(ref, selector, "swd answered a page with a continuation and no rows")
		}
		if page.Omissions.Continuation == continuation {
			return nil, evidenceTruncated(ref, selector, "swd answered the same continuation twice")
		}
		continuation = page.Omissions.Continuation
	}
	return nil, evidenceTruncated(ref, selector, "its read did not end")
}

// evidenceTruncated is the error of a read that cannot return the whole value.
func evidenceTruncated(ref, selector, why string) error {
	return clierror.New("SW_EVIDENCE_TRUNCATED", fmt.Sprintf("cannot read evidence %s at %s whole: %s", ref, selector, why)).
		WithHint(fmt.Sprintf("Read it in parts with: sw mcp evidence %s --selector <selector>", ref))
}

// evidenceChunks joins the chunk rows of a long string. swd numbers each chunk with its
// byte offset, so a gap or an overlap is an error and never a silently shorter string.
func evidenceChunks(ref, selector string, parts []evidencePart) (string, error) {
	type chunk struct {
		offset int
		text   string
	}
	chunks := make([]chunk, 0, len(parts))
	numbered := 0
	for _, part := range parts {
		if part.Text == nil {
			continue
		}
		next := chunk{offset: len(chunks), text: *part.Text}
		if part.Offset != nil {
			next.offset = *part.Offset
			numbered++
		}
		chunks = append(chunks, next)
	}
	sort.SliceStable(chunks, func(i, j int) bool { return chunks[i].offset < chunks[j].offset })
	var b strings.Builder
	for _, ch := range chunks {
		if numbered == len(chunks) && ch.offset != b.Len() {
			return "", evidenceTruncated(ref, selector, fmt.Sprintf("a chunk starts at byte %d where byte %d was due", ch.offset, b.Len()))
		}
		b.WriteString(ch.text)
	}
	return b.String(), nil
}

// evidenceNarrowable reports whether a row's value is of a kind swd can replace by a
// preview: a string, an object or an array. A number, a boolean and null are never cut.
func evidenceNarrowable(value any) bool {
	switch value.(type) {
	case string, map[string]any, []any:
		return true
	}
	return false
}

// evidenceIsPreview reports whether the value of a selector's own row may be a preview:
// it came on a page that left bytes out of its rows, or it is an object or an array, which
// swd answers as member rows and never in the selector's own row, so that there it can only
// be the stub swd shows for a value no preview fits.
func evidenceIsPreview(partial bool, value any) bool {
	switch value.(type) {
	case map[string]any, []any:
		return true
	}
	return partial && evidenceNarrowable(value)
}

// evidenceValue reads the value at selector in ref whole. preview is what the row of the
// selector's parent showed for it, which tells an object from an array.
func (c daemonClient) evidenceValue(ctx context.Context, ref, selector string, preview any, depth int) (any, error) {
	if depth > evidenceDepthLimit {
		return nil, evidenceTruncated(ref, selector, "the document nests too deeply")
	}
	for _, budget := range evidenceReadBudgets {
		parts, err := c.evidenceParts(ctx, ref, selector, budget)
		if err != nil {
			return nil, err
		}
		if len(parts) == 0 {
			return evidenceEmpty(ref, selector, preview)
		}
		if parts[0].Text != nil {
			for _, part := range parts {
				if part.Text == nil || !evidenceOwnRow(part.Selector, selector) {
					return nil, evidenceTruncated(ref, selector, "swd mixed string chunks with other rows")
				}
			}
			return evidenceChunks(ref, selector, parts)
		}
		if len(parts) == 1 && evidenceOwnRow(parts[0].Selector, selector) {
			// The value itself, in one row: a scalar, or a string short enough not to be cut
			// into chunks at this budget.
			var value any
			if err := json.Unmarshal(parts[0].Value, &value); err != nil {
				return nil, fmt.Errorf("decode evidence %s at %s: %w", ref, selector, err)
			}
			if !evidenceIsPreview(parts[0].partial, value) {
				return value, nil
			}
			continue
		}
		return c.evidenceMembers(ctx, ref, selector, preview, parts, depth)
	}
	return nil, evidenceTruncated(ref, selector, "swd answered a preview at every budget")
}

// evidenceEmpty is the value of a selector that answered no rows: an empty object or array,
// as the preview shows it. A preview with members means the read lost them.
func evidenceEmpty(ref, selector string, preview any) (any, error) {
	switch shown := preview.(type) {
	case []any:
		if len(shown) == 0 {
			return []any{}, nil
		}
	case map[string]any:
		if len(shown) == 0 {
			return map[string]any{}, nil
		}
	}
	return nil, evidenceTruncated(ref, selector, "swd answered no rows for a value that is not empty")
}

// evidenceMembers builds the object or array at selector from its member rows, reading
// each member that came on a partial page from its own selector.
func (c daemonClient) evidenceMembers(ctx context.Context, ref, selector string, preview any, parts []evidencePart, depth int) (any, error) {
	prefix := selector + "/"
	if selector == "/" {
		prefix = "/"
	}
	tokens := make([]string, 0, len(parts))
	values := make([]any, 0, len(parts))
	for _, part := range parts {
		token, isMember := strings.CutPrefix(part.Selector, prefix)
		if !isMember || strings.Contains(token, "/") || part.Text != nil || len(part.Value) == 0 {
			return nil, evidenceTruncated(ref, selector, fmt.Sprintf("swd answered the row %q, which is not one of its members", part.Selector))
		}
		var value any
		if err := json.Unmarshal(part.Value, &value); err != nil {
			return nil, fmt.Errorf("decode evidence %s at %s: %w", ref, part.Selector, err)
		}
		if part.partial && evidenceNarrowable(value) {
			whole, err := c.evidenceValue(ctx, ref, part.Selector, value, depth+1)
			if err != nil {
				return nil, err
			}
			value = whole
		}
		tokens = append(tokens, token)
		values = append(values, value)
	}
	if evidenceIsArray(preview, tokens) {
		return values, nil
	}
	object := make(map[string]any, len(tokens))
	for i, token := range tokens {
		object[unescapeJSONPointerToken(token)] = values[i]
	}
	return object, nil
}

// evidenceIsArray reports whether member rows named tokens are the items of an array. An
// array's rows are named 0, 1, 2 and so on in order, and its preview is an array. A preview
// that is an object naming those members is the object itself. The one remaining case is
// the stub object swd shows for a value too large for any preview, which names none of the
// members: there the rows' names decide, and an object whose members are named exactly 0
// to n-1 in that order (ten at most, since swd sorts an object's members as text) reads as
// an array.
func evidenceIsArray(preview any, tokens []string) bool {
	for i, token := range tokens {
		if token != strconv.Itoa(i) {
			return false
		}
	}
	switch shown := preview.(type) {
	case []any:
		return true
	case map[string]any:
		for _, token := range tokens {
			if _, named := shown[token]; !named {
				return true
			}
		}
		return false
	}
	return true
}
