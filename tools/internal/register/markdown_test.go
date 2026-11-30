package register

import (
	"slices"
	"testing"
)

// A pipe escaped with a backslash or inside a code span is a cell's text, as the log's rows
// hold them: "`$(ls -d ... \| tail -n 1)`" and "`fleet wake|sleep`". A row with a stray space
// does not read back byte for byte.
func TestSplitRowKeepsEscapedPipesAndPipesInCodeSpans(t *testing.T) {
	cases := []struct {
		line  string
		cells []string
		ok    bool
	}{
		{"| a | b |", []string{"a", "b"}, true},
		{"| `$(ls -d \"x\"/*/ \\| tail -n 1)` | b |", []string{"`$(ls -d \"x\"/*/ \\| tail -n 1)`", "b"}, true},
		{"| a \\| b | c |", []string{"a \\| b", "c"}, true},
		{"| `fleet wake|sleep` and `rules add|remove` | c |", []string{"`fleet wake|sleep` and `rules add|remove`", "c"}, true},
		{"| ``a`|`b`` | c |", []string{"``a`|`b``", "c"}, true},
		{"| an `unclosed | c |", []string{"an `unclosed", "c"}, true},
		{"| a |  | c |", []string{"a", "", "c"}, true},
		{"| a |b |", nil, false},
		{"| a  | b |", []string{"a ", "b"}, true},
		{"not a row", nil, false},
	}
	for _, c := range cases {
		cells, ok := splitRow(c.line)
		if ok != c.ok || (c.cells != nil && !slices.Equal(cells, c.cells)) {
			t.Errorf("splitRow(%q) = %q, %v; want %q, %v", c.line, cells, ok, c.cells, c.ok)
		}
		if ok && joinRow(cells) != c.line {
			t.Errorf("joinRow(splitRow(%q)) = %q", c.line, joinRow(cells))
		}
	}
	for text, bare := range map[string]bool{"a \\| b": false, "`a|b`": false, "`a \\| b`": false, "a | b": true, "`a` | b": true, "plain": false} {
		if barePipe(text) != bare {
			t.Errorf("barePipe(%q) = %v", text, !bare)
		}
	}
}

// A relative link gains "../" in an entry and loses it again in the index, anchor and all. An
// absolute URL, an anchor in the same file, a link in a code span and a reference-style link
// are left alone; a reference definition at the start of a line is rewritten. A link an
// entry makes to a file beside it reaches the index through the folder. The registers hold
// no absolute URL, anchor-only link or reference-style link on 17 November 2026.
func TestLinksMoveOneFolderDownAndBack(t *testing.T) {
	cases := []struct{ index, entry string }{
		{"[a](delivery.md#milestones)", "[a](../delivery.md#milestones)"},
		{"[a](../../../reviews/x.md#5-recs), [b](evidence/p7.md)", "[a](../../../../reviews/x.md#5-recs), [b](../evidence/p7.md)"},
		{"![chart](charts/a.svg)", "![chart](../charts/a.svg)"},
		{"[a](https://example.com/x.md) [m](mailto:a@b.c) [h](#here) [r][label]", "[a](https://example.com/x.md) [m](mailto:a@b.c) [h](#here) [r][label]"},
		{"`[a](delivery.md)` and [b](a_(b).md)", "`[a](delivery.md)` and [b](../a_(b).md)"},
		{"[t](x.md \"title\") [e]() [<a>](<y z.md>)", "[t](../x.md \"title\") [e]() [<a>](<y z.md>)"},
		{"[label]: evidence/x.md\n[abs]: https://example.com", "[label]: ../evidence/x.md\n[abs]: https://example.com"},
	}
	for _, c := range cases {
		if got := rewriteLinks(c.index, toEntry); got != c.entry {
			t.Errorf("to the entry: %q\n got  %q\n want %q", c.index, got, c.entry)
		}
		if got := rewriteLinks(c.entry, toIndex("findings")); got != c.index {
			t.Errorf("to the index: %q\n got  %q\n want %q", c.entry, got, c.index)
		}
	}
	if got := rewriteLinks("[F12](F12.md#state)", toIndex("findings")); got != "[F12](findings/F12.md#state)" {
		t.Errorf("a link to a sibling entry reads %q in the index", got)
	}
}

func TestSlug(t *testing.T) {
	cases := []struct {
		text  string
		limit int
		want  string
	}{
		{"Durability (M6)", 0, "durability-m6"},
		{"Open items from cut and partly cut slices", 0, "open-items-from-cut-and-partly-cut-slices"},
		{"The kill gate's event log, made sound", maxSlug, "the-kill-gates-event-log-made-sound"},
		{"The Firecracker gates at once, a first narrow live run", maxSlug, "the-firecracker-gates-at-once-a-first"},
		{"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz", maxSlug, "abcdefghijklmnopqrstuvwxyzabcdefghijklmn"},
		{"—", maxSlug, "entry"},
		{"9", maxSlug, "9"},
	}
	for _, c := range cases {
		if got := slug(c.text, c.limit); got != c.want {
			t.Errorf("slug(%q, %d) = %q, want %q", c.text, c.limit, got, c.want)
		}
	}
}
