package register

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// The migration turns a hand-written index into its folder: a file for each row and the
// template. It is exact or it writes nothing: the folder must generate the index it came from
// byte for byte, apart from the one generated line, and a row that cannot is named.

// parsedRow is one row of an index's table.
type parsedRow struct {
	line  int // 1-based
	group string
	cells []string
	ok    bool // joinRow writes the row back byte for byte
}

// label names a row in a message: its line and its first cell, the ID or the date, with the
// slice for a log row.
func (r parsedRow) label() string {
	if len(r.cells) == 0 {
		return fmt.Sprintf("line %d", r.line)
	}
	s := fmt.Sprintf("line %d (%s", r.line, r.cells[0])
	if len(r.cells) > 1 && logDate.MatchString(r.cells[0]) {
		s += ", " + clip(r.cells[1])
	}
	return s + ")"
}

var logDate = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// parsed is an index read apart: its template, with a marker in place of each table's rows,
// and the rows. groups are the tables' groups in order.
type parsed struct {
	template string
	rows     []parsedRow
	groups   []string
}

// parseIndex reads an index: each table whose header is the kind's columns, and for a
// grouped kind the "##" heading above each, whose slug is its group.
func (k Kind) parseIndex(text string) (parsed, error) {
	lines := strings.Split(text, "\n")
	header := joinRow(k.Columns)
	dashes := make([]string, len(k.Columns))
	for i := range dashes {
		dashes[i] = "---"
	}
	separator := joinRow(dashes)
	var p parsed
	var out []string
	group := ""
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		out = append(out, line)
		if heading, ok := strings.CutPrefix(line, "## "); ok && k.grouped {
			group = slug(heading, 0)
		}
		if line != header || i+1 >= len(lines) || lines[i+1] != separator {
			continue
		}
		if !k.grouped && len(p.groups) > 0 {
			return p, fmt.Errorf("%s: a second table at line %d; the %s has one", k.Index, i+1, k.Name)
		}
		if contains(p.groups, group) {
			return p, fmt.Errorf("%s: a second table under the section %q at line %d", k.Index, group, i+1)
		}
		p.groups = append(p.groups, group)
		out = append(out, separator, strings.TrimSpace(rowsMarker+" "+group)+" -->")
		i += 2
		for ; i < len(lines) && strings.HasPrefix(lines[i], "|"); i++ {
			cells, ok := splitRow(lines[i])
			p.rows = append(p.rows, parsedRow{line: i + 1, group: group, cells: cells, ok: ok})
		}
		i--
	}
	if len(p.groups) == 0 {
		return p, fmt.Errorf("%s: no table with the columns %s", k.Index, strings.Join(k.Columns, ", "))
	}
	p.template = strings.Join(out, "\n")
	return p, nil
}

// problems are the rows that cannot become entries as they stand, and whether migrate
// --prepare repairs every one.
func (k Kind) problems(p parsed) (list []string, repairable bool) {
	repairable = true
	seen := map[string]int{}
	last := map[string]parsedRow{}
	for _, r := range p.rows {
		switch {
		case !r.ok:
			list = append(list, fmt.Sprintf("%s: the row does not read back byte for byte: each cell needs one space on each side of its pipes", r.label()))
			repairable = false
			continue
		case len(r.cells) != len(k.Columns):
			list = append(list, fmt.Sprintf("%s: %d cells where the table has %d", r.label(), len(r.cells), len(k.Columns)))
			continue
		}
		for i, cell := range r.cells {
			if link := unsafeLink(cell); link != "" {
				list = append(list, fmt.Sprintf("%s: the %s cell holds %s, a link the entry and the index cannot both resolve; make it a plain relative link first", r.label(), k.Columns[i], link))
				repairable = false
			}
		}
		id := r.cells[0]
		if k.grouped {
			if number(id) == 0 {
				list = append(list, fmt.Sprintf("%s: %q is not a finding's ID", r.label(), id))
				repairable = false
				continue
			}
			if at, dup := seen[id]; dup {
				list = append(list, fmt.Sprintf("%s: %s is also at line %d", r.label(), id, at))
				repairable = false
			}
			seen[id] = r.line
			if prev, ok := last[r.group]; ok && number(prev.cells[0]) > number(id) {
				list = append(list, fmt.Sprintf("%s: out of numeric order in the section %q, after %s", r.label(), r.group, prev.cells[0]))
			}
			last[r.group] = r
			continue
		}
		if !logDate.MatchString(id) {
			list = append(list, fmt.Sprintf("%s: %q is not a date", r.label(), id))
			repairable = false
			continue
		}
		if prev, ok := last[""]; ok && prev.cells[0] > id {
			list = append(list, fmt.Sprintf("%s: dated before the row above it, %s", r.label(), prev.cells[0]))
			repairable = false
		}
		last[""] = r
	}
	return list, repairable
}

// entries are the files the rows become, by name.
func (k Kind) entries(p parsed) map[string][]byte {
	files := map[string][]byte{}
	ordinal := map[string]int{}
	for _, r := range p.rows {
		e := Entry{Text: map[string]string{}}
		texts := r.cells
		if k.grouped {
			e.ID = r.cells[0]
			e.Text[k.Sections[0]] = r.group
			texts = r.cells[1:]
			for i, t := range texts {
				e.Text[k.Sections[i+1]] = rewriteLinks(t, toEntry)
			}
		} else {
			date := r.cells[0]
			ordinal[date]++
			e.ID = fmt.Sprintf("%s-%04d-%s", date, ordinal[date], slug(r.cells[1], maxSlug))
			for i, t := range texts {
				e.Text[k.Sections[i]] = rewriteLinks(t, toEntry)
			}
		}
		files[e.ID+".md"] = k.format(e)
	}
	return files
}

// Migrated is what a migration wrote for one register.
type Migrated struct {
	Kind    Kind
	Rows    int
	Entries int
}

// Migrate turns each register's index under root into its folder and writes the index again
// from it. It checks both registers before it writes anything, and it refuses a register
// whose folder exists.
func Migrate(root string) ([]Migrated, error) {
	type plan struct {
		k        Kind
		template []byte
		files    map[string][]byte
		index    []byte
		rows     int
	}
	var plans []plan
	var failures []string
	needPrepare := false
	for _, k := range Kinds {
		if _, err := os.Stat(filepath.Join(root, k.Folder)); err == nil {
			return nil, fmt.Errorf("%s already exists: the %s is migrated", filepath.Join(root, k.Folder), k.Name)
		}
		original, err := os.ReadFile(filepath.Join(root, k.Index)) // #nosec G304 -- the register's index.
		if err != nil {
			return nil, err
		}
		p, err := k.parseIndex(string(original))
		if err != nil {
			return nil, err
		}
		if list, repairable := k.problems(p); len(list) > 0 {
			needPrepare = needPrepare || repairable
			failures = append(failures, fmt.Sprintf("%s: %d rows cannot become entries as they stand:\n  %s", k.Index, len(list), strings.Join(list, "\n  ")))
			continue
		}
		files := k.entries(p)
		template := []byte(rewriteLinks(p.template, toEntry))
		index, err := k.render(template, files)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k.Index, err)
		}
		if err := sameButGenerated(k, original, index); err != nil {
			return nil, err
		}
		plans = append(plans, plan{k: k, template: template, files: files, index: index, rows: len(p.rows)})
	}
	if len(failures) > 0 {
		hint := ""
		if needPrepare {
			hint = "\nforge-register migrate --prepare repairs the order and the cell counts in the indexes, as a change of its own to review and commit first"
		}
		return nil, errors.New(strings.Join(failures, "\n") + hint)
	}
	var out []Migrated
	for _, pl := range plans {
		dir := filepath.Join(root, pl.k.Folder)
		if err := os.Mkdir(dir, 0o755); err != nil { // #nosec G301 -- a folder of documents.
			return nil, err
		}
		if err := atomicfile.Write(filepath.Join(dir, Template), pl.template, 0o644, 0o755); err != nil {
			return nil, err
		}
		for name, data := range pl.files {
			if err := atomicfile.Write(filepath.Join(dir, name), data, 0o644, 0o755); err != nil {
				return nil, err
			}
		}
		if err := atomicfile.Write(filepath.Join(root, pl.k.Index), pl.index, 0o644, 0o755); err != nil {
			return nil, err
		}
		out = append(out, Migrated{Kind: pl.k, Rows: pl.rows, Entries: len(pl.files)})
	}
	return out, nil
}

// sameButGenerated checks that the generated index is the original with the generated line
// after its title, and names the first line where it is not.
func sameButGenerated(k Kind, original, generated []byte) error {
	want := strings.Split(string(original), "\n")
	got := strings.Split(string(generated), "\n")
	if len(got) > 1 && got[1] == k.generated() {
		got = append(got[:1:1], got[2:]...)
	}
	for i := 0; i < len(want) || i < len(got); i++ {
		var w, g string
		if i < len(want) {
			w = want[i]
		}
		if i < len(got) {
			g = got[i]
		}
		if w != g || i >= len(want) || i >= len(got) {
			return fmt.Errorf("%s: the entries do not generate the original at line %d:\n  original:  %s\n  generated: %s", k.Index, i+1, clip(w), clip(g))
		}
	}
	return nil
}

// Prepare makes the least change to each unmigrated index that lets it migrate: it moves each
// finding to its numeric place in its section, pads a row with too few cells with empty
// ones, which GitHub shows the same, and joins a row's surplus cells into the overflow column
// (the Outcome of a log row). It answers a line for each change, and writes nothing when no
// change is needed or one row cannot be repaired.
func Prepare(root string) ([]string, error) {
	var changes []string
	writes := map[string][]byte{}
	for _, k := range Kinds {
		if _, err := os.Stat(filepath.Join(root, k.Folder)); err == nil {
			return nil, fmt.Errorf("%s already exists: the %s is migrated", filepath.Join(root, k.Folder), k.Name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		path := filepath.Join(root, k.Index)
		original, err := os.ReadFile(path) // #nosec G304 -- the register's index.
		if err != nil {
			return nil, err
		}
		repaired, said, err := k.prepare(string(original))
		if err != nil {
			return nil, err
		}
		if len(said) > 0 {
			writes[path] = []byte(repaired)
			changes = append(changes, said...)
		}
	}
	for _, path := range sortedNames(writes) {
		if err := atomicfile.Write(path, writes[path], 0o644, 0o755); err != nil {
			return nil, err
		}
	}
	return changes, nil
}

// prepare repairs one index's text and says what it changed.
func (k Kind) prepare(text string) (string, []string, error) {
	p, err := k.parseIndex(text)
	if err != nil {
		return "", nil, err
	}
	if list, repairable := k.problems(p); !repairable {
		return "", nil, fmt.Errorf("%s: rows migrate --prepare cannot repair:\n  %s", k.Index, strings.Join(list, "\n  "))
	}
	lines := strings.Split(text, "\n")
	var said []string
	width := len(k.Columns)
	for i, r := range p.rows {
		cells := r.cells
		switch {
		case len(cells) < width:
			missing := k.Columns[len(cells):]
			said = append(said, fmt.Sprintf("%s: %s, %d cells: added %d empty cells, %s", k.Index, r.label(), len(cells), width-len(cells), strings.Join(missing, ", ")))
			cells = append(cells, make([]string, width-len(cells))...)
		case len(cells) > width:
			surplus := len(cells) - width
			at := k.overflow
			joined := cells[at]
			for _, extra := range cells[at+1 : at+1+surplus] {
				joined += joiner(joined) + extra
			}
			said = append(said, fmt.Sprintf("%s: %s, %d cells: joined cells %d to %d into %s, with %q after cell %d",
				k.Index, r.label(), len(cells), at+1, at+1+surplus, k.Columns[at], joiner(cells[at]), at+1))
			cells = append(append(append([]string{}, cells[:at]...), joined), cells[at+1+surplus:]...)
		}
		p.rows[i].cells = cells
		lines[r.line-1] = joinRow(cells)
	}
	if k.grouped {
		moved := k.reorder(p.rows, lines)
		said = append(said, moved...)
	}
	return strings.Join(lines, "\n"), said, nil
}

// joiner is what goes between a cell's text and the surplus cell joined to it: a space after
// a full stop, colon or semicolon, else a full stop and a space.
func joiner(text string) string {
	if strings.HasSuffix(text, ".") || strings.HasSuffix(text, ";") || strings.HasSuffix(text, ":") {
		return " "
	}
	return ". "
}

// reorder sorts each section's rows by number in place in lines and says which moved.
func (k Kind) reorder(rows []parsedRow, lines []string) []string {
	var said []string
	for start := 0; start < len(rows); {
		end := start
		for end < len(rows) && rows[end].group == rows[start].group {
			end++
		}
		section := append([]parsedRow{}, rows[start:end]...)
		sorted := append([]parsedRow{}, section...)
		sort.SliceStable(sorted, func(i, j int) bool { return number(sorted[i].cells[0]) < number(sorted[j].cells[0]) })
		for i, r := range sorted {
			lines[section[i].line-1] = joinRow(r.cells)
			// A row that moves up is out of order; the rows it passes move down one line each.
			if r.line > section[i].line {
				said = append(said, fmt.Sprintf("%s: moved %s up from line %d to line %d, its numeric place in the section %q", k.Index, r.cells[0], r.line, section[i].line, r.group))
			}
		}
		start = end
	}
	return said
}
