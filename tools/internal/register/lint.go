package register

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Trailer is the commit trailer that lets a commit change an index: the merge queue writes it
// on the commit that regenerates the indexes, and a person without the queue writes it on a
// commit of make registers-generate's output.
const Trailer = "Sw-Generated: registers"

// regenerate says how to bring an index up to date without the merge queue.
const regenerate = "run make registers-generate and commit the two index files alone, with the trailer " + `"` + Trailer + `"`

// Lint checks the entries a change touches, measured from the merge base with base (by
// default origin/main, or main), in commits and in the working tree:
//
//   - an entry parses: its heading names its file, and it has each section of its kind once,
//     each one line;
//   - no cell holds a bare pipe outside a code span, or a link the "../" rule cannot move;
//   - a finding names a section the template has, and has a finding and a state;
//   - a finding new to the change does not reuse an ID on the base, and was allocated by
//     new-finding: its number is below the clone's counter, when the clone has one;
//   - a log entry's name starts with its date, and it has a brief.
//
// It also refuses a hand edit of a generated index. A commit since the base that changes an
// index whose parent was generated must carry the trailer Forge-Generated: registers, change
// nothing but the two indexes, and hold the index its own entries generate; the working tree
// must not change a generated index. It answers ErrNotMigrated when neither register has a
// folder, and an error when a generated index has lost its folder. Lint lists no exceptions;
// LintExcepting takes the reviewed list.
func Lint(ctx context.Context, root, base string) ([]string, error) {
	problems, _, err := LintExcepting(ctx, root, base, nil)
	return problems, err
}

// LintExcepting is Lint with a reviewed list of commits (see Exceptions). A listed commit that
// changes an index is still checked: its index must be what its own entries generate. Only the
// trailer and the rule that the commit changes nothing else are waived. A listed commit that is
// not an ancestor of HEAD is a problem. It also answers one line for each listed commit the
// change reached, so that no exception is used silently.
func LintExcepting(ctx context.Context, root, base string, exceptions []Exception) ([]string, []string, error) {
	migrated := false
	for _, k := range Kinds {
		_, err := os.Stat(filepath.Join(root, k.Folder))
		switch {
		case err == nil:
			migrated = true
		case !errors.Is(err, fs.ErrNotExist):
			return nil, nil, err
		default:
			if err := k.unmigrated(root); !errors.Is(err, ErrNotMigrated) {
				return nil, nil, err
			}
		}
	}
	if !migrated {
		return nil, nil, ErrNotMigrated
	}
	r, err := openRepo(ctx, root)
	if err != nil {
		return nil, nil, err
	}
	mb, err := r.mergeBase(base)
	if err != nil {
		return nil, nil, err
	}
	scope := r.path("")
	if scope == "" {
		scope = "."
	}
	changed, err := r.git("diff", "--name-only", "--no-renames", mb, "--", scope)
	if err != nil {
		return nil, nil, err
	}
	added, err := r.git("diff", "--name-only", "--no-renames", "--diff-filter=A", mb, "--", scope)
	if err != nil {
		return nil, nil, err
	}
	untracked, err := r.git("ls-files", "--others", "--exclude-standard", "--", scope)
	if err != nil {
		return nil, nil, err
	}
	isNew := map[string]bool{}
	for _, p := range append(lines(added), lines(untracked)...) {
		isNew[p] = true
	}
	touched := append(lines(changed), lines(untracked)...)
	listed := map[string]Exception{}
	for _, e := range exceptions {
		listed[e.Commit] = e
	}
	used := map[string]bool{}
	var problems, excepted []string
	for _, k := range Kinds {
		found, err := lintKind(r, mb, k, touched, isNew, listed, used)
		if err != nil {
			return nil, nil, err
		}
		problems = append(problems, found...)
	}
	problems = append(problems, staleExceptions(r, exceptions)...)
	for _, e := range exceptions {
		if used[e.Commit] {
			excepted = append(excepted, fmt.Sprintf("forge-register: excepted %s, listed in %s: %s Its index is what its entries generate.", e.Commit, ExceptionsFile, e.Reason))
		}
	}
	return problems, excepted, nil
}

func lintKind(r repo, mb string, k Kind, touched []string, isNew map[string]bool, listed map[string]Exception, used map[string]bool) ([]string, error) {
	var problems []string
	dir := filepath.Join(r.top, filepath.FromSlash(r.path(k.Folder)))
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil // this register is not migrated; Lint refused a deleted folder
	} else if err != nil {
		return nil, err
	}
	template, err := os.ReadFile(filepath.Join(dir, Template)) // #nosec G304 -- the register's template.
	if err != nil {
		return nil, err
	}
	sections := markers(string(template))
	onBase, err := baseFindings(r, mb, k)
	if err != nil {
		return nil, err
	}
	next, counted, err := counter(r)
	if err != nil {
		return nil, err
	}
	prefix := r.path(k.Folder) + "/"
	for _, p := range touched {
		name, ok := strings.CutPrefix(p, prefix)
		if !ok || strings.Contains(name, "/") || name == Template {
			continue
		}
		data, err := os.ReadFile(filepath.Join(r.top, filepath.FromSlash(p))) // #nosec G304 -- an entry the change touches.
		if errors.Is(err, fs.ErrNotExist) {
			continue // a closed finding
		}
		if err != nil {
			return nil, err
		}
		e, found := k.entryProblems(name, data, sections)
		for _, f := range found {
			problems = append(problems, prefix+f)
		}
		if !k.grouped || e.ID == "" || !isNew[p] {
			continue
		}
		switch {
		case onBase[e.ID]:
			problems = append(problems, fmt.Sprintf("%s: %s already exists on the base %.8s; take a new number with make finding-new", p, e.ID, mb))
		case counted && number(e.ID) >= next:
			problems = append(problems, fmt.Sprintf("%s: %s was never allocated: the clone's counter is at F%d; take a number with make finding-new", p, e.ID, next))
		}
	}
	edits, err := handEdits(r, mb, k, listed, used)
	if err != nil {
		return nil, err
	}
	return append(problems, edits...), nil
}

// entryProblems are what is wrong with one entry's file on its own, each starting with its
// name; sections are the findings' sections the template has. It answers the entry when it
// parses.
func (k Kind) entryProblems(name string, data []byte, sections []string) (Entry, []string) {
	if !strings.HasSuffix(name, ".md") {
		return Entry{}, []string{name + ": not an entry: an entry is a .md file"}
	}
	e, err := k.parse(name, data)
	if err != nil {
		return Entry{}, []string{err.Error()}
	}
	var problems []string
	empty := func(s string) {
		if strings.TrimSpace(e.Text[s]) == "" {
			problems = append(problems, fmt.Sprintf("%s: section %q is empty", name, s))
		}
	}
	for _, s := range k.Sections {
		if barePipe(e.Text[s]) {
			problems = append(problems, fmt.Sprintf("%s: section %q holds a bare | outside a code span, which splits the index's table cell; write \\|", name, s))
		}
		if link := unsafeLink(e.Text[s]); link != "" {
			problems = append(problems, fmt.Sprintf("%s: section %q holds %s, a link the entry and the index cannot both resolve; write a plain relative link", name, s, link))
		}
	}
	if k.grouped {
		if !contains(sections, e.Text["Section"]) {
			problems = append(problems, fmt.Sprintf("%s: section %q is not one of the index's: %s", name, e.Text["Section"], strings.Join(sections, ", ")))
		}
		empty("Finding")
		empty("State")
		return e, problems
	}
	if date := e.ID[:len("2006-01-02")]; e.Text["Date"] != date {
		problems = append(problems, fmt.Sprintf("%s: the name's date %s is not the entry's date %q", name, date, e.Text["Date"]))
	}
	empty("Brief")
	return e, problems
}

var findingRow = regexp.MustCompile(`(?m)^\| (F[1-9][0-9]*) \|`)

// baseFindings are the findings on the base: its folder's files, and the rows of its index
// when that index is generated. The rows of a hand-written index are what the migration turns
// into files, so they are not a reuse.
func baseFindings(r repo, mb string, k Kind) (map[string]bool, error) {
	ids := map[string]bool{}
	if !k.grouped {
		return ids, nil
	}
	if r.exists(mb, r.path(k.Index)) {
		index, err := r.git("show", mb+":"+r.path(k.Index))
		if err != nil {
			return nil, err
		}
		if k.isGenerated(index) {
			for _, m := range findingRow.FindAllStringSubmatch(index, -1) {
				ids[m[1]] = true
			}
		}
	}
	if r.exists(mb, r.path(k.Folder)) {
		names, err := r.git("ls-tree", "--name-only", mb+":"+r.path(k.Folder))
		if err != nil {
			return nil, err
		}
		for _, name := range lines(names) {
			if id := strings.TrimSuffix(name, ".md"); number(id) > 0 {
				ids[id] = true
			}
		}
	}
	return ids, nil
}

// counter is the clone's next free finding number, and whether the clone has a counter.
func counter(r repo) (int, bool, error) {
	shared, err := r.shared()
	if err != nil {
		return 0, false, err
	}
	path := filepath.Join(shared, counterFile)
	text, err := os.ReadFile(path) // #nosec G304 -- the clone's own counter.
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	next, err := strconv.Atoi(strings.TrimSpace(string(text)))
	if err != nil {
		return 0, false, fmt.Errorf("%s: %w", path, err)
	}
	return next, true, nil
}

// handEdits are the changes to a generated index since the base that no generation made. A
// commit whose parent's index holds the generated line must carry the trailer, change only
// the two indexes, and hold the index its own entries generate. A commit whose parent's index
// does not is the migration or a change before it. A listed commit (see Exception) is held to
// the last rule alone, and is marked in used. The working tree must not change an index HEAD
// holds generated.
func handEdits(r repo, mb string, k Kind, listed map[string]Exception, used map[string]bool) ([]string, error) {
	index, folder := r.path(k.Index), r.path(k.Folder)
	commits, err := r.git("log", "--format=%H", mb+"..HEAD", "--", index)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range lines(commits) {
		generated, err := r.generatedAt(k, c+"^")
		if err != nil {
			return nil, err
		}
		if !generated {
			continue
		}
		if _, ok := listed[c]; ok {
			used[c] = true
			found, err := indexGenerates(r, k, c, "is listed in "+ExceptionsFile)
			if err != nil {
				return nil, err
			}
			out = append(out, found...)
			continue
		}
		trailers, err := r.git("log", "-1", "--format=%(trailers:key=Sw-Generated,valueonly)%n%(trailers:key=Forge-Generated,valueonly)", c)
		if err != nil {
			return nil, err
		}
		if !contains(lines(trailers), "registers") {
			out = append(out, fmt.Sprintf("%s: changed by hand in %.8s. The index is generated: change the entries in %s/; to regenerate it without the merge queue, %s", index, c, folder, regenerate))
			continue
		}
		found, err := generatedCommit(r, k, c)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	generated, err := r.generatedAt(k, "HEAD")
	if err != nil {
		return nil, err
	}
	if generated {
		dirty, err := r.git("diff", "--name-only", "HEAD", "--", index)
		if err != nil {
			return nil, err
		}
		if dirty != "" {
			out = append(out, fmt.Sprintf("%s: changed in the working tree; the index is generated. Undo it with git checkout HEAD -- %s; to regenerate it without the merge queue, %s", index, index, regenerate))
		}
	}
	return out, nil
}

// generatedAt says whether the index at a revision holds the generated line; false when the
// revision or the index does not exist.
func (r repo) generatedAt(k Kind, rev string) (bool, error) {
	if !r.exists(rev, r.path(k.Index)) {
		return false, nil
	}
	text, err := r.git("show", rev+":"+r.path(k.Index))
	if err != nil {
		return false, err
	}
	return k.isGenerated(text), nil
}

// generatedCommit checks a commit with the trailer: it changes nothing but the two indexes,
// and its index is what its own entries generate.
func generatedCommit(r repo, k Kind, c string) ([]string, error) {
	var out []string
	changed, err := r.git("diff-tree", "--no-commit-id", "--name-only", "-r", c)
	if err != nil {
		return nil, err
	}
	var others []string
	for _, p := range lines(changed) {
		if p != r.path(Findings.Index) && p != r.path(Log.Index) {
			others = append(others, p)
		}
	}
	if len(others) > 0 {
		out = append(out, fmt.Sprintf("%s: %.8s carries %q but changes more than the two indexes: %s; commit the entries apart from the generation", r.path(k.Index), c, Trailer, strings.Join(others, ", ")))
	}
	found, err := indexGenerates(r, k, c, fmt.Sprintf("carries %q", Trailer))
	if err != nil {
		return nil, err
	}
	return append(out, found...), nil
}

// indexGenerates checks that the index at commit c is what the entries in c generate; why
// says what lets c change the index, for the message.
func indexGenerates(r repo, k Kind, c, why string) ([]string, error) {
	var out []string
	if !r.exists(c, r.path(k.Folder)) {
		return append(out, fmt.Sprintf("%s: %.8s %s, but %s/ is missing there", r.path(k.Index), c, why, r.path(k.Folder))), nil
	}
	files, err := r.folderAt(c, r.path(k.Folder))
	if err != nil {
		return nil, err
	}
	template := files[Template]
	delete(files, Template)
	want, err := k.render(template, files)
	if err != nil {
		return append(out, fmt.Sprintf("%s: %.8s %s, but its entries do not generate: %v", r.path(k.Index), c, why, err)), nil
	}
	have, err := r.blobs([]string{c + ":" + r.path(k.Index)})
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(have[0], want) {
		out = append(out, fmt.Sprintf("%s: %.8s %s, but its index is not what its entries generate, so it was edited by hand; %s", r.path(k.Index), c, why, regenerate))
	}
	return out, nil
}
