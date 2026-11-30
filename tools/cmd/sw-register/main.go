// Command forge-register keeps the core platform's findings and implementation log as one file
// for each entry, with findings.md and implementation-log.md generated from them
// (development-loop-plan.md, phase 4, item 3).
//
//	forge-register migrate [--prepare] [--root DIR]
//	forge-register generate [--root DIR]
//	forge-register check [--root DIR]
//	forge-register lint [--base REF] [--root DIR]
//	forge-register new-finding --section SLUG [--root DIR]
//	forge-register new-log --slice SLICE [--root DIR]
//
// migrate turns each hand-written index into its folder, findings/ and implementation-log/,
// with a template and an entry for each row, and writes the index again from them. It writes
// nothing unless the folder generates the original byte for byte, apart from one generated
// line, and names each row that stops it. --prepare makes the least source repair that lets a
// register migrate (a finding out of numeric order, a row with too few or too many cells),
// writes it to the index and prints each change, for review as a commit of its own.
//
// generate writes the indexes from the entries; check fails, with a summary, when an index
// differs from what its entries generate; lint checks the entries a change touches and refuses
// a hand edit of an index (see register.Lint), apart from the form of the commits in the
// reviewed list register.ExceptionsFile, and prints a line for each one it used. Before the migration each of them prints one
// line and exits 0; once an index holds the generated line, a missing folder is an error.
// The merge queue commits the regenerated indexes; without it, run generate after the entries
// are committed and commit the two index files alone with the trailer
// "Forge-Generated: registers".
//
// new-finding allocates the next F-number under a lock that every worktree of the clone shares
// and writes the finding's skeleton; new-log writes a log entry's skeleton dated today, UTC.
// Each prints the ID and the path. Another clone, such as the Mac's, shares no counter and can
// take the same F-number: that shows as an add/add conflict on one file when the later branch
// rebases, never as a lost finding. Rename the later one with new-finding then.
//
// --root is the folder of both registers, by default docs/proposals/forge/core-platform in
// this checkout.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/register"
)

const usage = "usage: sw-register migrate [--prepare] | generate | check | lint [--base REF] | new-finding --section SLUG | new-log --slice SLICE, each with [--root DIR]"

func main() {
	code, err := run(context.Background(), os.Args[1:], os.Stdout)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "sw-register:", err)
	}
	os.Exit(code)
}

func run(ctx context.Context, args []string, out io.Writer) (int, error) {
	if len(args) == 0 {
		return 2, errors.New(usage)
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "the folder of both registers; by default "+register.DefaultRoot+" in this checkout")
	prepare := flags.Bool("prepare", false, "migrate: repair the indexes so that they migrate, and print each change")
	base := flags.String("base", "", "lint: measure the change from the merge base with this revision; by default origin/main, or main")
	section := flags.String("section", "", "new-finding: the slug of the index section the finding belongs to")
	slice := flags.String("slice", "", "new-log: the slice the entry records, such as K4")
	if err := flags.Parse(args[1:]); err != nil {
		return 2, fmt.Errorf("%w\n%s", err, usage)
	}
	if *root == "" {
		top, err := exec.CommandContext(ctx, "git", "rev-parse", "--show-toplevel").Output() //nolint:forbidigo // debt(process): finds the repository root with git
		if err != nil {
			return 1, fmt.Errorf("not in a checkout; pass --root: %w", err)
		}
		*root = filepath.Join(strings.TrimSpace(string(top)), register.DefaultRoot)
	}
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(out, format+"\n", a...) }
	notMigrated := func() (int, error) {
		say("sw-register: the registers are not migrated yet (no %s/ or %s/ in %s); nothing to do", register.Findings.Folder, register.Log.Folder, *root)
		return 0, nil
	}
	switch args[0] {
	case "migrate":
		if *prepare {
			changes, err := register.Prepare(*root)
			if err != nil {
				return 1, err
			}
			for _, c := range changes {
				say("%s", c)
			}
			say("sw-register: prepared, %d changes; review and commit them, then run migrate", len(changes))
			return 0, nil
		}
		done, err := register.Migrate(*root)
		if err != nil {
			return 1, err
		}
		for _, m := range done {
			say("sw-register: %s: %d rows, %d entries in %s/, %s generated", m.Kind.Name, m.Rows, m.Entries, m.Kind.Folder, m.Kind.Index)
		}
		return 0, nil
	case "generate":
		indexes, err := register.Generate(*root)
		if errors.Is(err, register.ErrNotMigrated) {
			return notMigrated()
		}
		if err != nil {
			return 1, err
		}
		if err := register.Write(*root, indexes); err != nil {
			return 1, err
		}
		say("sw-register: generated %d indexes", len(indexes))
		return 0, nil
	case "check":
		stale, err := register.Stale(*root)
		if errors.Is(err, register.ErrNotMigrated) {
			return notMigrated()
		}
		if err != nil {
			return 1, err
		}
		if len(stale) > 0 {
			for _, s := range stale {
				say("%s", s)
			}
			return 1, errors.New("an index is stale: make registers-generate writes it")
		}
		say("sw-register: the indexes match their entries")
		return 0, nil
	case "lint":
		exceptions, err := register.Exceptions()
		if err != nil {
			return 1, err
		}
		problems, excepted, err := register.LintExcepting(ctx, *root, *base, exceptions)
		if errors.Is(err, register.ErrNotMigrated) {
			return notMigrated()
		}
		if err != nil {
			return 1, err
		}
		if len(problems) > 0 {
			for _, p := range problems {
				say("%s", p)
			}
			return 1, fmt.Errorf("%d problems in the registers", len(problems))
		}
		for _, e := range excepted {
			say("%s", e)
		}
		say("sw-register: the entries the change touches pass")
		return 0, nil
	case "new-finding":
		id, path, err := register.NewFinding(ctx, *root, *section)
		if err != nil {
			return 1, err
		}
		say("%s %s", id, path)
		return 0, nil
	case "new-log":
		id, path, err := register.NewLog(*root, *slice, time.Now())
		if err != nil {
			return 1, err
		}
		say("%s %s", id, path)
		return 0, nil
	}
	return 2, errors.New(usage)
}
