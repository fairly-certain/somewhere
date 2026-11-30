package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Before the migration generate, check and lint each print one line and exit 0.
func TestBeforeTheMigrationEachCommandIsANoOp(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "findings.md"), []byte("# Findings\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"generate", "check", "lint"} {
		var out bytes.Buffer
		code, err := run(t.Context(), []string{command, "--root", root}, &out)
		if code != 0 || err != nil {
			t.Errorf("%s: exit %d, %v", command, code, err)
		}
		if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "not migrated yet") {
			t.Errorf("%s printed %q", command, got)
		}
	}
	if code, err := run(t.Context(), []string{"retire"}, &bytes.Buffer{}); code != 2 || err == nil {
		t.Errorf("an unknown command: exit %d, %v", code, err)
	}
}

// migrate refuses an index it cannot turn into entries exactly, and names the row;
// --prepare repairs it, and migrate then writes the folders and check passes.
func TestMigrateNamesTheRowThenPrepareRepairsIt(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"findings.md": "# F\n\n## A\n\n| ID | Finding | Source | Affects | State |\n| --- | --- | --- | --- | --- |\n| F2 | b | c | d | open |\n| F1 | a | c | d | open |\n",
		"implementation-log.md": "# L\n\n| Date | Slice | Host | Brief | Outcome | Commit | Not verified |\n| --- | --- | --- | --- | --- | --- | --- |\n" +
			"| 2026-11-17 | K4 | Linux | Brief | Done |\n",
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if code, err := run(t.Context(), []string{"migrate", "--root", root}, &out); code != 1 || err == nil ||
		!strings.Contains(err.Error(), "line 8 (F1): out of numeric order") || !strings.Contains(err.Error(), "line 5 (2026-11-17, K4): 5 cells") {
		t.Fatalf("migrate: exit %d, %v", code, err)
	}
	if code, err := run(t.Context(), []string{"migrate", "--prepare", "--root", root}, &out); code != 0 || err != nil {
		t.Fatalf("prepare: exit %d, %v", code, err)
	}
	if !strings.Contains(out.String(), "prepared, 2 changes") {
		t.Errorf("prepare printed %q", out.String())
	}
	for _, args := range [][]string{{"migrate"}, {"check"}, {"generate"}} {
		out.Reset()
		if code, err := run(t.Context(), append(args, "--root", root), &out); code != 0 || err != nil {
			t.Fatalf("%s: exit %d, %v: %s", args[0], code, err, out.String())
		}
	}
	if err := os.WriteFile(filepath.Join(root, "findings.md"), []byte("# F\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code, err := run(t.Context(), []string{"check", "--root", root}, &out); code != 1 || err == nil || !strings.Contains(out.String(), "findings.md is stale") {
		t.Errorf("a stale index: exit %d, %v: %s", code, err, out.String())
	}
}
