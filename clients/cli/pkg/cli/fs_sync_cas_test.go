package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func testSHA(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

func TestCASPathCollisionsRefuseCaseAndUnicode(t *testing.T) {
	if err := checkCASPathCollisions([]string{"Readme.md", "readme.md"}); err == nil {
		t.Fatal("expected case collision refusal")
	}
	if err := checkCASPathCollisions([]string{"note-\u00e9.txt", "note-e\u0301.txt"}); err == nil {
		t.Fatal("expected Unicode NFC/NFD collision refusal")
	}
	if err := checkCASPathCollisions([]string{"dir", "dir/a.txt"}); err == nil {
		t.Fatal("expected directory/file collision refusal")
	}
	if err := checkCASPathCollisions([]string{"src/a.txt", "src/b.txt"}); err != nil {
		t.Fatalf("unexpected error on distinct paths: %v", err)
	}
}

func TestPlanCASSyncUnchangedEditConflictAndSafeDelete(t *testing.T) {
	a := casFileEntry{Path: "a.txt", Size: 5, Mode: 0o644, SHA256: testSHA("alpha"), Chunks: []string{testSHA("alpha")}}
	b := casFileEntry{Path: "b.txt", Size: 4, Mode: 0o644, SHA256: testSHA("beta"), Chunks: []string{testSHA("beta")}}
	target := map[string]casFileEntry{"a.txt": a, "b.txt": b, "untracked.txt": {Path: "untracked.txt", Size: 1, Mode: 0o644, SHA256: testSHA("u")}}
	baseline := map[string]string{"a.txt": a.SHA256, "b.txt": b.SHA256}

	// Unchanged repeat: 0 writes, 0 chunks needed, 2 unchanged.
	same := planCASSync([]casFileEntry{a, b}, target, baseline, "fail", true)
	if len(same.Writes) != 0 || len(same.NeededChunks) != 0 || same.Unchanged != 2 || len(same.Deletes) != 0 {
		t.Fatalf("unexpected repeat plan: %+v", same)
	}

	// Single-file edit: 1 write, 1 needed chunk, 1 unchanged.
	b2 := casFileEntry{Path: "b.txt", Size: 6, Mode: 0o644, SHA256: testSHA("beta-2"), Chunks: []string{testSHA("beta-2")}}
	edit := planCASSync([]casFileEntry{a, b2}, target, baseline, "fail", true)
	if len(edit.Writes) != 1 || len(edit.NeededChunks) != 1 || edit.Unchanged != 1 {
		t.Fatalf("unexpected edit plan: %+v", edit)
	}

	// Concurrent target modification detected without overwrite.
	targetModified := map[string]casFileEntry{
		"a.txt": {Path: "a.txt", Size: 7, Mode: 0o644, SHA256: testSHA("target!"), Chunks: []string{testSHA("target!")}},
		"b.txt": b,
	}
	a2 := casFileEntry{Path: "a.txt", Size: 7, Mode: 0o644, SHA256: testSHA("source!"), Chunks: []string{testSHA("source!")}}
	conflict := planCASSync([]casFileEntry{a2, b}, targetModified, baseline, "fail", true)
	if len(conflict.Conflicts) != 1 || conflict.Conflicts[0].Reason != "target_modified" || len(conflict.Writes) != 0 {
		t.Fatalf("expected target_modified conflict with 0 writes, got %+v", conflict)
	}

	// KeepBoth marks ConflictCopy while preserving target.
	keep := planCASSync([]casFileEntry{a2, b}, targetModified, baseline, "keep_both", true)
	if len(keep.Writes) != 1 || !keep.Writes[0].ConflictCopy {
		t.Fatalf("expected keep_both ConflictCopy write, got %+v", keep)
	}

	// Safe delete deletes only baseline-matching removed file and leaves untracked file untouched.
	del := planCASSync([]casFileEntry{a}, target, baseline, "fail", true)
	if len(del.Deletes) != 1 || del.Deletes[0].Path != "b.txt" || len(del.Conflicts) != 0 {
		t.Fatalf("expected safe delete of b.txt only, got %+v", del)
	}
}
