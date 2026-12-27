package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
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
	// M1: full Unicode NFC normalization (č vs c + combining caron)
	if err := checkCASPathCollisions([]string{"note-\u010d.txt", "note-c\u030c.txt"}); err == nil {
		t.Fatal("expected č vs c+U+030C Unicode NFC collision refusal")
	}
	// M1: folded directory-prefix collision (FOO alongside foo/bar)
	if err := checkCASPathCollisions([]string{"dir", "dir/a.txt"}); err == nil {
		t.Fatal("expected directory/file collision refusal")
	}
	if err := checkCASPathCollisions([]string{"FOO", "foo/bar"}); err == nil {
		t.Fatal("expected case-folded FOO vs foo/bar collision refusal")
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

	// H5: newly excluded baseline entries are preserved rather than deleted.
	excluded := planCASSync([]casFileEntry{a}, target, baseline, "fail", true, "b.txt")
	if len(excluded.Deletes) != 0 {
		t.Fatalf("expected excluded b.txt not to be deleted, got %+v", excluded.Deletes)
	}
}

func runPyScript(t *testing.T, homeDir, script string, stdin []byte, args ...string) string {
	t.Helper()
	cmdArgs := append([]string{"-c", script}, args...)
	cmd := exec.Command("python3", cmdArgs...)
	cmd.Env = append(os.Environ(), "HOME="+homeDir)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("python3 failed: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

func TestPyGuestCASApplyRealExecutionWriteDeleteMixedEmptyAndLiveConflicts(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	home := t.TempDir()
	dest := filepath.Join(home, "dest")
	cacheDir := t.TempDir()

	putChunk := func(data []byte) string {
		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])
		enc := base64.StdEncoding.EncodeToString(data)
		runPyScript(t, home, pyGuestCASPut, []byte(enc), digest)
		return digest
	}

	// B2: Write-only plan + empty file (nil/empty chunks, empty deletes) marshals clean JSON arrays.
	dHello := putChunk([]byte("hello-cas"))
	writeOnly := planCASSync(
		[]casFileEntry{
			{Path: "a.txt", Size: 9, Mode: 0o755, SHA256: dHello, Chunks: []string{dHello}},
			{Path: "empty.txt", Size: 0, Mode: 0o644, SHA256: testSHA(""), Chunks: nil},
		},
		map[string]casFileEntry{},
		map[string]string{},
		"fail",
		true,
	)
	raw, err := marshalCASApplyPayload("fail", writeOnly)
	if err != nil {
		t.Fatalf("marshal write-only: %v", err)
	}
	if strings.Contains(string(raw), "null") {
		t.Fatalf("B2 regression: apply payload contained JSON null: %s", string(raw))
	}
	outStr := runPyScript(t, home, pyGuestCASApply, raw, dest)
	resp, err := parseCASApplyResponse(outStr)
	if err != nil || !resp.Applied || resp.Written != 2 || resp.Deleted != 0 {
		t.Fatalf("write-only apply failed: resp=%+v err=%v raw=%s", resp, err, outStr)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "a.txt")); err != nil || string(got) != "hello-cas" {
		t.Fatalf("unexpected a.txt: %q %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "empty.txt")); err != nil || len(got) != 0 {
		t.Fatalf("unexpected empty.txt: %q %v", got, err)
	}

	// Baseline persistence works cleanly.
	scope := casBaselineScope{
		Machine:         "local/vm-1",
		MachineIdentity: "mid-1",
		GuestDir:        dest,
		Sources:         []string{"./src"},
		CacheDir:        cacheDir,
	}
	if err := saveCASBaseline(scope, []casFileEntry{
		{Path: "a.txt", SHA256: dHello},
		{Path: "empty.txt", SHA256: testSHA("")},
	}); err != nil {
		t.Fatalf("saveCASBaseline: %v", err)
	}
	loaded := loadCASBaseline(scope)
	if loaded["a.txt"] != dHello || loaded["empty.txt"] != testSHA("") {
		t.Fatalf("unexpected loaded baseline: %+v", loaded)
	}

	// H3: Concurrent edit between planning and apply under `fail` aborts write and delete safely.
	dNew := putChunk([]byte("new-from-local"))
	concurrentPlan := planCASSync(
		[]casFileEntry{
			{Path: "a.txt", Size: 14, Mode: 0o644, SHA256: dNew, Chunks: []string{dNew}},
		},
		map[string]casFileEntry{
			"a.txt":     {Path: "a.txt", Size: 9, Mode: 0o644, SHA256: dHello},
			"empty.txt": {Path: "empty.txt", Size: 0, Mode: 0o644, SHA256: testSHA("")},
		},
		loaded,
		"fail",
		true,
	)
	// Simulate concurrent edits on the guest AFTER planning and BEFORE apply!
	if err := os.WriteFile(filepath.Join(dest, "a.txt"), []byte("concurrent-guest-edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "empty.txt"), []byte("concurrent-delete-edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	rawConc, err := marshalCASApplyPayload("fail", concurrentPlan)
	if err != nil {
		t.Fatal(err)
	}
	concResp, err := parseCASApplyResponse(runPyScript(t, home, pyGuestCASApply, rawConc, dest))
	if err != nil {
		t.Fatal(err)
	}
	if concResp.Applied || concResp.Written != 0 || concResp.Deleted != 0 || len(concResp.Conflicts) != 2 {
		t.Fatalf("H3 regression: expected live conflict abort with 2 conflicts, got %+v", concResp)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "a.txt")); string(got) != "concurrent-guest-edit" {
		t.Fatalf("H3 regression: a.txt edit clobbered: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "empty.txt")); string(got) != "concurrent-delete-edit" {
		t.Fatalf("H3 regression: empty.txt edit deleted: %q", got)
	}

	// B2: Delete-only plan (writes: []) works cleanly when destination matches base_sha256.
	if err := os.WriteFile(filepath.Join(dest, "empty.txt"), []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	delOnly := casSyncPlan{
		Writes:  nil,
		Deletes: []casDeleteItem{{Path: "empty.txt", BaseSHA256: testSHA("")}},
	}
	rawDel, err := marshalCASApplyPayload("fail", delOnly)
	if err != nil {
		t.Fatal(err)
	}
	delResp, err := parseCASApplyResponse(runPyScript(t, home, pyGuestCASApply, rawDel, dest))
	if err != nil || !delResp.Applied || delResp.Deleted != 1 || delResp.Written != 0 {
		t.Fatalf("delete-only apply failed: resp=%+v err=%v", delResp, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "empty.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected empty.txt deleted, stat err=%v", err)
	}
}

func TestIncrementalSyncUnboundedOver256MiBAndBaselineScopingAndErrors(t *testing.T) {
	// H1: Incremental scan allows > 256 MiB sparse file while archive mode rejects it.
	dir := t.TempDir()
	bigPath := filepath.Join(dir, "sparse-260m.bin")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(260 << 20); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	if _, err := collectFSSyncEntries([]string{bigPath}, nil); err == nil {
		t.Fatal("archive mode must still enforce the 256 MiB raw limit")
	}
	incEntries, err := collectFSSyncEntriesWithLimit([]string{bigPath}, nil, 0)
	if err != nil || len(incEntries) != 1 {
		t.Fatalf("H1 regression: incremental collection must allow > 256 MiB trees: entries=%d err=%v", len(incEntries), err)
	}

	// H5: Baseline path changes when source scope, excludes, repo, or machine identity changes.
	cacheDir := t.TempDir()
	base := casBaselineScope{
		Machine:         "local/vm-1",
		MachineIdentity: "mid-gen-1",
		Dir:             "~/stack/app",
		GuestDir:        "work",
		Repo:            "app",
		Sources:         []string{"src", "docs"},
		Excludes:        []string{"*.log"},
		CacheDir:        cacheDir,
	}
	pBase, err := casBaselineFilePath(base)
	if err != nil {
		t.Fatal(err)
	}
	diffSources := base
	diffSources.Sources = []string{"src"}
	diffExcludes := base
	diffExcludes.Excludes = []string{"*.tmp"}
	diffRepo := base
	diffRepo.Repo = "other"
	diffGen := base
	diffGen.MachineIdentity = "mid-gen-2"
	for name, other := range map[string]casBaselineScope{
		"sources":  diffSources,
		"excludes": diffExcludes,
		"repo":     diffRepo,
		"gen":      diffGen,
	} {
		pOther, err := casBaselineFilePath(other)
		if err != nil {
			t.Fatal(err)
		}
		if pOther == pBase {
			t.Fatalf("H5 regression: baseline key did not change when %s changed", name)
		}
	}

	// H5: machine_identity in pyGuestCASManifest stays identical before and after a missing destination is created.
	if _, lookErr := exec.LookPath("python3"); lookErr == nil {
		homeDir := t.TempDir()
		missingRoot := filepath.Join(homeDir, "new-workspace")
		runManifest := func() string {
			cmd := exec.Command("python3", "-c", pyGuestCASManifest, missingRoot)
			cmd.Env = append(os.Environ(), "HOME="+homeDir)
			cmd.Stdin = strings.NewReader("[]")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("pyGuestCASManifest failed: %v (%s)", err, string(out))
			}
			var parsed struct {
				MachineIdentity string `json:"machine_identity"`
			}
			if err := json.Unmarshal(out, &parsed); err != nil {
				t.Fatalf("unmarshal pyGuestCASManifest output: %v (%s)", err, string(out))
			}
			return parsed.MachineIdentity
		}
		beforeID := runManifest()
		if err := os.MkdirAll(missingRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		afterID := runManifest()
		if beforeID == "" || beforeID != afterID {
			t.Fatalf("H5 regression: machine_identity drifted across destination creation: before=%q after=%q", beforeID, afterID)
		}
	}

	// M2: Malformed or incomplete apply responses return SW_TRANSFER_RECONCILE_REQUIRED.
	for _, bad := range []string{
		"",
		"{broken-json",
		"null",
		"{}",
		`{"applied":true}`,
		`{"applied":true,"written":0}`,
		`{"applied":true,"written":-1,"deleted":0}`,
		`{"applied":true,"written":0,"deleted":-1}`,
	} {
		if _, err := parseCASApplyResponse(bad); err == nil {
			t.Fatalf("M2 regression: expected error on bad apply JSON %q", bad)
		} else {
			var ce *clierror.Error
			if !errors.As(err, &ce) || ce.Code != "SW_TRANSFER_RECONCILE_REQUIRED" {
				t.Fatalf("M2 regression: expected SW_TRANSFER_RECONCILE_REQUIRED for %q, got %v", bad, err)
			}
		}
	}
	if okResp, err := parseCASApplyResponse(`{"applied":true,"written":2,"deleted":1,"conflicts":[]}`); err != nil {
		t.Fatalf("expected valid apply JSON to parse, got %v", err)
	} else if !okResp.Applied || okResp.Written != 2 || okResp.Deleted != 1 {
		t.Fatalf("unexpected parsed response: %+v", okResp)
	}

	unwritable := filepath.Join(t.TempDir(), "file-blocking-dir")
	if err := os.WriteFile(unwritable, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badScope := base
	badScope.CacheDir = unwritable
	if err := saveCASBaseline(badScope, []casFileEntry{{Path: "a.txt", SHA256: testSHA("a")}}); err == nil {
		t.Fatal("M2 regression: expected saveCASBaseline error on unwritable cache path")
	}
}

func TestPyGuestCASApplyDetectsMutationsDuringStaging(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 required for mid-staging apply test")
	}

	// Deterministic mid-staging synchronisation: place a FIFO at the CAS chunk path so
	// pyGuestCASApply completes preflight, enters the staging loop, and blocks reading the
	// chunk. Writing to the FIFO only succeeds after Python opens it for reading inside
	// staging, guaranteeing our concurrent filesystem mutation happens strictly during staging.

	t.Run("keep_both_does_not_overwrite_late_conflict_copy_created_during_staging", func(t *testing.T) {
		home := t.TempDir()
		root := filepath.Join(home, "work")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "note.txt"), []byte("remote-live"), 0o644); err != nil {
			t.Fatal(err)
		}
		incoming := []byte("incoming-during-staging")
		incomingSHA := testSHA(string(incoming))
		shard := filepath.Join(home, ".cache", "sw-cas", incomingSHA[:2])
		if err := os.MkdirAll(shard, 0o700); err != nil {
			t.Fatal(err)
		}
		fifoPath := filepath.Join(shard, incomingSHA)
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}

		payload, err := marshalCASApplyPayload("keep_both", casSyncPlan{
			Writes: []casApplyItem{{
				Path:         "note.txt",
				Size:         int64(len(incoming)),
				Mode:         0o644,
				SHA256:       incomingSHA,
				Chunks:       []string{incomingSHA},
				BaseSHA256:   testSHA("old-base"),
				ConflictCopy: true,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("python3", "-c", pyGuestCASApply, root)
		cmd.Env = append(os.Environ(), "HOME="+home)
		cmd.Stdin = bytes.NewReader(payload)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start python3: %v", err)
		}

		// Opening the FIFO for write blocks until pyGuestCASApply has finished preflight and
		// opened the chunk inside the staging loop!
		wf, err := os.OpenFile(fifoPath, os.O_WRONLY, 0)
		if err != nil {
			_ = cmd.Process.Kill()
			t.Fatalf("open fifo for write: %v", err)
		}
		// Mutate DURING staging: create a file with distinct contents at the exact predicted
		// .sw-conflict-<sha8> path before letting staging finish.
		predicted := filepath.Join(root, "note.txt.sw-conflict-"+incomingSHA[:8])
		if err := os.WriteFile(predicted, []byte("created-during-staging"), 0o644); err != nil {
			_ = wf.Close()
			_ = cmd.Process.Kill()
			t.Fatal(err)
		}
		if _, err := wf.Write(incoming); err != nil {
			_ = wf.Close()
			_ = cmd.Process.Kill()
			t.Fatal(err)
		}
		_ = wf.Close()

		if err := cmd.Wait(); err != nil {
			t.Fatalf("pyGuestCASApply failed: %v stderr=%s stdout=%s", err, stderr.String(), stdout.String())
		}
		resp, err := parseCASApplyResponse(stdout.String())
		if err != nil {
			t.Fatalf("parse response: %v", err)
		}
		if !resp.Applied || resp.Written != 1 {
			t.Fatalf("expected applied=true written=1, got %+v", resp)
		}
		// Original conflict-copy path created during staging MUST stay untouched!
		if got, err := os.ReadFile(predicted); err != nil || string(got) != "created-during-staging" {
			t.Fatalf("H3 regression: late conflict copy was overwritten! got=%q err=%v", string(got), err)
		}
		// Incoming payload MUST land in the -1 suffix slot!
		suffixed := predicted + "-1"
		if got, err := os.ReadFile(suffixed); err != nil || string(got) != string(incoming) {
			t.Fatalf("H3 regression: expected incoming payload at %s, got=%q err=%v", suffixed, string(got), err)
		}
	})

	t.Run("fail_detects_destination_deleted_during_staging_without_recreating", func(t *testing.T) {
		home := t.TempDir()
		root := filepath.Join(home, "work")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		baseContent := []byte("base-content")
		baseSHA := testSHA(string(baseContent))
		dstPath := filepath.Join(root, "tracked.txt")
		if err := os.WriteFile(dstPath, baseContent, 0o644); err != nil {
			t.Fatal(err)
		}
		updated := []byte("updated-content")
		updatedSHA := testSHA(string(updated))
		shard := filepath.Join(home, ".cache", "sw-cas", updatedSHA[:2])
		if err := os.MkdirAll(shard, 0o700); err != nil {
			t.Fatal(err)
		}
		fifoPath := filepath.Join(shard, updatedSHA)
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}

		payload, err := marshalCASApplyPayload("fail", casSyncPlan{
			Writes: []casApplyItem{{
				Path:       "tracked.txt",
				Size:       int64(len(updated)),
				Mode:       0o644,
				SHA256:     updatedSHA,
				Chunks:     []string{updatedSHA},
				BaseSHA256: baseSHA,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("python3", "-c", pyGuestCASApply, root)
		cmd.Env = append(os.Environ(), "HOME="+home)
		cmd.Stdin = bytes.NewReader(payload)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start python3: %v", err)
		}

		// Wait until Python is inside staging reading the chunk, then delete tracked.txt!
		wf, err := os.OpenFile(fifoPath, os.O_WRONLY, 0)
		if err != nil {
			_ = cmd.Process.Kill()
			t.Fatalf("open fifo for write: %v", err)
		}
		if err := os.Remove(dstPath); err != nil {
			_ = wf.Close()
			_ = cmd.Process.Kill()
			t.Fatal(err)
		}
		if _, err := wf.Write(updated); err != nil {
			_ = wf.Close()
			_ = cmd.Process.Kill()
			t.Fatal(err)
		}
		_ = wf.Close()

		if err := cmd.Wait(); err != nil {
			t.Fatalf("pyGuestCASApply failed: %v stderr=%s stdout=%s", err, stderr.String(), stdout.String())
		}
		resp, err := parseCASApplyResponse(stdout.String())
		if err != nil {
			t.Fatalf("parse response: %v", err)
		}
		if resp.Applied || resp.Written != 0 || len(resp.Conflicts) != 1 || resp.Conflicts[0].Reason != "target_deleted" {
			t.Fatalf("H3 regression: expected applied=false with target_deleted conflict, got %+v", resp)
		}
		if _, err := os.Lstat(dstPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("H3 regression: concurrently deleted destination was recreated! err=%v", err)
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("H3 regression: expected no leftover temp files in root, found %d", len(entries))
		}
	})
}

func TestCASSyncScopedBaselineIsolationAndDeleteSafety(t *testing.T) {
	cacheDir := t.TempDir()
	base := casBaselineScope{
		Machine:         "boat/vm1",
		MachineIdentity: "mid-1",
		Dir:             "",
		GuestDir:        "/workspace/repo",
		Sources:         []string{"/tmp/repo"},
		CacheDir:        cacheDir,
	}
	fullPath, err := casBaselineFilePath(base)
	if err != nil {
		t.Fatal(err)
	}
	scopeA := base
	scopeA.ScopedPaths = []string{"pkg/b", "pkg/a/foo.go"}
	pathA, err := casBaselineFilePath(scopeA)
	if err != nil {
		t.Fatal(err)
	}
	scopeAReordered := base
	scopeAReordered.ScopedPaths = []string{"./pkg/a/foo.go", "pkg/b/"}
	pathAReordered, err := casBaselineFilePath(scopeAReordered)
	if err != nil {
		t.Fatal(err)
	}
	scopeB := base
	scopeB.ScopedPaths = []string{"pkg/c"}
	pathB, err := casBaselineFilePath(scopeB)
	if err != nil {
		t.Fatal(err)
	}
	if pathA != pathAReordered {
		t.Fatalf("normalised scoped paths should share baseline: %s != %s", pathA, pathAReordered)
	}
	if pathA == fullPath || pathA == pathB || pathB == fullPath {
		t.Fatalf("disjoint scoped paths and full tree must have distinct baselines: full=%s A=%s B=%s", fullPath, pathA, pathB)
	}

	// planCASSyncScoped MUST NEVER delete paths outside scopedPaths even with allowDelete=true.
	a1 := casFileEntry{Path: "pkg/a/keep.go", Size: 4, Mode: 0o644, SHA256: testSHA("keep"), Chunks: []string{testSHA("keep")}}
	aOld := casFileEntry{Path: "pkg/a/old.go", Size: 3, Mode: 0o644, SHA256: testSHA("old"), Chunks: []string{testSHA("old")}}
	bOutside := casFileEntry{Path: "pkg/b/other.go", Size: 5, Mode: 0o644, SHA256: testSHA("other"), Chunks: []string{testSHA("other")}}
	target := map[string]casFileEntry{
		"pkg/a/keep.go":  a1,
		"pkg/a/old.go":   aOld,
		"pkg/b/other.go": bOutside,
	}
	baseline := map[string]string{
		"pkg/a/keep.go":  a1.SHA256,
		"pkg/a/old.go":   aOld.SHA256,
		"pkg/b/other.go": bOutside.SHA256,
	}
	plan := planCASSyncScoped([]casFileEntry{a1}, target, baseline, "fail", true, nil, []string{"pkg/a"})
	if len(plan.Deletes) != 1 || plan.Deletes[0].Path != "pkg/a/old.go" {
		t.Fatalf("expected only pkg/a/old.go to be deleted, got %+v", plan.Deletes)
	}
	if len(plan.Conflicts) != 0 {
		t.Fatalf("expected no conflicts, got %+v", plan.Conflicts)
	}
}

func TestFSSyncScopedPathsIncrementalLeavesGuestUntouched(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	src := t.TempDir()
	guestHome := t.TempDir()
	guestRepo := filepath.Join(guestHome, "repo")
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	writeSyncTree(t, src, map[string]syncTestFile{
		"pkg/a/one.txt":          {data: "a-v1", mode: 0o644},
		"pkg/a/two.txt":          {data: "a-two", mode: 0o644},
		"pkg/b/syntax_error.txt": {data: "broken", mode: 0o644},
	})
	writeSyncTree(t, guestRepo, map[string]syncTestFile{
		"pkg/b/guest_other.txt": {data: "guest-b-untouched", mode: 0o644},
		"untouched.txt":         {data: "guest-root-untouched", mode: 0o644},
	})

	runPy := func(script, stdin string, args ...string) (int, string, string) {
		cmdArgs := append([]string{"-c", script}, args...)
		cmd := exec.Command("python3", cmdArgs...)
		cmd.Env = append(os.Environ(), "HOME="+guestHome)
		cmd.Stdin = strings.NewReader(stdin)
		var out, errBuf bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				t.Fatalf("python3 exec error: %v", err)
			}
		}
		return code, out.String(), errBuf.String()
	}

	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argvAny, _ := args["argv"].([]any)
		pyArgs := make([]string, 0, len(argvAny))
		for _, a := range argvAny {
			if s, ok := a.(string); ok {
				pyArgs = append(pyArgs, s)
			}
		}
		if len(pyArgs) < 3 || pyArgs[0] != "python3" || pyArgs[1] != "-c" {
			return 1, "", "unexpected argv", nil
		}
		stdin, _ := args["stdin"].(string)
		script := pyArgs[2]
		rest := pyArgs[3:]
		for i, r := range rest {
			if r == "repo" {
				rest[i] = guestRepo
			}
		}
		rc, out, errStr := runPy(script, stdin, rest...)
		return rc, out, errStr, nil
	}

	// First incremental scoped sync: copies pkg/a/* only.
	if _, _, err := f.run("", "fs", "sync", "9054", src, "repo", "--paths", "pkg/a", "--incremental", "-o", "json"); err != nil {
		t.Fatalf("first scoped incremental sync failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "pkg/a/one.txt")); err != nil || string(got) != "a-v1" {
		t.Fatalf("pkg/a/one.txt = %q err=%v", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(guestRepo, "pkg/b/syntax_error.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unscoped host file leaked to guest: err=%v", err)
	}

	// Remove pkg/a/two.txt locally and run incremental --delete: deletes only pkg/a/two.txt,
	// leaves pkg/b/guest_other.txt and untouched.txt completely intact.
	if err := os.Remove(filepath.Join(src, "pkg/a/two.txt")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.run("", "fs", "sync", "9054", src, "repo", "--paths", "pkg/a", "--incremental", "--delete", "-o", "json"); err != nil {
		t.Fatalf("second scoped incremental --delete sync failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(guestRepo, "pkg/a/two.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected pkg/a/two.txt to be deleted, err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "pkg/b/guest_other.txt")); err != nil || string(got) != "guest-b-untouched" {
		t.Fatalf("guest file outside --paths was modified: %q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(guestRepo, "untouched.txt")); err != nil || string(got) != "guest-root-untouched" {
		t.Fatalf("guest root file outside --paths was modified: %q err=%v", string(got), err)
	}
}

func TestCASSyncScopedManifestIgnoresUnrelatedGuestTree(t *testing.T) {
	if _, lookErr := exec.LookPath("python3"); lookErr != nil {
		t.Skip("python3 not installed")
	}
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not restrict root")
	}
	home := t.TempDir()
	guestRepo := filepath.Join(home, "repo")
	if err := os.MkdirAll(filepath.Join(guestRepo, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(guestRepo, "unrelated"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(guestRepo, "pkg", "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(guestRepo, "pkg", "skip.tmp"), []byte("ignored"), 0o644); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(guestRepo, "unrelated", "secret.bin")
	if err := os.WriteFile(unreadable, []byte("no-read"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o644) })
	unreadableDir := filepath.Join(guestRepo, "locked-dir")
	if err := os.MkdirAll(unreadableDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableDir, 0o755) })

	payload, err := json.Marshal(map[string]any{
		"digests":      []string{},
		"scoped_paths": []string{"pkg/a.txt"},
		"excludes":     []string{"*.tmp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-c", pyGuestCASManifest, guestRepo)
	cmd.Env = append(os.Environ(), "HOME="+home)
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("scoped pyGuestCASManifest failed on unrelated 0000 files: %v (%s)", err, string(out))
	}
	var resp struct {
		Entries map[string]casFileEntry `json:"entries"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("invalid manifest JSON: %v (%s)", err, string(out))
	}
	if len(resp.Entries) != 1 {
		t.Fatalf("expected only pkg/a.txt in scoped manifest, got %v", resp.Entries)
	}
	if _, ok := resp.Entries["pkg/a.txt"]; !ok {
		t.Fatalf("missing pkg/a.txt in scoped manifest: %v", resp.Entries)
	}

	// End-to-end incremental sync with --paths pkg/a.txt must succeed despite unrelated 0000 file.
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "pkg", "a.txt"), []byte("hello-v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argvAny, _ := args["argv"].([]any)
		pyArgs := make([]string, 0, len(argvAny))
		for _, a := range argvAny {
			if s, ok := a.(string); ok {
				pyArgs = append(pyArgs, s)
			}
		}
		if len(pyArgs) < 3 || pyArgs[0] != "python3" || pyArgs[1] != "-c" {
			return 1, "", "unexpected argv", nil
		}
		stdin, _ := args["stdin"].(string)
		rest := pyArgs[3:]
		for i, r := range rest {
			if r == "repo" {
				rest[i] = guestRepo
			}
		}
		pyCmd := exec.Command("python3", append([]string{"-c", pyArgs[2]}, rest...)...)
		pyCmd.Env = append(os.Environ(), "HOME="+home)
		pyCmd.Stdin = strings.NewReader(stdin)
		var stdoutBuf, stderrBuf bytes.Buffer
		pyCmd.Stdout = &stdoutBuf
		pyCmd.Stderr = &stderrBuf
		runErr := pyCmd.Run()
		rc := 0
		if runErr != nil {
			var ee *exec.ExitError
			if errors.As(runErr, &ee) {
				rc = ee.ExitCode()
			} else {
				rc = 1
			}
		}
		return rc, stdoutBuf.String(), stderrBuf.String(), nil
	}
	if _, _, err := f.run("", "fs", "sync", "9054", src, "repo", "--paths", "pkg/a.txt", "--incremental", "--conflict", "overwrite", "-o", "json"); err != nil {
		t.Fatalf("incremental scoped sync failed with unrelated 0000 file: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(guestRepo, "pkg", "a.txt"))
	if err != nil || string(got) != "hello-v2" {
		t.Fatalf("pkg/a.txt = %q err=%v", string(got), err)
	}
}

func TestCASSyncRefusesIntermediateGuestSymlink(t *testing.T) {
	if _, lookErr := exec.LookPath("python3"); lookErr != nil {
		t.Skip("python3 not installed")
	}
	for _, policy := range []string{"fail", "overwrite"} {
		t.Run("conflict_"+policy, func(t *testing.T) {
			src := t.TempDir()
			home := t.TempDir()
			guestRepo := filepath.Join(home, "repo")
			outside := filepath.Join(home, "outside")
			t.Setenv("XDG_CACHE_HOME", t.TempDir())

			if err := os.MkdirAll(filepath.Join(src, "pkg"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(src, "pkg", "a.txt"), []byte("escape-payload"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(guestRepo, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(outside, 0o755); err != nil {
				t.Fatal(err)
			}
			outsideSentinel := filepath.Join(outside, "a.txt")
			if err := os.WriteFile(outsideSentinel, []byte("outside-untouched"), 0o644); err != nil {
				t.Fatal(err)
			}
			linkPath := filepath.Join(guestRepo, "pkg")
			if err := os.Symlink(outside, linkPath); err != nil {
				t.Fatal(err)
			}

			// Verify pyGuestCASManifest does not traverse through the symlinked parent.
			manifestPayload, err := json.Marshal(map[string]any{
				"digests":      []string{},
				"scoped_paths": []string{"pkg/a.txt"},
			})
			if err != nil {
				t.Fatal(err)
			}
			mCmd := exec.Command("python3", "-c", pyGuestCASManifest, guestRepo)
			mCmd.Env = append(os.Environ(), "HOME="+home)
			mCmd.Stdin = bytes.NewReader(manifestPayload)
			mOut, err := mCmd.CombinedOutput()
			if err != nil {
				t.Fatalf("pyGuestCASManifest failed: %v (%s)", err, string(mOut))
			}
			var mResp struct {
				Entries map[string]casFileEntry `json:"entries"`
			}
			if err := json.Unmarshal(mOut, &mResp); err != nil {
				t.Fatalf("invalid manifest json: %v (%s)", err, string(mOut))
			}
			if len(mResp.Entries) != 0 {
				t.Fatalf("manifest traversed symlinked parent and leaked entries: %v", mResp.Entries)
			}

			f := startExecFakeDaemon(t)
			f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
				argvAny, _ := args["argv"].([]any)
				pyArgs := make([]string, 0, len(argvAny))
				for _, a := range argvAny {
					if s, ok := a.(string); ok {
						pyArgs = append(pyArgs, s)
					}
				}
				if len(pyArgs) < 3 || pyArgs[0] != "python3" || pyArgs[1] != "-c" {
					return 1, "", "unexpected argv", nil
				}
				stdin, _ := args["stdin"].(string)
				rest := pyArgs[3:]
				for i, r := range rest {
					if r == "repo" {
						rest[i] = guestRepo
					}
				}
				pyCmd := exec.Command("python3", append([]string{"-c", pyArgs[2]}, rest...)...)
				pyCmd.Env = append(os.Environ(), "HOME="+home)
				pyCmd.Stdin = strings.NewReader(stdin)
				var stdoutBuf, stderrBuf bytes.Buffer
				pyCmd.Stdout = &stdoutBuf
				pyCmd.Stderr = &stderrBuf
				runErr := pyCmd.Run()
				rc := 0
				if runErr != nil {
					var ee *exec.ExitError
					if errors.As(runErr, &ee) {
						rc = ee.ExitCode()
					} else {
						rc = 1
					}
				}
				return rc, stdoutBuf.String(), stderrBuf.String(), nil
			}

			stdout, _, err := f.run("", "fs", "sync", "9054", src, "repo", "--paths", "pkg/a.txt", "--incremental", "--conflict", policy, "-o", "json")
			if err == nil {
				t.Fatalf("expected error for symlinked guest parent under --conflict %s, stdout=%s", policy, stdout)
			}
			if !strings.Contains(stdout, "parent_not_directory") {
				t.Fatalf("expected parent_not_directory conflict in output, got stdout=%s err=%v", stdout, err)
			}
			gotOutside, readErr := os.ReadFile(outsideSentinel)
			if readErr != nil || string(gotOutside) != "outside-untouched" {
				t.Fatalf("outside file was modified through guest symlink! got=%q err=%v", string(gotOutside), readErr)
			}
			entries, err := os.ReadDir(outside)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "a.txt" {
				t.Fatalf("unexpected files created in outside dir: %v", entries)
			}
			target, err := os.Readlink(linkPath)
			if err != nil || target != outside {
				t.Fatalf("guest symlink pkg was altered: target=%q err=%v", target, err)
			}
		})
	}
}

func TestCASSyncExcludeMatchesGoPathMatchSemantics(t *testing.T) {
	if _, lookErr := exec.LookPath("python3"); lookErr != nil {
		t.Skip("python3 not installed")
	}
	home := t.TempDir()
	guestRepo := filepath.Join(home, "repo")
	writeSyncTree(t, guestRepo, map[string]syncTestFile{
		"pkg/a.tmp":        {data: "direct-tmp", mode: 0o644},
		"pkg/nested/a.tmp": {data: "nested-tmp", mode: 0o644},
		"pkg/file":         {data: "slash-class", mode: 0o644},
		"pkg/keep.txt":     {data: "keep", mode: 0o644},
		"pkg/b/c.txt":      {data: "keep-nested", mode: 0o644},
	})

	runManifest := func(t *testing.T, excludes []string) map[string]casFileEntry {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"digests":      []string{},
			"scoped_paths": []string{"pkg"},
			"excludes":     excludes,
		})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("python3", "-c", pyGuestCASManifest, guestRepo)
		cmd.Env = append(os.Environ(), "HOME="+home)
		cmd.Stdin = bytes.NewReader(payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pyGuestCASManifest failed: %v (%s)", err, string(out))
		}
		var resp struct {
			Entries map[string]casFileEntry `json:"entries"`
		}
		if err := json.Unmarshal(out, &resp); err != nil {
			t.Fatalf("invalid manifest JSON: %v (%s)", err, string(out))
		}
		return resp.Entries
	}

	t.Run("star does not cross slash", func(t *testing.T) {
		excludes := []string{"pkg/*.tmp"}
		if !fsSyncExcluded("pkg/a.tmp", excludes) {
			t.Fatalf("expected local fsSyncExcluded to exclude pkg/a.tmp for %v", excludes)
		}
		if fsSyncExcluded("pkg/nested/a.tmp", excludes) {
			t.Fatalf("expected local fsSyncExcluded NOT to exclude pkg/nested/a.tmp for %v", excludes)
		}
		entries := runManifest(t, excludes)
		if _, excluded := entries["pkg/a.tmp"]; excluded {
			t.Fatalf("expected guest manifest to exclude pkg/a.tmp for %v, got %v", excludes, entries)
		}
		for _, want := range []string{"pkg/nested/a.tmp", "pkg/file", "pkg/keep.txt", "pkg/b/c.txt"} {
			if _, ok := entries[want]; !ok {
				t.Fatalf("expected guest manifest to include %q for %v, got %v", want, excludes, entries)
			}
		}
	})

	for _, pat := range []string{"pkg[/]file", "pkg[^a]file", "pkg[^z-a]file"} {
		t.Run("character class matches slash "+pat, func(t *testing.T) {
			excludes := []string{pat}
			if !fsSyncExcluded("pkg/file", excludes) {
				t.Fatalf("expected local fsSyncExcluded to exclude pkg/file for %v", excludes)
			}
			if fsSyncExcluded("pkg/keep.txt", excludes) {
				t.Fatalf("expected local fsSyncExcluded NOT to exclude pkg/keep.txt for %v", excludes)
			}
			entries := runManifest(t, excludes)
			if _, excluded := entries["pkg/file"]; excluded {
				t.Fatalf("expected guest manifest to exclude pkg/file for %v, got %v", excludes, entries)
			}
			for _, want := range []string{"pkg/a.tmp", "pkg/nested/a.tmp", "pkg/keep.txt", "pkg/b/c.txt"} {
				if _, ok := entries[want]; !ok {
					t.Fatalf("expected guest manifest to include %q for %v, got %v", want, excludes, entries)
				}
			}
		})
	}

	t.Run("descending range does not match", func(t *testing.T) {
		excludes := []string{"pkg[z-a]file"}
		if fsSyncExcluded("pkg/file", excludes) {
			t.Fatalf("expected local fsSyncExcluded NOT to exclude pkg/file for %v", excludes)
		}
		entries := runManifest(t, excludes)
		for _, want := range []string{"pkg/a.tmp", "pkg/nested/a.tmp", "pkg/file", "pkg/keep.txt", "pkg/b/c.txt"} {
			if _, ok := entries[want]; !ok {
				t.Fatalf("expected guest manifest to include %q for %v, got %v", want, excludes, entries)
			}
		}
	})

	t.Run("character class and escape edge cases match Go path.Match", func(t *testing.T) {
		writeSyncTree(t, guestRepo, map[string]syncTestFile{
			"pkg/-": {data: "dash", mode: 0o644},
			"pkg/a": {data: "a", mode: 0o644},
			"pkg/z": {data: "z", mode: 0o644},
			"pkg/*": {data: "star", mode: 0o644},
		})
		cases := []struct {
			pattern string
			rel     string
		}{
			{"pkg/[-a]", "pkg/-"},
			{"pkg/[-a]", "pkg/a"},
			{"pkg/[a-]", "pkg/a"},
			{"pkg/[]a]", "pkg/a"},
			{`pkg/[\-a]`, "pkg/-"},
			{`pkg/[\-a]`, "pkg/a"},
			{"pkg/[a-z]", "pkg/z"},
			{"pkg/[^a-y]", "pkg/z"},
			{`pkg/\*`, "pkg/*"},
			{`pkg/\*`, "pkg/a"},
		}
		for _, tc := range cases {
			wantExcluded := fsSyncExcluded(tc.rel, []string{tc.pattern})
			entries := runManifest(t, []string{tc.pattern})
			_, present := entries[tc.rel]
			gotExcluded := !present
			if gotExcluded != wantExcluded {
				t.Fatalf("pattern=%q rel=%q: guest excluded=%v, want local=%v", tc.pattern, tc.rel, gotExcluded, wantExcluded)
			}
		}
	})
}
