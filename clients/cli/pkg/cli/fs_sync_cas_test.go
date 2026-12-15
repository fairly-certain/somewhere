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
