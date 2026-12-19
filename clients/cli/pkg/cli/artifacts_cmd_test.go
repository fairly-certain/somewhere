package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArtifactsCommandListGetPublishMaterializeRetire(t *testing.T) {
	f := startTransferFakeDaemon(t)
	payload := []byte("verified durable offload artefact payload\n")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])
	artID := "art_0123456789abcdef0123456789abcdef"
	retiredID := "art_fedcba9876543210fedcba9876543210"

	f.artifactRows = []map[string]any{
		{
			"artifact_id": artID,
			"path":        "dist/release.bin",
			"sha256":      "sha256:" + wantSHA,
			"size_bytes":  len(payload),
			"state":       "active",
			"instance":    "boat",
			"machine":     "build-1",
		},
		{
			"artifact_id": retiredID,
			"path":        "dist/old.bin",
			"sha256":      "sha256:" + wantSHA,
			"size_bytes":  len(payload),
			"state":       "retired",
		},
	}
	f.artifactBodies[artID] = payload
	f.artifactHeaders[artID] = "sha256:" + wantSHA

	// List active artefacts.
	out, _, err := f.run(t, "artifacts", "ls", "--state", "active", "-o", "json")
	if err != nil {
		t.Fatalf("artifacts ls: %v", err)
	}
	var listResp struct {
		Artifacts []artifactViewRow `json:"artifacts"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil {
		t.Fatalf("decode ls json: %v\n%s", err, out)
	}
	if len(listResp.Artifacts) != 1 || listResp.Artifacts[0].ArtifactID != artID {
		t.Fatalf("unexpected artifacts: %+v", listResp.Artifacts)
	}

	// Get into a directory uses safe basename from row.Path.
	destDir := filepath.Join(t.TempDir(), "dist")
	out, _, err = f.run(t, "artifacts", "get", artID, destDir+string(filepath.Separator), "-o", "json")
	if err != nil {
		t.Fatalf("artifacts get dir: %v", err)
	}
	var rec artifactGetRecord
	if err := json.Unmarshal([]byte(out), &rec); err != nil {
		t.Fatalf("decode get json: %v\n%s", err, out)
	}
	wantDir := destDir
	if resolved, err := filepath.EvalSymlinks(destDir); err == nil {
		wantDir = resolved
	}
	wantFile := filepath.Join(wantDir, "release.bin")
	if rec.DestPath != wantFile || rec.SHA256 != wantSHA || rec.SizeBytes != int64(len(payload)) {
		t.Fatalf("unexpected get record: %+v", rec)
	}
	gotBytes, err := os.ReadFile(wantFile)
	if err != nil || string(gotBytes) != string(payload) {
		t.Fatalf("downloaded bytes mismatch: err=%v got=%q", err, string(gotBytes))
	}

	// Get rejects retired artefacts.
	if _, _, err := f.run(t, "artifacts", "get", retiredID, filepath.Join(t.TempDir(), "old.bin")); err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_MISSING") {
		t.Fatalf("expected SW_RUN_ARTIFACT_MISSING for retired artifact, got %v", err)
	}

	// Get rejects digest corruption and leaves existing target untouched.
	existing := filepath.Join(t.TempDir(), "keep.bin")
	if err := os.WriteFile(existing, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.artifactBodies[artID] = []byte("corrupted durable offload artefact payload")
	f.mu.Unlock()
	if _, _, err := f.run(t, "artifacts", "get", artID, existing); err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_DIGEST") {
		t.Fatalf("expected SW_RUN_ARTIFACT_DIGEST on corrupted stream, got %v", err)
	}
	kept, _ := os.ReadFile(existing)
	if string(kept) != "original" {
		t.Fatalf("existing file was modified after digest failure: %q", string(kept))
	}

	// Get rejects a symlinked parent directory (pinned *os.Root walk).
	realTargetDir := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(realTargetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	symBase := t.TempDir()
	symParent := filepath.Join(symBase, "linked-parent")
	if err := os.Symlink(realTargetDir, symParent); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.artifactBodies[artID] = payload
	f.mu.Unlock()
	if _, _, err := f.run(t, "artifacts", "get", artID, filepath.Join(symParent, "sub", "escape.bin")); err == nil || !strings.Contains(err.Error(), "SW_RUN_ARTIFACT_UNDECLARED") {
		t.Fatalf("expected SW_RUN_ARTIFACT_UNDECLARED for symlinked parent, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(realTargetDir, "sub")); !os.IsNotExist(statErr) {
		t.Fatalf("must not create subdirectories through a symlinked parent")
	}

	// Publish, materialize, and retire submit the matching kernel capabilities.
	if _, _, err := f.run(t, "fs", "artifacts", "publish", "boat/build-1", "dist/release.bin"); err != nil {
		t.Fatalf("artifacts publish: %v", err)
	}
	if _, _, err := f.run(t, "artifacts", "materialize", artID, "local/mac-1", "dist/release.bin", "--mode", "0755"); err != nil {
		t.Fatalf("artifacts materialize: %v", err)
	}
	if _, _, err := f.run(t, "artifacts", "retire", artID); err != nil {
		t.Fatalf("artifacts retire: %v", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.submitted) != 3 {
		t.Fatalf("expected 3 kernel submissions, got %d: %+v", len(f.submitted), f.submitted)
	}
	if f.submitted[0]["capability"] != "artifacts.publish.v1" ||
		f.submitted[1]["capability"] != "artifacts.materialize.v1" ||
		f.submitted[2]["capability"] != "artifacts.retire.v1" {
		t.Fatalf("unexpected submitted capabilities: %+v", f.submitted)
	}
}
