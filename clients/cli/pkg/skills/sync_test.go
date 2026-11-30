package skills

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncDirRejectsUnsafeNamesAndPaths(t *testing.T) {
	dir := t.TempDir()

	badCases := []Skill{
		{
			Dir:         "../escape",
			Frontmatter: Frontmatter{Name: "../escape"},
			Files:       map[string][]byte{"SKILL.md": []byte("x")},
		},
		{
			Dir:         "valid-skill",
			Frontmatter: Frontmatter{Name: "valid-skill"},
			Files:       map[string][]byte{"../outside.txt": []byte("x")},
		},
		{
			Dir:         "valid-skill",
			Frontmatter: Frontmatter{Name: "valid-skill"},
			Files:       map[string][]byte{"/abs/SKILL.md": []byte("x")},
		},
	}
	for _, tc := range badCases {
		if _, err := SyncDir(dir, []Skill{tc}); err == nil {
			t.Fatalf("expected SyncDir to reject unsafe skill %+v", tc)
		}
	}
}

func TestSyncDirRefusesForeignFileAndSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file-collision"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "link-collision")); err != nil {
		t.Fatal(err)
	}

	entries, err := SyncDir(dir, []Skill{
		{
			Dir:         "file-collision",
			Frontmatter: Frontmatter{Name: "file-collision"},
			Files:       map[string][]byte{"SKILL.md": []byte("# test\n")},
		},
		{
			Dir:         "link-collision",
			Frontmatter: Frontmatter{Name: "link-collision"},
			Files:       map[string][]byte{"SKILL.md": []byte("# test\n")},
		},
	})
	if err == nil {
		t.Fatal("expected SyncDir to report errors for foreign targets")
	}
	if len(entries) != 2 || entries[0].State != StateForeign || entries[1].State != StateForeign {
		t.Fatalf("expected StateForeign entries, got %+v", entries)
	}
	data, readErr := os.ReadFile(filepath.Join(dir, "file-collision"))
	if readErr != nil || string(data) != "keep" {
		t.Fatalf("expected foreign file untouched, got %q err=%v", string(data), readErr)
	}
	info, statErr := os.Lstat(filepath.Join(dir, "link-collision"))
	if statErr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink untouched, info=%v err=%v", info, statErr)
	}
	manifest, mErr := os.ReadFile(filepath.Join(dir, SyncManifestFile))
	if mErr != nil || strings.Contains(string(manifest), "collision") {
		t.Fatalf("foreign entries must not be recorded in manifest, got %q err=%v", string(manifest), mErr)
	}
}

func TestSyncDirRefusesUnmanagedDirectoryAndPreservesSiblingForgeOld(t *testing.T) {
	dir := t.TempDir()
	unmanagedFile := filepath.Join(dir, "acme-pack", "handwritten.md")
	if err := os.MkdirAll(filepath.Dir(unmanagedFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unmanagedFile, []byte("user authored skill\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	siblingBackupFile := filepath.Join(dir, "acme-pack.forge-old", "keep.md")
	if err := os.MkdirAll(filepath.Dir(siblingBackupFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(siblingBackupFile, []byte("keep sibling backup\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	entries, err := SyncDir(dir, []Skill{
		{
			Dir:         "acme-pack",
			Frontmatter: Frontmatter{Name: "acme-pack"},
			Files:       map[string][]byte{"SKILL.md": []byte("# acme v1\n")},
		},
		{
			Dir:         "beta-pack",
			Frontmatter: Frontmatter{Name: "beta-pack"},
			Files:       map[string][]byte{"SKILL.md": []byte("# beta v1\n")},
		},
	})
	if err == nil {
		t.Fatal("expected SyncDir to refuse overwriting unmanaged directory acme-pack")
	}
	if !strings.Contains(err.Error(), SyncManifestFile) {
		t.Fatalf("expected error referencing %s, got %v", SyncManifestFile, err)
	}
	if len(entries) != 2 || entries[0].State != StateForeign || entries[1].State != StateCurrent {
		t.Fatalf("expected [StateForeign, StateCurrent], got %+v", entries)
	}

	gotUnmanaged, readErr := os.ReadFile(unmanagedFile)
	if readErr != nil || string(gotUnmanaged) != "user authored skill\n" {
		t.Fatalf("unmanaged directory was modified: data=%q err=%v", string(gotUnmanaged), readErr)
	}
	gotSibling, sibErr := os.ReadFile(siblingBackupFile)
	if sibErr != nil || string(gotSibling) != "keep sibling backup\n" {
		t.Fatalf("sibling .forge-old directory was modified: data=%q err=%v", string(gotSibling), sibErr)
	}
	gotBeta, betaErr := os.ReadFile(filepath.Join(dir, "beta-pack", "SKILL.md"))
	if betaErr != nil || string(gotBeta) != "# beta v1\n" {
		t.Fatalf("non-colliding skill beta-pack must still sync: data=%q err=%v", string(gotBeta), betaErr)
	}

	manifest, mErr := os.ReadFile(filepath.Join(dir, SyncManifestFile))
	if mErr != nil {
		t.Fatal(mErr)
	}
	if strings.Contains(string(manifest), "acme-pack") || !strings.Contains(string(manifest), "beta-pack") {
		t.Fatalf("manifest must record only beta-pack, got:\n%s", string(manifest))
	}

	// Subsequent sync omitting acme-pack must NOT prune the user's unmanaged acme-pack directory.
	if _, err := SyncDir(dir, []Skill{
		{
			Dir:         "beta-pack",
			Frontmatter: Frontmatter{Name: "beta-pack"},
			Files:       map[string][]byte{"SKILL.md": []byte("# beta v1\n")},
		},
	}); err != nil {
		t.Fatalf("subsequent sync failed: %v", err)
	}
	if gotAfter, afterErr := os.ReadFile(unmanagedFile); afterErr != nil || string(gotAfter) != "user authored skill\n" {
		t.Fatalf("unmanaged acme-pack must not be pruned on later sync: data=%q err=%v", string(gotAfter), afterErr)
	}
}

func TestSyncDirManagedUpdatePreservesSiblingForgeOld(t *testing.T) {
	dir := t.TempDir()
	siblingBackupFile := filepath.Join(dir, "acme-pack.forge-old", "keep.md")
	if err := os.MkdirAll(filepath.Dir(siblingBackupFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(siblingBackupFile, []byte("precious sibling\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := SyncDir(dir, []Skill{
		{
			Dir:         "acme-pack",
			Frontmatter: Frontmatter{Name: "acme-pack"},
			Files:       map[string][]byte{"SKILL.md": []byte("# acme v1\n")},
		},
	}); err != nil {
		t.Fatalf("round 1 sync failed: %v", err)
	}

	// Round 2 replaces the managed acme-pack directory via replaceDirectory.
	if _, err := SyncDir(dir, []Skill{
		{
			Dir:         "acme-pack",
			Frontmatter: Frontmatter{Name: "acme-pack"},
			Files:       map[string][]byte{"SKILL.md": []byte("# acme v2\n")},
		},
	}); err != nil {
		t.Fatalf("round 2 sync failed: %v", err)
	}

	gotSkill, err := os.ReadFile(filepath.Join(dir, "acme-pack", "SKILL.md"))
	if err != nil || string(gotSkill) != "# acme v2\n" {
		t.Fatalf("expected updated acme-pack v2, got %q err=%v", string(gotSkill), err)
	}
	gotSibling, sibErr := os.ReadFile(siblingBackupFile)
	if sibErr != nil || string(gotSibling) != "precious sibling\n" {
		t.Fatalf("managed update destroyed sibling .forge-old: data=%q err=%v", string(gotSibling), sibErr)
	}
	items, readDirErr := os.ReadDir(dir)
	if readDirErr != nil {
		t.Fatal(readDirErr)
	}
	for _, item := range items {
		if strings.HasPrefix(item.Name(), ".sw-old-acme-pack-") {
			t.Fatalf("leftover temporary backup directory %q", item.Name())
		}
	}
}
