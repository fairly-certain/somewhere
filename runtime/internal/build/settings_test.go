package build

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSettingsFollowTheMachine pins the derived limits for the two machine
// sizes in use: the 4 GiB Apple and Apple tickets and the 12 GiB Incus VMs.
func TestSettingsFollowTheMachine(t *testing.T) {
	small := SettingsFor(4096, 0)
	if small.CeilingMiB != 3072 || small.HeapMiB() != 1536 || small.Workers() != 1 || small.NodeOldSpaceMiB() != 1536 {
		t.Fatalf("small=%+v heap=%d workers=%d node=%d", small, small.HeapMiB(), small.Workers(), small.NodeOldSpaceMiB())
	}
	large := SettingsFor(12288, 0)
	if large.CeilingMiB != 10240 || large.HeapMiB() != 3072 || large.Workers() != 2 || large.NodeOldSpaceMiB() != 4096 {
		t.Fatalf("large=%+v heap=%d workers=%d node=%d", large, large.HeapMiB(), large.Workers(), large.NodeOldSpaceMiB())
	}
	if small.MavenOpts() != "-Xmx1536m" || small.NodeOptions() != "--max-old-space-size=1536" {
		t.Fatalf("maven=%s node=%s", small.MavenOpts(), small.NodeOptions())
	}
	if !strings.Contains(small.GradleProperties(), "org.gradle.workers.max=1") || !strings.Contains(small.GradleProperties(), "-Xmx1536m") || !strings.Contains(small.GradleProperties(), "org.gradle.daemon=false") {
		t.Fatalf("gradle=%s", small.GradleProperties())
	}
}

// TestWriteGradlePropertiesKeepsUserLinesAndReplacesTheBlock: a developer's
// own properties survive, the Forge block is replaced in place, and an
// unchanged file is not rewritten.
func TestWriteGradlePropertiesKeepsUserLinesAndReplacesTheBlock(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".gradle", "gradle.properties")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("org.gradle.caching=true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteGradleProperties(home, SettingsFor(4096, 0)); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(first), "org.gradle.caching=true\n"+gradleBlockBegin) || strings.Count(string(first), "org.gradle.jvmargs") != 1 || !strings.Contains(string(first), "-Xmx1536m") {
		t.Fatalf("first=%s", first)
	}
	if _, err := WriteGradleProperties(home, SettingsFor(12288, 0)); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(path)
	if strings.Count(string(second), gradleBlockBegin) != 1 || strings.Contains(string(second), "-Xmx1536m") || !strings.Contains(string(second), "-Xmx3072m") || !strings.HasPrefix(string(second), "org.gradle.caching=true\n") {
		t.Fatalf("second=%s", second)
	}
	info, _ := os.Stat(path)
	if _, err := WriteGradleProperties(home, SettingsFor(12288, 0)); err != nil {
		t.Fatal(err)
	}
	again, _ := os.Stat(path)
	if !again.ModTime().Equal(info.ModTime()) {
		t.Fatal("an unchanged file was rewritten")
	}
}
