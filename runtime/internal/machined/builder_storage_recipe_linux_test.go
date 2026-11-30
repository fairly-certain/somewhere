package machined

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

//go:embed testdata/builder_storage_test.py
var builderStorageTestProgram string

func TestBuilderStorageGuestRecipeRetainsRealFilesystemIntents(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	program, profile, fixture := filepath.Join(directory, "guest.py"), filepath.Join(directory, "profile.json"), filepath.Join(directory, "drive.py")
	for name, contents := range map[string]string{program: builderStorageProgram, profile: builderStorageProfileJSON, fixture: builderStorageTestProgram} {
		if err := os.WriteFile(name, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.CommandContext(t.Context(), "python3", "-I", fixture, program, profile)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("shipped formatter failed its filesystem controls: %v\n%s", err, output)
	}
}
