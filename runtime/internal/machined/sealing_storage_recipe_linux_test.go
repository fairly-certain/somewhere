package machined

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

//go:embed testdata/sealing_storage_test.py
var sealingStorageTestProgram string

// The same shipped mount/UUID/serial checks run over real ext4 image identities.
// Only the guest namespace and block-node sysfs are modelled; no host mount,
// service, actual block device or global sync is changed by this driver.
func TestCompleteSealingRecipeChecksRealFilesystemIdentitiesWithoutRepair(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	recipe, fixture := filepath.Join(directory, "recipe.py"), filepath.Join(directory, "driver.py")
	for path, program := range map[string]string{recipe: builderPreparationProgram, fixture: sealingStorageTestProgram} {
		if err := os.WriteFile(path, []byte(program), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.CommandContext(t.Context(), "python3", "-I", fixture, recipe)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("complete sealing storage checks failed: %v\n%s", err, output)
	}
}
