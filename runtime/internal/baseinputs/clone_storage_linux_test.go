package baseinputs

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Native sysfs, blkid, mountinfo and fstab observations are independent declared
// inputs. This executes the fixed production program; no host disks are opened.
func TestCompleteCloneStorageRecipeChecksNativeFilesystemAndMountRoles(t *testing.T) {
	t.Parallel()
	program := filepath.Join(t.TempDir(), "clone_storage.py")
	if err := os.WriteFile(program, []byte(cloneStorageProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "python3", "testdata/clone_storage_test.py", program)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("complete clone storage contract: %v\n%s", err, output)
	}
}
