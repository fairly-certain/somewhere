package machined

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPortableRestoreGuestRecipeChecksDevicesAndDeclaredMounts(t *testing.T) {
	t.Parallel()
	program := filepath.Join(t.TempDir(), "guest.py")
	if err := os.WriteFile(program, []byte(portableStorageCheckProgram), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "python3", "-I", "testdata/portable_storage_check_test.py", program)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("shipped storage recipe refused its controls: %v\n%s", err, output)
	}
}
