package machined

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

//go:embed testdata/public_build_delivery_test.py
var publicBuildDeliveryTestProgram string

func TestPublicBuildPinnedPublisherRecoversWithoutReplacingForeignFiles(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	program, fixture := filepath.Join(directory, "delivery.py"), filepath.Join(directory, "drive.py")
	for name, contents := range map[string]string{program: publicBuildDeliveryProgram, fixture: publicBuildDeliveryTestProgram} {
		if err := os.WriteFile(name, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.CommandContext(t.Context(), "python3", "-I", fixture, program)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("pinned publisher failed its real filesystem controls: %v\n%s", err, output)
	}
}
