package contracttest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSampleReadsCommittedContractFixture(t *testing.T) {
	samplesDir := filepath.Join("..", "..", "..", "..", "..", "contract", "samples")
	entries, err := os.ReadDir(samplesDir)
	if err != nil {
		t.Fatalf("read contract/samples: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if data := Sample(t, strings.TrimSuffix(entry.Name(), ".json")); len(data) == 0 {
			t.Fatalf("Sample(%q) returned empty bytes", entry.Name())
		}
		return
	}
	t.Fatal("no sample file found under contract/samples")
}
