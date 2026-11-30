package contracttest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLiveDocuments checks documents captured from a real forge, when
// SOMEWHERE_CONTRACT_LIVE_DIR names a directory of <Schema>[.anything].json files.
func TestLiveDocuments(t *testing.T) {
	dir := os.Getenv("SOMEWHERE_CONTRACT_LIVE_DIR")
	if dir == "" {
		t.Skip("set SOMEWHERE_CONTRACT_LIVE_DIR to check captured documents")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no documents in %s", dir)
	}
	schemas := Schemas(t)
	for _, file := range files {
		name, _, _ := strings.Cut(filepath.Base(file), ".")
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			Check(t, schemas, name, data)
		})
	}
}
