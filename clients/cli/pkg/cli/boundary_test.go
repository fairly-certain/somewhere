package cli

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestThinCLIImportBoundary enforces Phase G5 of clients/cli/README.md:
// cli/cmd/forge and cli/internal/cli stay a thin UI client of forged and never
// import drained host-execution, runtime, or daemon-worker packages.
func TestThinCLIImportBoundary(t *testing.T) {
	if maxHostDirectCommands != 0 || maxGuestOnlyCommands != 0 || maxRuntimeCommands != 0 {
		t.Fatalf("Phase G5 requires zero non-client ceilings (got b=%d c=%d e=%d)",
			maxHostDirectCommands, maxGuestOnlyCommands, maxRuntimeCommands)
	}

	prefixes := []string{
		"github.com/fairly-certain/somewhere/clients/cli/",
		"github.com/fairly-certain/somewhere/runtime/",
		"github.com/fairly-certain/somewhere/tools/",
	}
	forbidden := map[string]string{
		"internal/appleproxy":            "Apple proxy is served by forged (Step 6b-2)",
		"internal/artifactcache":         "Artifact cache is served by forged (Step 6b-1)",
		"internal/backend/apple":         "Provider backends belong in sw-machined/forged",
		"internal/backend/firecracker":   "Provider backends belong in sw-machined/forged",
		"internal/backend/incus":         "Provider backends belong in sw-machined/forged",
		"internal/baseinputs":            "Firecracker base inputs belong in sw-machined (P5/Step 6d)",
		"internal/baserefresh":           "Base freshness/rollback go through forged (Step 6b-3)",
		"internal/baseseal":              "Base sealing belongs in sw-machined (P5)",
		"internal/baseverify":            "Base verification belongs in sw-machined (P5)",
		"internal/basework":              "Base build work belongs in sw-machined (P5)",
		"internal/compute":               "In-process compute provider wiring belongs in forged/sw-machined",
		"internal/database":              "Database slicing belongs in forge-guest/sw-machined",
		"internal/gitmirror":             "Git mirrors are managed and served by forged (P3b/Step 6b-1)",
		"internal/guestcli":              "Standalone guest CLI belongs in forge-guest (Phase 2A)",
		"internal/logstream":             "Guest log streaming goes through forged (Step 2)",
		"internal/machined":              "Linux host runtime belongs in sw-machined (Phase 2A)",
		"internal/onboarding":            "Host onboarding execution goes through forged (Phase 2A)",
		"internal/providers/apple":       "Compute providers belong in forged/sw-machined (Phase 2A)",
		"internal/providers/firecracker": "Compute providers belong in forged/sw-machined (Phase 2A)",
		"internal/runtimebackup":         "Runtime backup belongs in sw-machined (P5)",
		"internal/runtimecli":            "Standalone host runtime CLI belongs in sw-machined (Phase 2A)",
		"internal/runtimeimage":          "Runtime images belong in sw-machined (P5)",
		"internal/runtimevmm":            "Runtime VMM belongs in sw-machined (P5)",
		"internal/temporaryaccess":       "Temporary access belongs in sw-machined (P5)",
		"internal/workbench":             "Dashboard workbench routes through forged (Phase 2A)",
		"internal/workvpn/helper":        "Native VPN root helper belongs in sw-machined (Step 6c-4)",
		"internal/workvpn/native":        "Native VPN gateway belongs in sw-machined (Step 6c-4)",
	}

	dirs := []string{
		".",
		filepath.Join("..", "..", "cmd", "somewhere"),
		filepath.Join("..", "..", "cmd", "sw"),
	}
	fset := token.NewFileSet()
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			for _, spec := range file.Imports {
				imp, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					continue
				}
				var rel string
				matched := false
				for _, prefix := range prefixes {
					if r, ok := strings.CutPrefix(imp, prefix); ok {
						rel = r
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
				if why, banned := forbidden[rel]; banned {
					t.Errorf("%s imports forbidden package %s: %s", path, rel, why)
				}
			}
		}
	}
}
