package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const cliModulePath = "github.com/fairly-certain/somewhere/clients/cli/"

// pureUIConsumerAllowlist is the complete, explicit allowlist of in-module
// packages that ./cmd/forge may transitively import as a Pure UI Consumer of
// forged (clients/cli/README.md Phase G6).
//
// Any new package added to cmd/forge's transitive closure MUST be a pure UI,
// transport, contract, formatting, or offline-bootstrap (classLocal) package
// and explicitly reviewed into this allowlist. Runtime, provider, machine,
// fleet, guest, database, VPN, credential-broker, deploy, offload, and
// dev-loop packages belong in forged or standalone binaries, never cmd/forge.
var pureUIConsumerAllowlist = map[string]bool{
	"cmd/somewhere":                        true,
	"cmd/sw":                               true,
	"pkg/assets":                           true,
	"pkg/atomicfile":                       true,
	"pkg/capability":                       true,
	"pkg/capacity":                         true,
	"pkg/cli":                              true,
	"pkg/clierror":                         true,
	"pkg/config":                           true,
	"pkg/contract":                         true,
	"pkg/contract/problems":                true,
	"internal/dashboard":                   true,
	"internal/dashboard/features/fleet":    true,
	"internal/dashboard/features/logs":     true,
	"internal/dashboard/features/machines": true,
	"internal/dashboard/features/setup":    true,
	"internal/dashboard/httpui":            true,
	"internal/edgeio":                      true,
	"internal/fanout":                      true,
	"internal/forward":                     true,
	"pkg/guestinfo":                        true,
	"pkg/kernel":                           true,
	"pkg/output":                           true,
	"pkg/qrterm":                           true,
	"internal/progress":                    true,
	"internal/reference":                   true,
	"pkg/role":                             true,
	"internal/routes":                      true,
	"pkg/runner":                           true,
	"pkg/skills":                           true,
	"pkg/skills/generate":                  true,
	"internal/tui/repositorypicker":        true,
	"internal/tui/scriptpicker":            true,
	"pkg/updater":                          true,
	"pkg/version":                          true,
}

func checkPureUIConsumerAllowlist(t *testing.T) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-deps", "./cmd/somewhere", "./cmd/sw")
	cmd.Dir = root
	data, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps ./cmd/somewhere ./cmd/sw: %v", err)
	}
	deps := make(map[string]bool)
	var forbiddenExternal []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		pkg := strings.TrimSpace(line)
		if rel, ok := strings.CutPrefix(pkg, cliModulePath); ok {
			deps[rel] = true
			continue
		}
		if strings.HasPrefix(pkg, "tailscale.com/") {
			forbiddenExternal = append(forbiddenExternal, pkg)
		}
	}
	if !deps["pkg/cli"] {
		t.Fatalf("go list -deps ./cmd/forge did not report pkg/cli (got %d in-module packages)", len(deps))
	}
	var violations []string
	for pkg := range deps {
		if !pureUIConsumerAllowlist[pkg] {
			violations = append(violations, pkg)
		}
	}
	slices.Sort(violations)
	if len(violations) > 0 {
		t.Fatalf("cmd/forge transitively imports non-allowlisted packages (%d): %s", len(violations), strings.Join(violations, ", "))
	}
	slices.Sort(forbiddenExternal)
	if len(forbiddenExternal) > 0 {
		t.Fatalf("cmd/forge transitively imports forbidden external runtime packages: %s", strings.Join(forbiddenExternal, ", "))
	}
}

// TestPureUIConsumerAllowlist locks the Phase G6 boundary: cmd/forge may only
// transitively import packages explicitly enumerated in pureUIConsumerAllowlist.
func TestPureUIConsumerAllowlist(t *testing.T) {
	checkPureUIConsumerAllowlist(t)
}

// TestCmdForgeTransitiveClosureGuardsThinCLIBoundary preserves the historical
// test name while enforcing the strict Phase G6 allowlist.
func TestCmdForgeTransitiveClosureGuardsThinCLIBoundary(t *testing.T) {
	checkPureUIConsumerAllowlist(t)
}

// TestClientsCLIGoModHasZeroInternalOrTailscaleEdges enforces Wave 4 Slice 4C
// leaf purity: clients/cli/go.mod must have zero require/replace edges to
// runtime or tools and zero tailscale.com/* dependencies (even in tests).
func TestClientsCLIGoModHasZeroInternalOrTailscaleEdges(t *testing.T) {
	goModPath := filepath.Join("..", "..", "go.mod")
	data, err := os.ReadFile(goModPath)
	if err != nil {
		t.Fatalf("read %s: %v", goModPath, err)
	}
	content := string(data)
	for _, forbidden := range []string{
		"github.com/fairly-certain/somewhere/runtime",
		"github.com/fairly-certain/somewhere/tools",
		"tailscale.com/",
		"../runtime",
		"../tools",
	} {
		if strings.Contains(content, forbidden) {
			t.Errorf("clients/cli/go.mod must not reference %q", forbidden)
		}
	}
}
