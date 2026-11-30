package runtimecli

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var modulePrefixes = []string{
	"github.com/fairly-certain/somewhere/clients/cli/",
	"github.com/fairly-certain/somewhere/runtime/",
	"github.com/fairly-certain/somewhere/tools/",
}

var orgPackForbiddenPrefixes = []string{
	"internal/stack",
	"internal/database",
	"internal/misconfig",
	"internal/deploy",
	"internal/scanner",
	"internal/gitlab",
	"internal/jenkins",
	"internal/guestcli",
}

// TestRuntimeAndEvalHaveNoOrgPackImports enforces Wave 4 Slice 4A: the host
// runtime, VPN daemons, eval harness, and thin CLI must have zero transitive
// imports of org-specific Go packages.
func TestRuntimeAndEvalHaveNoOrgPackImports(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		dir     string
		targets []string
	}{
		{dir: filepath.Join(repoRoot, "runtime"), targets: []string{"./cmd/sw-machined", "./cmd/sw-vpnd", "./cmd/sw-vpn-helper"}},
		{dir: filepath.Join(repoRoot, "tools"), targets: []string{"./cmd/sw-eval"}},
		{dir: filepath.Join(repoRoot, "clients", "cli"), targets: []string{"./cmd/somewhere", "./cmd/sw"}},
	}
	var violations []string
	seen := map[string]bool{}
	for _, check := range checks {
		args := append([]string{"list", "-deps"}, check.targets...)
		cmd := exec.Command("go", args...)
		cmd.Dir = check.dir
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go %s in %s: %v", strings.Join(args, " "), check.dir, err)
		}
		for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
			pkg := strings.TrimSpace(line)
			var rel string
			matched := false
			for _, prefix := range modulePrefixes {
				if r, ok := strings.CutPrefix(pkg, prefix); ok {
					rel = r
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			for _, forbidden := range orgPackForbiddenPrefixes {
				if rel == forbidden || strings.HasPrefix(rel, forbidden+"/") {
					if !seen[rel] {
						seen[rel] = true
						violations = append(violations, rel)
					}
				}
			}
		}
	}
	slices.Sort(violations)
	if len(violations) > 0 {
		t.Fatalf("runtime/eval/cli targets transitively import org-pack packages: %s", strings.Join(violations, ", "))
	}
}
