package cli

import (
	"regexp"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestCLISurfaceZeroLegacyForgeOrCustomerTokens walks every Cobra command
// (visible, admin, and hidden) and every local/persistent flag for both the
// `sw` and `somewhere` command trees and fails if any user-facing help string
// still leaks legacy `forge`/`forged`/`forge.yaml`/`forge-bundle` or `mis`
// tokens.
func TestCLISurfaceZeroLegacyForgeOrCustomerTokens(t *testing.T) {
	forbidden := regexp.MustCompile(`(?i)\bforged?\b|forge\.yaml|forge\.toml|forge-bundle|\bmis\b`)
	// tag:forge-boat is the live Tailscale ACL tag enforced by workvpn, swd, and providers/network/vpn-boat.
	stripAllowed := func(s string) string {
		return strings.ReplaceAll(s, "tag:forge-boat", "")
	}

	for _, binary := range []string{"sw", "somewhere"} {
		t.Run(binary, func(t *testing.T) {
			root := NewRootCommand(Dependencies{
				Role:       role.Host,
				BinaryName: binary,
			})
			visited := 0
			var walk func(cmd *cobra.Command)
			walk = func(cmd *cobra.Command) {
				visited++
				path := cmd.CommandPath()
				for _, field := range []struct {
					name  string
					value string
				}{
					{"Use", cmd.Use},
					{"Short", cmd.Short},
					{"Long", cmd.Long},
					{"Example", cmd.Example},
				} {
					if m := forbidden.FindString(stripAllowed(field.value)); m != "" {
						t.Errorf("%s [%s] matched %q in %q", path, field.name, m, field.value)
					}
				}
				checkFlags := func(scope string, fs *pflag.FlagSet) {
					fs.VisitAll(func(f *pflag.Flag) {
						if m := forbidden.FindString(stripAllowed(f.Usage)); m != "" {
							t.Errorf("%s [%s flag --%s] matched %q in %q", path, scope, f.Name, m, f.Usage)
						}
					})
				}
				checkFlags("local", cmd.Flags())
				checkFlags("persistent", cmd.PersistentFlags())
				for _, sub := range cmd.Commands() {
					walk(sub)
				}
			}
			walk(root)
			if visited < 100 {
				t.Fatalf("expected >=100 commands in %s command tree, walked only %d", binary, visited)
			}
		})
	}
}
