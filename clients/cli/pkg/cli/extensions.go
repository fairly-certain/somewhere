package cli

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

const (
	groupCore       = "core"
	groupAdmin      = "admin"
	groupExtensions = "extensions"

	contextHTTPHeader = "X-Sw-Context"
)

// registryCachePathForContext scopes the default registry cache filename by
// active Context: `registry.json` for `default`, `registry-<ctx>.json` for any
// non-default Context.
func registryCachePathForContext(ctxName string) string {
	home, _ := os.UserHomeDir()
	name := strings.TrimSpace(ctxName)
	file := "registry.json"
	if name != "" && name != "default" {
		file = "registry-" + name + ".json"
	}
	return filepath.Join(home, ".local", "state", "somewhere", "registry-cache", file)
}

// isNeverDirectlyCapability reports whether a capability descriptor is marked
// internal / child-only ("Never directly") and must never clutter `--help`.
func isNeverDirectlyCapability(entry contract.CapabilityDescriptor) bool {
	for _, ptr := range []*string{entry.Selection.UseWhen, entry.Selection.AvoidWhen} {
		if ptr != nil && strings.Contains(strings.ToLower(*ptr), "never directly") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(entry.Summary), "never directly")
}

// isSuppressedDynamicCapability excludes internal "Never directly" verbs and
// claims verbs that have static homes under `admin claim` (preventing a
// top-level `link` command collision with `open`/`url`).
func isSuppressedDynamicCapability(entry contract.CapabilityDescriptor) bool {
	if isNeverDirectlyCapability(entry) {
		return true
	}
	switch entry.Capability {
	case capability.ClaimsAssertV1, capability.ClaimsRetractV1:
		return true
	}
	return false
}

// hasDiagnosticsBundleAvailable checks whether an opt-in diagnostics agent
// bundle such as `puca` is mounted or cached in the active Context.
func hasDiagnosticsBundleAvailable(cachePath string) bool {
	if cachePath == "" {
		return false
	}
	cache := readRegistryCache(cachePath)
	for _, entry := range cache.Entries {
		if strings.HasPrefix(entry.Capability, "puca.") {
			return true
		}
		if entry.Bundle != nil && strings.Contains(strings.ToLower(*entry.Bundle), "puca") {
			return true
		}
		if entry.Cli != nil && entry.Cli.Path != nil && len(*entry.Cli.Path) > 0 && (*entry.Cli.Path)[0] == "puca" {
			return true
		}
	}
	return false
}
