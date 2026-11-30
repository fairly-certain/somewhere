package config

import (
	"os"
	"path/filepath"
)

// DiscoverBlueprint walks startDir and its ancestors returning the nearest `somewhere.env.ts`
// path, or "" if none exists.
func DiscoverBlueprint(startDir string) string {
	return walkAncestorsForFile(startDir, []string{"somewhere.env.ts"})
}

// DiscoverWorkspaceConfig walks startDir and its ancestors returning the nearest
// workspace configuration file (`somewhere.toml`), or "" if none.
func DiscoverWorkspaceConfig(startDir string) string {
	return walkAncestorsForFile(startDir, []string{"somewhere.toml"})
}

func walkAncestorsForFile(startDir string, names []string) string {
	if startDir == "" {
		return ""
	}
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return ""
	}
	if info, err := os.Stat(dir); err == nil && !info.IsDir() {
		dir = filepath.Dir(dir)
	}
	for {
		for _, name := range names {
			candidate := filepath.Join(dir, name)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}
