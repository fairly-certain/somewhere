package checktier

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
)

// TestTarget is one integration test target of a crate, a tests/*.rs file or a [[test]].
type TestTarget struct {
	Name string
	// Path is its root file relative to the repository root.
	Path string
	// RequiredFeatures are the features cargo needs to build it at all.
	RequiredFeatures []string
}

// ParseMetadata reads the workspace's members from cargo metadata --format-version 1
// --no-deps, run at root.
func ParseMetadata(root string, data []byte) ([]Crate, error) {
	var meta struct {
		Packages []struct {
			Name         string `json:"name"`
			ManifestPath string `json:"manifest_path"`
			Dependencies []struct {
				Name string  `json:"name"`
				Kind *string `json:"kind"`
				Path string  `json:"path"`
			} `json:"dependencies"`
			Targets []struct {
				Name             string   `json:"name"`
				Kind             []string `json:"kind"`
				SrcPath          string   `json:"src_path"`
				RequiredFeatures []string `json:"required-features"`
			} `json:"targets"`
			Features map[string]any `json:"features"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("cargo metadata: %w", err)
	}
	var out []Crate
	for _, p := range meta.Packages {
		dir, err := filepath.Rel(root, filepath.Dir(p.ManifestPath))
		if err != nil {
			return nil, err
		}
		c := Crate{Name: p.Name, Dir: filepath.ToSlash(dir)}
		for _, d := range p.Dependencies {
			if d.Path == "" {
				continue
			}
			if d.Kind != nil && *d.Kind == "dev" {
				c.DevDeps = append(c.DevDeps, d.Name)
			} else {
				c.Deps = append(c.Deps, d.Name)
			}
		}
		for _, t := range p.Targets {
			for _, k := range t.Kind {
				c.Lib = c.Lib || k == "lib" || k == "rlib"
				if k == "test" {
					src, err := filepath.Rel(root, t.SrcPath)
					if err != nil {
						return nil, err
					}
					c.Tests = append(c.Tests, TestTarget{Name: t.Name, Path: filepath.ToSlash(src), RequiredFeatures: t.RequiredFeatures})
				}
			}
		}
		sort.Slice(c.Tests, func(i, j int) bool { return c.Tests[i].Name < c.Tests[j].Name })
		for f := range p.Features {
			if f != "default" {
				c.Features = append(c.Features, f)
			}
		}
		sort.Strings(c.Features)
		out = append(out, c)
	}
	return out, nil
}
