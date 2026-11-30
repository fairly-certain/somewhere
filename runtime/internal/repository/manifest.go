// Package repository models the shared repository manifest and bounded operations.
package repository

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

type Entry struct {
	Path       string `json:"path" yaml:"path"`
	GitLabPath string `json:"gitlab_path" yaml:"gitlab_path"`
	SeedPath   string `json:"seed_path" yaml:"seed_path"`
}

// Manifest is an ordered, duplicate-free repository inventory.
type Manifest struct{ entries []Entry }

// EmbeddedManifest parses the versioned manifest shipped with Forge.
func EmbeddedManifest() (Manifest, error) { return ParseManifest(assets.RepositoryManifest) }

func ParseManifest(data []byte) (Manifest, error) {
	entries := make([]Entry, 0)
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return Manifest{}, clierror.New("SW_REPOSITORY_MANIFEST_INVALID", fmt.Sprintf("manifest line %d must contain path, GitLab path, and seed path", lineNumber))
		}
		entry := Entry{Path: fields[0], GitLabPath: fields[1], SeedPath: fields[2]}
		if err := validateRelative(entry.Path, false); err != nil {
			return Manifest{}, clierror.New("SW_REPOSITORY_MANIFEST_INVALID", fmt.Sprintf("invalid repository path on line %d", lineNumber)).WithCause(err)
		}
		if err := validateRelative(entry.GitLabPath, false); err != nil {
			return Manifest{}, clierror.New("SW_REPOSITORY_MANIFEST_INVALID", fmt.Sprintf("invalid GitLab path on line %d", lineNumber)).WithCause(err)
		}
		if err := validateRelative(entry.SeedPath, true); err != nil {
			return Manifest{}, clierror.New("SW_REPOSITORY_MANIFEST_INVALID", fmt.Sprintf("invalid seed path on line %d", lineNumber)).WithCause(err)
		}
		if seen[entry.Path] {
			return Manifest{}, clierror.New("SW_REPOSITORY_MANIFEST_INVALID", fmt.Sprintf("duplicate repository path %q", entry.Path))
		}
		seen[entry.Path] = true
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return Manifest{}, clierror.New("SW_REPOSITORY_MANIFEST_INVALID", "cannot read repository manifest").WithCause(err)
	}
	return Manifest{entries: entries}, nil
}

func validateRelative(value string, allowParent bool) error {
	if value == "" || filepath.IsAbs(value) || filepath.Clean(value) != value {
		return fmt.Errorf("path must be clean and relative")
	}
	if !allowParent && (value == ".." || strings.HasPrefix(value, ".."+string(filepath.Separator))) {
		return fmt.Errorf("path cannot escape its root")
	}
	if allowParent {
		clean := filepath.Clean(filepath.Join("apps", value))
		if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return fmt.Errorf("seed path escapes the apps root")
		}
	}
	return nil
}

func (m Manifest) Entries() []Entry { return append([]Entry(nil), m.entries...) }
func (m Manifest) Len() int         { return len(m.entries) }

func (m Manifest) Find(path string) (Entry, bool) {
	for _, entry := range m.entries {
		if entry.Path == path {
			return entry, true
		}
	}
	return Entry{}, false
}

// Resolve finds a repository by manifest path or unique directory name, so
// host and guest commands name repositories alike.
func (m Manifest) Resolve(value string) (Entry, error) {
	value = strings.TrimSpace(value)
	if entry, ok := m.Find(value); ok {
		return entry, nil
	}
	matches := make([]Entry, 0)
	for _, entry := range m.Entries() {
		if strings.EqualFold(filepath.Base(entry.Path), value) {
			matches = append(matches, entry)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return Entry{}, clierror.New("SW_REPOSITORY_REFERENCE_INVALID", fmt.Sprintf("repository or alias %q is not in the Forge manifest", value))
	default:
		paths := make([]string, len(matches))
		for index := range matches {
			paths[index] = matches[index].Path
		}
		return Entry{}, clierror.New("SW_REPOSITORY_REFERENCE_AMBIGUOUS", fmt.Sprintf("repository alias %q matches: %s", value, strings.Join(paths, ", "))).
			WithHint("Pass the complete manifest repository path")
	}
}

type Result struct {
	Entry Entry `json:"repository" yaml:"repository"`
	Err   error `json:"-" yaml:"-"`
}

type Operation func(context.Context, Entry) error

// RunBounded executes in parallel while returning results in manifest order.
func RunBounded(ctx context.Context, entries []Entry, concurrency int, operation Operation) ([]Result, error) {
	if concurrency < 1 || concurrency > 64 {
		return nil, clierror.New("SW_REPOSITORY_CONCURRENCY_INVALID", "repository concurrency must be between 1 and 64")
	}
	if operation == nil {
		return nil, clierror.New("SW_REPOSITORY_OPERATION_INVALID", "repository operation is required")
	}
	if len(entries) == 0 {
		return []Result{}, nil
	}
	results := make([]Result, len(entries))
	jobs := make(chan int)
	workers := concurrency
	if workers > len(entries) {
		workers = len(entries)
	}
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				entry := entries[index]
				results[index] = Result{Entry: entry, Err: operation(ctx, entry)}
			}
		}()
	}
	for index := range entries {
		select {
		case jobs <- index:
		case <-ctx.Done():
			close(jobs)
			group.Wait()
			return results, ctx.Err()
		}
	}
	close(jobs)
	group.Wait()
	return results, nil
}
