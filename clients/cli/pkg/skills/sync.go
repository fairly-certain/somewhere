package skills

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// SyncManifestFile records which skill directories inside a `forge skills sync --dir`
// target were created by Forge so stale synced skills can be pruned without touching
// user-authored skills in the same directory.
const SyncManifestFile = ".sw-skills-sync.json"

var syncSkillNamePattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

type syncManifest struct {
	Managed []string `json:"managed"`
}

// SyncDir writes each skill in synced into dir atomically and prunes only stale
// skill directories recorded in SyncManifestFile from previous syncs. Unrelated
// user-authored directories in dir are preserved untouched, and symlinks,
// non-directory targets, or pre-existing directories not recorded in
// SyncManifestFile at a synced skill's path are refused with StateForeign.
func SyncDir(dir string, synced []Skill) ([]Entry, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	desired := make(map[string]struct{}, len(synced))
	for _, skill := range synced {
		if err := validateSyncSkill(skill); err != nil {
			return nil, err
		}
		if _, dup := desired[skill.Name]; dup {
			return nil, fmt.Errorf("duplicate synced skill %q", skill.Name)
		}
		desired[skill.Name] = struct{}{}
	}

	manifestPath := filepath.Join(dir, SyncManifestFile)
	prevManaged, err := readSyncManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	prevSet := make(map[string]struct{}, len(prevManaged))
	for _, name := range prevManaged {
		prevSet[name] = struct{}{}
	}

	nextManaged := make(map[string]struct{}, len(synced))
	entries := make([]Entry, 0, len(synced))
	var failures []error

	for _, skill := range synced {
		target := filepath.Join(dir, skill.Name)
		entry := Entry{Name: skill.Name, Path: target}
		info, statErr := os.Lstat(target)
		if statErr == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
			failures = append(failures, fmt.Errorf("%s: %s is not a plain directory; refusing to replace it", skill.Name, target))
			entry.State = StateForeign
			entries = append(entries, entry)
			continue
		}
		if statErr != nil && !os.IsNotExist(statErr) {
			failures = append(failures, fmt.Errorf("%s: stat %s: %w", skill.Name, target, statErr))
			entry.State = StateMissing
			entries = append(entries, entry)
			if _, was := prevSet[skill.Name]; was {
				nextManaged[skill.Name] = struct{}{}
			}
			continue
		}
		if statErr == nil {
			if _, was := prevSet[skill.Name]; !was {
				failures = append(failures, fmt.Errorf("%s: %s already exists and is not managed by %s; refusing to overwrite existing directory", skill.Name, target, SyncManifestFile))
				entry.State = StateForeign
				entries = append(entries, entry)
				continue
			}
		}
		before := stateOf(target, skill)
		if before != StateCurrent {
			if err := replaceDirectory(target, skill); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", skill.Name, err))
				entry.State = before
				entries = append(entries, entry)
				if _, was := prevSet[skill.Name]; was {
					nextManaged[skill.Name] = struct{}{}
				}
				continue
			}
		}
		entry.State = StateCurrent
		entries = append(entries, entry)
		nextManaged[skill.Name] = struct{}{}
	}

	// Prune only stale directories that a previous SyncDir recorded in SyncManifestFile.
	for _, oldName := range prevManaged {
		if _, keep := desired[oldName]; keep {
			continue
		}
		if !syncSkillNamePattern.MatchString(oldName) {
			continue
		}
		target := filepath.Join(dir, oldName)
		info, statErr := os.Lstat(target)
		if os.IsNotExist(statErr) {
			continue
		}
		if statErr != nil {
			failures = append(failures, fmt.Errorf("prune %s: %w", oldName, statErr))
			nextManaged[oldName] = struct{}{}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			// User replaced the managed slot with a symlink or non-directory; leave it alone.
			continue
		}
		if err := os.RemoveAll(target); err != nil {
			failures = append(failures, fmt.Errorf("prune %s: %w", oldName, err))
			nextManaged[oldName] = struct{}{}
		}
	}

	if err := writeSyncManifest(manifestPath, nextManaged); err != nil {
		failures = append(failures, err)
	}
	return entries, errors.Join(failures...)
}

func validateSyncSkill(skill Skill) error {
	if !syncSkillNamePattern.MatchString(skill.Name) {
		return fmt.Errorf("invalid skill name %q", skill.Name)
	}
	if skill.Dir != "" && skill.Dir != skill.Name {
		return fmt.Errorf("skill %q has mismatched directory name %q", skill.Name, skill.Dir)
	}
	for rel := range skill.Files {
		if err := validateSyncRelPath(skill.Name, rel); err != nil {
			return err
		}
	}
	return nil
}

func validateSyncRelPath(skillName, rel string) error {
	if rel == "" || strings.Contains(rel, "\\") || strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) {
		return fmt.Errorf("skill %q contains invalid relative path %q", skillName, rel)
	}
	cleaned := path.Clean(rel)
	if cleaned != rel || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("skill %q contains unsafe path %q", skillName, rel)
	}
	return nil
}

func readSyncManifest(manifestPath string) ([]string, error) {
	info, err := os.Lstat(manifestPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", manifestPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		return nil, fmt.Errorf("%s is not a plain file; refusing to read sync manifest", manifestPath)
	}
	data, err := os.ReadFile(manifestPath) // #nosec G304 -- sync manifest inside caller's skill directory.
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", manifestPath, err)
	}
	var manifest syncManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse %s: %w", manifestPath, err)
	}
	return manifest.Managed, nil
}

func writeSyncManifest(manifestPath string, managed map[string]struct{}) error {
	if info, err := os.Lstat(manifestPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			return fmt.Errorf("%s is not a plain file; refusing to overwrite sync manifest", manifestPath)
		}
	}
	names := make([]string, 0, len(managed))
	for name := range managed {
		names = append(names, name)
	}
	sort.Strings(names)
	encoded, err := json.MarshalIndent(syncManifest{Managed: names}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", manifestPath, err)
	}
	encoded = append(encoded, '\n')
	if err := atomicfile.Write(manifestPath, encoded, 0o644, 0o755); err != nil {
		return fmt.Errorf("write %s: %w", manifestPath, err)
	}
	return nil
}
