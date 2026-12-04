package skills

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Status compares the skills installed under home with the given set.
func Status(home string, skills []Skill) []Entry {
	linkDirs := discoverLinkDirs(home)
	entries := make([]Entry, 0, len(skills))
	for _, skill := range skills {
		dir := filepath.Join(home, CanonicalDir, skill.Name)
		entry := Entry{Name: skill.Name, Path: dir, State: stateOf(dir, skill), Links: map[string]string{}}
		for _, linkDir := range linkDirs {
			entry.Links[linkDir] = linkState(home, linkDir, skill.Name)
		}
		entries = append(entries, entry)
	}
	return entries
}

func stateOf(dir string, skill Skill) State {
	info, err := os.Lstat(dir)
	if err != nil {
		return StateMissing
	}
	if info.Mode()&os.ModeSymlink != 0 {
		// A symlink (for example a hand-made link into a checkout) is a pointer,
		// not content; install replaces it with a real copy.
		return StateStale
	}
	if !info.IsDir() {
		return StateForeign
	}
	for name, want := range skill.Files {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(bytes.TrimRight(got, "\n"), bytes.TrimRight(want, "\n")) {
			return StateStale
		}
	}
	// Extra files mean a stale install from an older set of skill files.
	var extra bool
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		switch {
		case walkErr != nil:
			// An entry we cannot read cannot be compared, so treat the install as stale.
			extra = true
		case d.IsDir():
		default:
			rel, _ := filepath.Rel(dir, p)
			if _, ok := skill.Files[filepath.ToSlash(rel)]; !ok {
				extra = true
			}
		}
		return nil
	})
	if extra {
		return StateStale
	}
	return StateCurrent
}

// AnyInstalled reports whether at least one skill from the set is currently
// present in home's canonical skills directory (indicating the user opted in).
func AnyInstalled(home string, skills []Skill) bool {
	for _, skill := range skills {
		if _, err := os.Lstat(filepath.Join(home, CanonicalDir, skill.Name)); err == nil {
			return true
		}
	}
	return false
}

// Summary condenses entries into one doctor-style line.
func Summary(entries []Entry) (ok bool, message string) {
	var stale []string
	for _, entry := range entries {
		if entry.State != StateCurrent || unlinked(entry) {
			stale = append(stale, entry.Name)
		}
	}
	sort.Strings(stale)
	if len(stale) == 0 {
		return true, fmt.Sprintf("%d/%d installed and current in ~/%s", len(entries), len(entries), CanonicalDir)
	}
	return false, fmt.Sprintf("%d/%d current; stale or missing: %s (run sw skills install)", len(entries)-len(stale), len(entries), strings.Join(stale, ", "))
}
