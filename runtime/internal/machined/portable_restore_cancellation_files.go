package machined

import (
	"cmp"
	"slices"
	"strings"
)

func restoreCleanupRoot(p PortableRestore) string { return "portable-restores/" + p.ID }

func restoreCleanupRule(p PortableRestore, path string) (string, int64) {
	root := restoreCleanupRoot(p)
	if path == root {
		return "directory", 0
	}
	if !strings.HasPrefix(path, root+"/") {
		return "", 0
	}
	name := strings.TrimPrefix(path, root+"/")
	if name == ".owner.json" {
		return "regular", 1 << 20
	}
	if name == ".source.lock" {
		return "regular", 0
	}
	parts := strings.SplitN(name, "/", 2)
	scope := parts[0]
	init := strings.HasPrefix(scope, ".source.partial.init-")
	if init {
		suffix := strings.TrimPrefix(scope, ".source.partial.init-")
		if len(suffix) != 26 {
			return "", 0
		}
		for _, c := range suffix {
			if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
				return "", 0
			}
		}
	} else if scope != "source" && scope != "source.partial" {
		return "", 0
	}
	if len(parts) == 1 {
		return "directory", 0
	}
	if parts[1] == "artifacts" || parts[1] == "volumes" {
		return "directory", 0
	}
	if parts[1] == "backup.json" {
		return "regular", 1 << 20
	}
	if parts[1] == ".archive.sha256" {
		return "regular", 64
	}
	if !init {
		for _, m := range p.Archive.Members {
			if parts[1] == m.Name {
				return "regular", m.Bytes
			}
		}
	}
	return "", 0
}

func validRestoreCleanupPath(p PortableRestore, f CleanupFileIdentity) bool {
	kind, maximum := restoreCleanupRule(p, f.Path)
	return kind != "" && f.Kind == kind && (kind == "directory" || f.Bytes <= maximum)
}

func restoreRemovalOrder(files []CleanupFileIdentity) []CleanupFileIdentity {
	ordered := slices.Clone(files)
	slices.SortFunc(ordered, func(a, b CleanupFileIdentity) int {
		depth := cmp.Compare(strings.Count(b.Path, "/"), strings.Count(a.Path, "/"))
		if depth != 0 {
			return depth
		}
		return cmp.Compare(b.Path, a.Path)
	})
	return ordered
}
