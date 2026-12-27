package cli

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
	"golang.org/x/text/unicode/norm"
)

const casSyncChunkBytes = 256 * 1024

type casFileEntry struct {
	Path   string   `json:"path"`
	Size   int64    `json:"size"`
	Mode   uint32   `json:"mode"`
	SHA256 string   `json:"sha256"`
	Chunks []string `json:"chunks,omitempty"`
}

type casChunkLoc struct {
	SourcePath string
	Offset     int64
	Length     int64
}

type casConflict struct {
	Path         string `json:"path" yaml:"path"`
	Reason       string `json:"reason" yaml:"reason"`
	TargetSHA256 string `json:"target_sha256,omitempty" yaml:"target_sha256,omitempty"`
}

type casDeleteItem struct {
	Path       string `json:"path"`
	BaseSHA256 string `json:"base_sha256"`
}

type casApplyItem struct {
	Path         string   `json:"path"`
	Size         int64    `json:"size"`
	Mode         uint32   `json:"mode"`
	SHA256       string   `json:"sha256"`
	Chunks       []string `json:"chunks"`
	BaseSHA256   string   `json:"base_sha256,omitempty"`
	ConflictCopy bool     `json:"conflict_copy,omitempty"`
	ExpectExists bool     `json:"-"`
}

type casSyncPlan struct {
	Writes       []casApplyItem
	Unchanged    int
	Deletes      []casDeleteItem
	Conflicts    []casConflict
	NeededChunks []string
}

type casSyncRecord struct {
	Machine          string        `json:"machine" yaml:"machine"`
	Path             string        `json:"path" yaml:"path"`
	Repo             string        `json:"repo,omitempty" yaml:"repo,omitempty"`
	Incremental      bool          `json:"incremental" yaml:"incremental"`
	Applied          bool          `json:"applied" yaml:"applied"`
	Written          int           `json:"written" yaml:"written"`
	Unchanged        int           `json:"unchanged" yaml:"unchanged"`
	Deleted          int           `json:"deleted" yaml:"deleted"`
	ChunksSent       int           `json:"chunks_sent" yaml:"chunks_sent"`
	ChunksReused     int           `json:"chunks_reused" yaml:"chunks_reused"`
	PayloadBytesSent int64         `json:"payload_bytes_sent" yaml:"payload_bytes_sent"`
	GuestCalls       int           `json:"guest_calls" yaml:"guest_calls"`
	ElapsedMS        int64         `json:"elapsed_ms" yaml:"elapsed_ms"`
	DryRun           bool          `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
	PlanOnly         bool          `json:"plan_only,omitempty" yaml:"plan_only,omitempty"`
	Conflicts        []casConflict `json:"conflicts,omitempty" yaml:"conflicts,omitempty"`
}

func canonicalCASCollisionKey(p string) string {
	return strings.ToLower(norm.NFC.String(p))
}

func checkCASPathCollisions(paths []string) error {
	exact := make(map[string]struct{}, len(paths))
	dirs := make(map[string]struct{}, len(paths))
	folded := make(map[string]string, len(paths))
	for _, p := range paths {
		if _, dup := exact[p]; dup {
			return clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("duplicate sync path %q", p))
		}
		exact[p] = struct{}{}
		key := canonicalCASCollisionKey(p)
		if prev, exists := folded[key]; exists && prev != p {
			return clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("paths %q and %q collide under case or Unicode normalisation", prev, p))
		}
		folded[key] = p
		parts := strings.Split(p, "/")
		for i := 1; i < len(parts); i++ {
			dirs[canonicalCASCollisionKey(strings.Join(parts[:i], "/"))] = struct{}{}
		}
	}
	for p := range exact {
		if _, isDir := dirs[canonicalCASCollisionKey(p)]; isDir {
			return clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("path %q collides with a parent directory", p))
		}
	}
	return nil
}

func scanCASSyncEntries(entries []fsSyncEntry, chunkSize int64) ([]casFileEntry, map[string]casChunkLoc, error) {
	if chunkSize <= 0 {
		chunkSize = casSyncChunkBytes
	}
	var files []casFileEntry
	locs := make(map[string]casChunkLoc)
	for _, e := range entries {
		if e.Mode.IsDir() {
			continue
		}
		if e.Mode&os.ModeSymlink != 0 {
			return nil, nil, clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("incremental CAS sync refuses symlink %q", e.Rel))
		}
		if e.Mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return nil, nil, clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("incremental CAS sync refuses set-id file %q", e.Rel))
		}
		f, err := os.Open(e.Source)
		if err != nil {
			return nil, nil, clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot open %q", e.Source)).WithCause(err)
		}
		whole := sha256.New()
		chunks := make([]string, 0)
		buf := make([]byte, chunkSize)
		var offset int64
		for {
			n, rerr := io.ReadFull(f, buf)
			if n > 0 {
				slice := buf[:n]
				whole.Write(slice)
				sum := sha256.Sum256(slice)
				digest := hex.EncodeToString(sum[:])
				if _, exists := locs[digest]; !exists {
					locs[digest] = casChunkLoc{SourcePath: e.Source, Offset: offset, Length: int64(n)}
				}
				chunks = append(chunks, digest)
				offset += int64(n)
			}
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				break
			}
			if rerr != nil {
				_ = f.Close()
				return nil, nil, clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot read %q", e.Source)).WithCause(rerr)
			}
		}
		_ = f.Close()
		mode := uint32(e.Mode.Perm()) & 0o777
		if mode == 0 {
			mode = 0o644
		}
		files = append(files, casFileEntry{
			Path:   e.Rel,
			Size:   offset,
			Mode:   mode,
			SHA256: hex.EncodeToString(whole.Sum(nil)),
			Chunks: chunks,
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}
	if err := checkCASPathCollisions(paths); err != nil {
		return nil, nil, err
	}
	return files, locs, nil
}

func pathInFSSyncScope(rel string, scopedPaths []string) bool {
	if len(scopedPaths) == 0 {
		return true
	}
	for _, s := range scopedPaths {
		if rel == s || strings.HasPrefix(rel, s+"/") {
			return true
		}
	}
	return false
}

func planCASSync(
	source []casFileEntry,
	target map[string]casFileEntry,
	baseline map[string]string,
	policy string,
	allowDelete bool,
	excludes ...string,
) casSyncPlan {
	return planCASSyncScoped(source, target, baseline, policy, allowDelete, excludes, nil)
}

func planCASSyncScoped(
	source []casFileEntry,
	target map[string]casFileEntry,
	baseline map[string]string,
	policy string,
	allowDelete bool,
	excludes []string,
	scopedPaths []string,
) casSyncPlan {
	plan := casSyncPlan{
		Writes:       make([]casApplyItem, 0),
		Deletes:      make([]casDeleteItem, 0),
		Conflicts:    make([]casConflict, 0),
		NeededChunks: make([]string, 0),
	}
	srcPaths := make(map[string]struct{}, len(source))
	neededSeen := make(map[string]struct{})

	for _, src := range source {
		srcPaths[src.Path] = struct{}{}
		chunks := src.Chunks
		if chunks == nil {
			chunks = make([]string, 0)
		}
		baseSHA := baseline[src.Path]
		dst, exists := target[src.Path]
		if exists {
			dstMode := dst.Mode & 0o777
			if dstMode == 0 {
				dstMode = 0o644
			}
			if dst.SHA256 == src.SHA256 && dstMode == src.Mode {
				plan.Unchanged++
				continue
			}
			isConflict := policy != "overwrite" && (baseSHA == "" || baseSHA != dst.SHA256)
			if isConflict {
				reason := "target_modified"
				if baseSHA == "" {
					reason = "target_exists"
				}
				plan.Conflicts = append(plan.Conflicts, casConflict{
					Path:         src.Path,
					Reason:       reason,
					TargetSHA256: dst.SHA256,
				})
				if policy == "fail" {
					continue
				}
			}
			for _, c := range chunks {
				if _, ok := neededSeen[c]; !ok {
					neededSeen[c] = struct{}{}
					plan.NeededChunks = append(plan.NeededChunks, c)
				}
			}
			plan.Writes = append(plan.Writes, casApplyItem{
				Path:         src.Path,
				Size:         src.Size,
				Mode:         src.Mode,
				SHA256:       src.SHA256,
				Chunks:       chunks,
				BaseSHA256:   baseSHA,
				ConflictCopy: isConflict && policy == "keep_both",
				ExpectExists: true,
			})
			continue
		}

		for _, c := range chunks {
			if _, ok := neededSeen[c]; !ok {
				neededSeen[c] = struct{}{}
				plan.NeededChunks = append(plan.NeededChunks, c)
			}
		}
		plan.Writes = append(plan.Writes, casApplyItem{
			Path:       src.Path,
			Size:       src.Size,
			Mode:       src.Mode,
			SHA256:     src.SHA256,
			Chunks:     chunks,
			BaseSHA256: baseSHA,
		})
	}

	if allowDelete {
		basePaths := make([]string, 0, len(baseline))
		for p := range baseline {
			basePaths = append(basePaths, p)
		}
		sort.Strings(basePaths)
		for _, p := range basePaths {
			if _, stillPresent := srcPaths[p]; stillPresent {
				continue
			}
			if len(scopedPaths) > 0 && !pathInFSSyncScope(p, scopedPaths) {
				continue
			}
			if len(excludes) > 0 && fsSyncExcluded(p, excludes) {
				continue
			}
			dst, exists := target[p]
			if !exists {
				continue
			}
			baseSHA := baseline[p]
			if policy != "overwrite" && dst.SHA256 != baseSHA {
				plan.Conflicts = append(plan.Conflicts, casConflict{
					Path:         p,
					Reason:       "delete_modified",
					TargetSHA256: dst.SHA256,
				})
				continue
			}
			plan.Deletes = append(plan.Deletes, casDeleteItem{Path: p, BaseSHA256: baseSHA})
		}
	}

	return plan
}

type casBaselineScope struct {
	Machine         string
	MachineIdentity string
	Dir             string
	GuestDir        string
	Repo            string
	Sources         []string
	ScopedPaths     []string
	Excludes        []string
	CacheDir        string
}

func normalizeCASScopedPaths(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		cleaned := path.Clean(filepath.ToSlash(strings.TrimSpace(p)))
		cleaned = strings.Trim(cleaned, "/")
		if cleaned == "" || cleaned == "." {
			continue
		}
		if _, dup := seen[cleaned]; !dup {
			seen[cleaned] = struct{}{}
			out = append(out, cleaned)
		}
	}
	sort.Strings(out)
	return out
}

func casBaselineFilePath(scope casBaselineScope) (string, error) {
	cacheDir := strings.TrimSpace(scope.CacheDir)
	if cacheDir == "" {
		var err error
		cacheDir, err = os.UserCacheDir()
		if err != nil || strings.TrimSpace(cacheDir) == "" {
			cacheDir = os.TempDir()
		}
	}
	dir := filepath.Join(cacheDir, "somewhere", "cas-sync")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	normSources := make([]string, 0, len(scope.Sources))
	for _, s := range scope.Sources {
		if abs, err := filepath.Abs(s); err == nil {
			normSources = append(normSources, filepath.Clean(abs))
		} else {
			normSources = append(normSources, filepath.Clean(s))
		}
	}
	sort.Strings(normSources)
	normExcludes := append([]string(nil), scope.Excludes...)
	sort.Strings(normExcludes)
	normScoped := normalizeCASScopedPaths(scope.ScopedPaths)

	h := sha256.New()
	parts := []string{
		"v2",
		scope.Machine,
		scope.MachineIdentity,
		scope.Dir,
		scope.GuestDir,
		scope.Repo,
		strings.Join(normSources, "\x1f"),
		strings.Join(normExcludes, "\x1f"),
	}
	if len(normScoped) > 0 {
		parts = append(parts, "scoped", strings.Join(normScoped, "\x1f"))
	}
	for _, part := range parts {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return filepath.Join(dir, hex.EncodeToString(h.Sum(nil)[:16])+".json"), nil
}

func loadCASBaseline(scope casBaselineScope) map[string]string {
	path, err := casBaselineFilePath(scope)
	if err != nil {
		return map[string]string{}
	}
	raw, err := os.ReadFile(path) // ast-grep-ignore: no-readfile-in-transfer-cli -- reads small JSON sync baseline metadata, never file payload bytes
	if err != nil {
		return map[string]string{}
	}
	out := make(map[string]string)
	if json.Unmarshal(raw, &out) != nil {
		return map[string]string{}
	}
	return out
}

func saveCASBaseline(scope casBaselineScope, files []casFileEntry) error {
	path, err := casBaselineFilePath(scope)
	if err != nil {
		return err
	}
	m := make(map[string]string, len(files))
	for _, f := range files {
		m[f.Path] = f.SHA256
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, raw, 0o600, 0o700)
}

const pyGuestCASManifest = `
import hashlib, json, os, stat, sys
root = sys.argv[1]
if root == "~": root = os.path.expanduser("~")
elif root.startswith("~/"): root = os.path.join(os.path.expanduser("~"), root[2:])
elif not os.path.isabs(root): root = os.path.join(os.getcwd(), root)
raw_stdin = sys.stdin.read() or "[]"
payload = json.loads(raw_stdin)
if isinstance(payload, dict):
    digests = payload.get("digests") or []
    scoped_paths = payload.get("scoped_paths") or []
    excludes = payload.get("excludes") or []
    baseline_paths = payload.get("baseline_paths") or []
else:
    digests = payload
    scoped_paths = []
    excludes = []
    baseline_paths = []

def go_path_match(pattern, name):
    pi, ni = 0, 0
    plen, nlen = len(pattern), len(name)
    while pi < plen:
        c = pattern[pi]
        if c == "*":
            while pi < plen and pattern[pi] == "*":
                pi += 1
            if pi == plen:
                return "/" not in name[ni:]
            while True:
                if go_path_match(pattern[pi:], name[ni:]):
                    return True
                if ni >= nlen or name[ni] == "/":
                    return False
                ni += 1
        if ni >= nlen:
            return False
        if c == "?":
            if name[ni] == "/":
                return False
            pi += 1
            ni += 1
        elif c == "\\":
            pi += 1
            if pi >= plen or name[ni] != pattern[pi]:
                return False
            pi += 1
            ni += 1
        elif c == "[":
            pi += 1
            neg = False
            if pi < plen and pattern[pi] == "^":
                neg = True
                pi += 1
            matched = False
            nrange = 0
            closed = False
            while True:
                if pi >= plen:
                    return False
                if pattern[pi] == "]" and nrange > 0:
                    pi += 1
                    closed = True
                    break
                if pattern[pi] == "-" or pattern[pi] == "]":
                    return False
                lo = pattern[pi]
                if lo == "\\":
                    pi += 1
                    if pi >= plen:
                        return False
                    lo = pattern[pi]
                pi += 1
                hi = lo
                if pi < plen and pattern[pi] == "-":
                    pi += 1
                    if pi >= plen or pattern[pi] == "-" or pattern[pi] == "]":
                        return False
                    hi = pattern[pi]
                    if hi == "\\":
                        pi += 1
                        if pi >= plen:
                            return False
                        hi = pattern[pi]
                    pi += 1
                nrange += 1
                if lo <= name[ni] <= hi:
                    matched = True
            if not closed or matched == neg:
                return False
            ni += 1
        else:
            if name[ni] != c:
                return False
            pi += 1
            ni += 1
    return ni == nlen

def is_excluded(rel):
    if not excludes:
        return False
    base = os.path.basename(rel)
    for pat in excludes:
        if go_path_match(pat, rel) or go_path_match(pat, base):
            return True
    return False

def ancestor_excluded(rel):
    if not excludes:
        return False
    parts = rel.split("/")
    for i in range(1, len(parts) + 1):
        if is_excluded("/".join(parts[:i])):
            return True
    return False

def in_scope(rel, scopes):
    for sp in scopes:
        if rel == sp or rel.startswith(sp + "/"):
            return True
    return False

def normalize_scopes(raw_list):
    out = []
    seen = set()
    for p in raw_list:
        s = p.replace("\\", "/").strip().strip("/")
        while "//" in s:
            s = s.replace("//", "/")
        if not s or s == "." or s.startswith("/"):
            continue
        if any(seg == ".." or seg == "." or seg == "" for seg in s.split("/")):
            continue
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out

def safe_ancestors_path(root_dir, rel):
    parts = rel.split("/")
    cur = root_dir
    for seg in parts[:-1]:
        cur = os.path.join(cur, seg)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
    return os.path.join(cur, parts[-1])

entries = {}
def record_file(rel, full):
    if rel.startswith(".cache/sw-cas") or is_excluded(rel):
        return
    base = os.path.basename(rel)
    if base.startswith(".sw-gt-") or base.startswith(".sw-cas-"):
        return
    safe_full = safe_ancestors_path(root, rel)
    if safe_full is None:
        return
    try:
        st = os.lstat(safe_full)
    except (FileNotFoundError, NotADirectoryError):
        return
    if not stat.S_ISREG(st.st_mode):
        entries[rel] = {"path": rel, "size": st.st_size, "mode": st.st_mode & 0o777, "sha256": "__non_regular__"}
        return
    h = hashlib.sha256()
    try:
        with open(safe_full, "rb") as f:
            while True:
                b = f.read(65536)
                if not b: break
                h.update(b)
    except FileNotFoundError:
        return
    entries[rel] = {"path": rel, "size": st.st_size, "mode": st.st_mode & 0o777, "sha256": h.hexdigest()}

norm_scopes = normalize_scopes(scoped_paths)
if os.path.isdir(root):
    if norm_scopes:
        for sp in norm_scopes:
            if ancestor_excluded(sp):
                continue
            full = safe_ancestors_path(root, sp)
            if full is None:
                continue
            try:
                st = os.lstat(full)
            except (FileNotFoundError, NotADirectoryError):
                continue
            if not stat.S_ISDIR(st.st_mode):
                record_file(sp, full)
                continue
            for dp, dns, fns in os.walk(full, followlinks=False):
                rel_dp = os.path.relpath(dp, root).replace(os.sep, "/")
                kept_dns = []
                for d in sorted(dns):
                    if d.startswith(".sw-"):
                        continue
                    rel_d = d if rel_dp == "." else f"{rel_dp}/{d}"
                    if rel_d.startswith(".cache/sw-cas") or is_excluded(rel_d):
                        continue
                    kept_dns.append(d)
                dns[:] = kept_dns
                for fn in sorted(fns):
                    if fn.startswith(".sw-gt-") or fn.startswith(".sw-cas-"):
                        continue
                    rel = fn if rel_dp == "." else f"{rel_dp}/{fn}"
                    if rel.startswith(".cache/sw-cas") or is_excluded(rel):
                        continue
                    record_file(rel, os.path.join(dp, fn))
        for bp in normalize_scopes(baseline_paths):
            if bp in entries or ancestor_excluded(bp) or not in_scope(bp, norm_scopes):
                continue
            full_bp = safe_ancestors_path(root, bp)
            if full_bp is None:
                continue
            record_file(bp, full_bp)
    else:
        for dp, dns, fns in os.walk(root, followlinks=False):
            dns[:] = sorted(d for d in dns if not d.startswith(".sw-"))
            for fn in sorted(fns):
                if fn.startswith(".sw-gt-") or fn.startswith(".sw-cas-"): continue
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                if rel.startswith(".cache/sw-cas"): continue
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode):
                    entries[rel] = {"path": rel, "size": st.st_size, "mode": st.st_mode & 0o777, "sha256": "__non_regular__"}
                    continue
                h = hashlib.sha256()
                with open(full, "rb") as f:
                    while True:
                        b = f.read(65536)
                        if not b: break
                        h.update(b)
                entries[rel] = {"path": rel, "size": st.st_size, "mode": st.st_mode & 0o777, "sha256": h.hexdigest()}
cas_dir = os.path.join(os.path.expanduser("~"), ".cache", "sw-cas")
present = []
for d in digests:
    if len(d) == 64 and all(c in "0123456789abcdef" for c in d):
        p = os.path.join(cas_dir, d[:2], d)
        if os.path.isfile(p):
            present.append(d)
mid = ""
for cand in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
    try:
        with open(cand, "r", encoding="utf-8") as mf:
            mid = mf.read().strip()
            if mid: break
    except OSError:
        pass
try:
    rst = os.stat(os.path.expanduser("~"))
    mid = f"{mid}:{rst.st_dev}:{rst.st_ino}"
except OSError:
    pass
print(json.dumps({"entries": entries, "present_chunks": present, "machine_identity": mid}))
`

const pyGuestCASPut = `
import base64, hashlib, os, sys
digest = sys.argv[1]
if len(digest) != 64 or not all(c in "0123456789abcdef" for c in digest):
    sys.exit(42)
raw = base64.b64decode(sys.stdin.buffer.read().strip(), validate=True)
if hashlib.sha256(raw).hexdigest() != digest:
    sys.exit(43)
shard = os.path.join(os.path.expanduser("~"), ".cache", "sw-cas", digest[:2])
os.makedirs(shard, mode=0o700, exist_ok=True)
tmp = os.path.join(shard, f".sw-cas-{os.getpid()}.tmp")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    os.write(fd, raw)
    os.fsync(fd)
finally:
    os.close(fd)
os.replace(tmp, os.path.join(shard, digest))
`

const pyGuestCASApply = `
import errno, fcntl, hashlib, json, os, stat, sys

def is_parent_not_dir_err(exc):
    return isinstance(exc, NotADirectoryError) or (
        isinstance(exc, OSError) and exc.errno in (errno.ELOOP, errno.ENOTDIR)
    )

def open_parent_dir(root_fd, rel, create=False):
    parts = rel.split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise ValueError("invalid relative path")
    base = parts[-1]
    parents = parts[:-1]
    cur = os.dup(root_fd)
    try:
        for seg in parents:
            try:
                st = os.lstat(seg, dir_fd=cur)
            except FileNotFoundError:
                if not create:
                    os.close(cur)
                    return None, base
                try:
                    os.mkdir(seg, 0o755, dir_fd=cur)
                except FileExistsError:
                    pass
                st = os.lstat(seg, dir_fd=cur)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise NotADirectoryError(f"parent segment {seg!r} is not a directory")
            nxt = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur)
            os.close(cur)
            cur = nxt
        return cur, base
    except BaseException:
        os.close(cur)
        raise

def file_sha256_at(dir_fd, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise NotADirectoryError("target is not a regular file")
        h = hashlib.sha256()
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            h.update(b)
        return h.hexdigest()
    finally:
        os.close(fd)

def publish_conflict_copy(parent_fd, tmp_name, base_name, expected_sha):
    base = f"{base_name}.sw-conflict-{expected_sha[:8]}"
    for i in range(100):
        cand = base if i == 0 else f"{base}-{i}"
        try:
            os.link(tmp_name, cand, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        except FileExistsError:
            try:
                st = os.lstat(cand, dir_fd=parent_fd)
                if stat.S_ISREG(st.st_mode) and file_sha256_at(parent_fd, cand) == expected_sha:
                    try: os.unlink(tmp_name, dir_fd=parent_fd)
                    except OSError: pass
                    return False
            except FileNotFoundError:
                continue
            continue
        try: os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError: pass
        os.fsync(parent_fd)
        return True
    sys.exit(44)

def cleanup_staged(root_fd, items):
    for _, _, _, rel, tmp_name in items:
        try:
            pfd, _ = open_parent_dir(root_fd, rel, create=False)
        except (OSError, ValueError):
            continue
        if pfd is None:
            continue
        try:
            os.unlink(tmp_name, dir_fd=pfd)
        except OSError:
            pass
        finally:
            os.close(pfd)

root = sys.argv[1]
if root == "~": root = os.path.expanduser("~")
elif root.startswith("~/"): root = os.path.join(os.path.expanduser("~"), root[2:])
elif not os.path.isabs(root): root = os.path.join(os.getcwd(), root)
os.makedirs(root, mode=0o755, exist_ok=True)
cas_dir = os.path.join(os.path.expanduser("~"), ".cache", "sw-cas")
os.makedirs(cas_dir, mode=0o700, exist_ok=True)
lock_name = ".apply-lock-" + hashlib.sha256(os.path.realpath(root).encode("utf-8")).hexdigest()[:16]
lock_fd = os.open(os.path.join(cas_dir, lock_name), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
fcntl.flock(lock_fd, fcntl.LOCK_EX)
try:
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        spec = json.loads(sys.stdin.read())
        policy = spec.get("policy") or "fail"
        writes = spec.get("writes") or []
        deletes = spec.get("deletes") or []
        conflicts = []
        hard_conflict = False
        runnable_writes = []
        for item in writes:
            rel = item["path"]
            conflict_copy = bool(item.get("conflict_copy"))
            base_sha = item.get("base_sha256") or ""
            try:
                pfd, base_name = open_parent_dir(root_fd, rel, create=False)
            except (OSError, ValueError) as exc:
                if is_parent_not_dir_err(exc) or isinstance(exc, ValueError):
                    conflicts.append({"path": rel, "reason": "parent_not_directory"})
                    hard_conflict = True
                    continue
                raise
            st = None
            try:
                if pfd is not None:
                    try:
                        st = os.lstat(base_name, dir_fd=pfd)
                    except FileNotFoundError:
                        st = None
                existed_at_preflight = st is not None
                if policy != "overwrite" and not conflict_copy and st is not None:
                    if not stat.S_ISREG(st.st_mode):
                        conflicts.append({"path": rel, "reason": "not_regular"})
                        continue
                    live_sha = file_sha256_at(pfd, base_name)
                    if live_sha != item["sha256"] and (not base_sha or live_sha != base_sha):
                        conflicts.append({
                            "path": rel,
                            "reason": "target_modified" if base_sha else "target_exists",
                            "target_sha256": live_sha,
                        })
                        if policy == "keep_both":
                            conflict_copy = True
                        else:
                            continue
            finally:
                if pfd is not None:
                    os.close(pfd)
            runnable_writes.append((item, conflict_copy, existed_at_preflight))

        runnable_deletes = []
        for d in deletes:
            rel = d["path"]
            try:
                pfd, base_name = open_parent_dir(root_fd, rel, create=False)
            except (OSError, ValueError) as exc:
                if is_parent_not_dir_err(exc) or isinstance(exc, ValueError):
                    conflicts.append({"path": rel, "reason": "parent_not_directory"})
                    hard_conflict = True
                    continue
                raise
            if pfd is None:
                continue
            try:
                try:
                    st = os.lstat(base_name, dir_fd=pfd)
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    conflicts.append({"path": rel, "reason": "delete_not_regular"})
                    continue
                if policy != "overwrite":
                    live_sha = file_sha256_at(pfd, base_name)
                    if live_sha != (d.get("base_sha256") or ""):
                        conflicts.append({"path": rel, "reason": "delete_modified", "target_sha256": live_sha})
                        continue
            finally:
                os.close(pfd)
            runnable_deletes.append((d, rel))

        if hard_conflict or (conflicts and policy == "fail"):
            print(json.dumps({"applied": False, "written": 0, "deleted": 0, "conflicts": conflicts}))
            sys.exit(0)

        staged = []
        try:
            for idx, (item, conflict_copy, existed_at_preflight) in enumerate(runnable_writes):
                rel = item["path"]
                try:
                    pfd, base_name = open_parent_dir(root_fd, rel, create=True)
                except (OSError, ValueError) as exc:
                    if is_parent_not_dir_err(exc) or isinstance(exc, ValueError):
                        conflicts.append({"path": rel, "reason": "parent_not_directory"})
                        cleanup_staged(root_fd, staged)
                        print(json.dumps({"applied": False, "written": 0, "deleted": 0, "conflicts": conflicts}))
                        sys.exit(0)
                    raise
                tmp_name = f".sw-cas-{os.getpid()}-{idx}.tmp"
                try:
                    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=pfd)
                    h = hashlib.sha256()
                    sz = 0
                    try:
                        for d in (item.get("chunks") or []):
                            with open(os.path.join(cas_dir, d[:2], d), "rb") as cf:
                                data = cf.read()
                            if hashlib.sha256(data).hexdigest() != d:
                                sys.exit(43)
                            os.write(fd, data)
                            h.update(data)
                            sz += len(data)
                        if sz != item["size"] or h.hexdigest() != item["sha256"]:
                            sys.exit(43)
                        os.fchmod(fd, (item["mode"] & 0o777) or 0o644)
                        os.fsync(fd)
                    except BaseException:
                        os.close(fd)
                        try: os.unlink(tmp_name, dir_fd=pfd)
                        except OSError: pass
                        raise
                    os.close(fd)
                finally:
                    os.close(pfd)
                staged.append((item, conflict_copy, existed_at_preflight, rel, tmp_name))

            written = 0
            deleted = 0
            for idx, (item, conflict_copy, existed_at_preflight, rel, tmp_name) in enumerate(staged):
                base_sha = item.get("base_sha256") or ""
                try:
                    pfd, base_name = open_parent_dir(root_fd, rel, create=False)
                except (OSError, ValueError) as exc:
                    if is_parent_not_dir_err(exc) or isinstance(exc, ValueError):
                        conflicts.append({"path": rel, "reason": "parent_not_directory"})
                        cleanup_staged(root_fd, staged[idx:])
                        print(json.dumps({"applied": False, "written": written, "deleted": deleted, "conflicts": conflicts}))
                        sys.exit(0)
                    raise
                if pfd is None:
                    conflicts.append({"path": rel, "reason": "parent_not_directory"})
                    cleanup_staged(root_fd, staged[idx:])
                    print(json.dumps({"applied": False, "written": written, "deleted": deleted, "conflicts": conflicts}))
                    sys.exit(0)
                try:
                    if conflict_copy:
                        if publish_conflict_copy(pfd, tmp_name, base_name, item["sha256"]):
                            written += 1
                        continue
                    if policy != "overwrite":
                        try:
                            st = os.lstat(base_name, dir_fd=pfd)
                        except FileNotFoundError:
                            st = None
                        if st is None:
                            if existed_at_preflight:
                                conflicts.append({"path": rel, "reason": "target_deleted"})
                                if policy == "keep_both":
                                    if publish_conflict_copy(pfd, tmp_name, base_name, item["sha256"]):
                                        written += 1
                                    continue
                                try: os.unlink(tmp_name, dir_fd=pfd)
                                except OSError: pass
                                cleanup_staged(root_fd, staged[idx + 1:])
                                print(json.dumps({"applied": False, "written": written, "deleted": deleted, "conflicts": conflicts}))
                                sys.exit(0)
                        else:
                            if not stat.S_ISREG(st.st_mode):
                                conflicts.append({"path": rel, "reason": "not_regular"})
                                try: os.unlink(tmp_name, dir_fd=pfd)
                                except OSError: pass
                                if policy == "fail":
                                    cleanup_staged(root_fd, staged[idx + 1:])
                                    print(json.dumps({"applied": False, "written": written, "deleted": deleted, "conflicts": conflicts}))
                                    sys.exit(0)
                                continue
                            live_sha = file_sha256_at(pfd, base_name)
                            if live_sha != item["sha256"] and (not base_sha or live_sha != base_sha):
                                conflicts.append({
                                    "path": rel,
                                    "reason": "target_modified" if base_sha else "target_exists",
                                    "target_sha256": live_sha,
                                })
                                if policy == "keep_both":
                                    if publish_conflict_copy(pfd, tmp_name, base_name, item["sha256"]):
                                        written += 1
                                    continue
                                try: os.unlink(tmp_name, dir_fd=pfd)
                                except OSError: pass
                                cleanup_staged(root_fd, staged[idx + 1:])
                                print(json.dumps({"applied": False, "written": written, "deleted": deleted, "conflicts": conflicts}))
                                sys.exit(0)
                    os.replace(tmp_name, base_name, src_dir_fd=pfd, dst_dir_fd=pfd)
                    os.fsync(pfd)
                    written += 1
                finally:
                    os.close(pfd)

            for d_item, rel in runnable_deletes:
                try:
                    pfd, base_name = open_parent_dir(root_fd, rel, create=False)
                except (OSError, ValueError) as exc:
                    if is_parent_not_dir_err(exc) or isinstance(exc, ValueError):
                        conflicts.append({"path": rel, "reason": "parent_not_directory"})
                        print(json.dumps({"applied": False, "written": written, "deleted": deleted, "conflicts": conflicts}))
                        sys.exit(0)
                    raise
                if pfd is None:
                    continue
                try:
                    try:
                        st = os.lstat(base_name, dir_fd=pfd)
                    except FileNotFoundError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        conflicts.append({"path": rel, "reason": "delete_not_regular"})
                        if policy == "fail":
                            print(json.dumps({"applied": False, "written": written, "deleted": deleted, "conflicts": conflicts}))
                            sys.exit(0)
                        continue
                    if policy != "overwrite":
                        live_sha = file_sha256_at(pfd, base_name)
                        if live_sha != (d_item.get("base_sha256") or ""):
                            conflicts.append({"path": rel, "reason": "delete_modified", "target_sha256": live_sha})
                            if policy == "fail":
                                print(json.dumps({"applied": False, "written": written, "deleted": deleted, "conflicts": conflicts}))
                                sys.exit(0)
                            continue
                    os.unlink(base_name, dir_fd=pfd)
                    os.fsync(pfd)
                    deleted += 1
                finally:
                    os.close(pfd)
            print(json.dumps({"applied": True, "written": written, "deleted": deleted, "conflicts": conflicts}))
        except BaseException:
            cleanup_staged(root_fd, staged)
            raise
    finally:
        os.close(root_fd)
finally:
    os.close(lock_fd)
`

type casSyncRequest struct {
	Machine        string
	Dir            string
	LocalHost      string
	GuestDir       string
	RawGuestPath   string
	Repo           string
	Sources        []string
	ScopedPaths    []string
	Excludes       []string
	Entries        []fsSyncEntry
	ConflictPolicy string
	AllowDelete    bool
	DryRun         bool
	PlanOnly       bool
	TimeoutSeconds int
	Start          time.Time
	CacheDir       string
}

type casApplyPayloadSpec struct {
	Policy  string          `json:"policy"`
	Writes  []casApplyItem  `json:"writes"`
	Deletes []casDeleteItem `json:"deletes"`
}

func marshalCASApplyPayload(policy string, plan casSyncPlan) ([]byte, error) {
	writes := plan.Writes
	if writes == nil {
		writes = make([]casApplyItem, 0)
	}
	for i := range writes {
		if writes[i].Chunks == nil {
			writes[i].Chunks = make([]string, 0)
		}
	}
	deletes := plan.Deletes
	if deletes == nil {
		deletes = make([]casDeleteItem, 0)
	}
	return json.Marshal(casApplyPayloadSpec{
		Policy:  policy,
		Writes:  writes,
		Deletes: deletes,
	})
}

type casApplyResponse struct {
	Applied   bool          `json:"applied"`
	Written   int           `json:"written"`
	Deleted   int           `json:"deleted"`
	Conflicts []casConflict `json:"conflicts"`
}

func parseCASApplyResponse(stdout string) (casApplyResponse, error) {
	var out casApplyResponse
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return out, clierror.New(
			"SW_TRANSFER_RECONCILE_REQUIRED",
			"guest CAS apply returned empty output; remote tree state requires reconciliation before retrying",
		)
	}
	var raw struct {
		Applied   *bool         `json:"applied"`
		Written   *int          `json:"written"`
		Deleted   *int          `json:"deleted"`
		Conflicts []casConflict `json:"conflicts"`
	}
	if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
		return out, clierror.New(
			"SW_TRANSFER_RECONCILE_REQUIRED",
			"guest CAS apply returned malformed JSON; remote tree may have changed and local baseline was not updated",
		).WithCause(err)
	}
	if raw.Applied == nil || raw.Written == nil || raw.Deleted == nil || *raw.Written < 0 || *raw.Deleted < 0 {
		return out, clierror.New(
			"SW_TRANSFER_RECONCILE_REQUIRED",
			"guest CAS apply returned incomplete JSON response; remote tree requires reconciliation and local baseline was not updated",
		)
	}
	return casApplyResponse{
		Applied:   *raw.Applied,
		Written:   *raw.Written,
		Deleted:   *raw.Deleted,
		Conflicts: raw.Conflicts,
	}, nil
}

func runIncrementalCASSync(
	ctx context.Context,
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	req casSyncRequest,
) error {
	switch req.ConflictPolicy {
	case "", "fail", "overwrite", "keep_both":
		if req.ConflictPolicy == "" {
			req.ConflictPolicy = "fail"
		}
	default:
		return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("invalid --conflict policy %q (must be fail, overwrite, or keep_both)", req.ConflictPolicy))
	}

	sourceFiles, chunkLocs, err := scanCASSyncEntries(req.Entries, casSyncChunkBytes)
	if err != nil {
		return err
	}
	if req.DryRun && !req.PlanOnly {
		var totalBytes int64
		for _, f := range sourceFiles {
			totalBytes += f.Size
		}
		return writeCASSyncRecord(cmd, options, casSyncRecord{
			Machine:          req.Machine,
			Path:             req.RawGuestPath,
			Repo:             req.Repo,
			Incremental:      true,
			Applied:          false,
			DryRun:           true,
			Written:          len(sourceFiles),
			PayloadBytesSent: totalBytes,
			ElapsedMS:        time.Since(req.Start).Milliseconds(),
		})
	}

	access, err := daemon.open(cmd)
	if err != nil {
		return err
	}
	allDigests := make([]string, 0, len(chunkLocs))
	for d := range chunkLocs {
		allDigests = append(allDigests, d)
	}
	sort.Strings(allDigests)
	normScoped := normalizeCASScopedPaths(req.ScopedPaths)
	var probeStdin []byte
	if len(normScoped) > 0 {
		probePayload := struct {
			Digests     []string `json:"digests"`
			ScopedPaths []string `json:"scoped_paths"`
			Excludes    []string `json:"excludes,omitempty"`
		}{
			Digests:     allDigests,
			ScopedPaths: normScoped,
			Excludes:    req.Excludes,
		}
		probeStdin, _ = json.Marshal(probePayload)
	} else {
		probeStdin, _ = json.Marshal(allDigests)
	}

	guestCalls := 0
	probe, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:        req.Machine,
		Argv:           []string{"python3", "-c", pyGuestCASManifest, req.GuestDir},
		Dir:            req.Dir,
		Stdin:          string(probeStdin),
		TimeoutSeconds: req.TimeoutSeconds,
		LocalHost:      req.LocalHost,
	})
	guestCalls++
	if err != nil {
		return err
	}
	if probe.Status != 0 {
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("incremental CAS manifest probe failed (exit %d)", probe.Status))
	}
	var manifestResp struct {
		Entries         map[string]casFileEntry `json:"entries"`
		PresentChunks   []string                `json:"present_chunks"`
		MachineIdentity string                  `json:"machine_identity"`
	}
	if err := json.Unmarshal([]byte(probe.Stdout), &manifestResp); err != nil {
		return clierror.New("SW_FS_SYNC_FAILED", "invalid guest CAS manifest response").WithCause(err)
	}
	machine := cmpOr(probe.Machine, req.Machine)
	baselineScope := casBaselineScope{
		Machine:         machine,
		MachineIdentity: manifestResp.MachineIdentity,
		Dir:             req.Dir,
		GuestDir:        req.GuestDir,
		Repo:            req.Repo,
		Sources:         req.Sources,
		ScopedPaths:     req.ScopedPaths,
		Excludes:        req.Excludes,
		CacheDir:        req.CacheDir,
	}
	baseline := loadCASBaseline(baselineScope)
	plan := planCASSyncScoped(sourceFiles, manifestResp.Entries, baseline, req.ConflictPolicy, req.AllowDelete, req.Excludes, normScoped)

	if req.PlanOnly {
		var plannedBytes int64
		for _, w := range plan.Writes {
			plannedBytes += w.Size
		}
		return writeCASSyncRecord(cmd, options, casSyncRecord{
			Machine:          machine,
			Path:             req.RawGuestPath,
			Repo:             req.Repo,
			Incremental:      true,
			PlanOnly:         true,
			Applied:          false,
			Written:          len(plan.Writes),
			Unchanged:        plan.Unchanged,
			Deleted:          len(plan.Deletes),
			PayloadBytesSent: plannedBytes,
			GuestCalls:       guestCalls,
			ElapsedMS:        time.Since(req.Start).Milliseconds(),
			Conflicts:        plan.Conflicts,
		})
	}

	if len(plan.Conflicts) > 0 && req.ConflictPolicy == "fail" {
		_ = writeCASSyncRecord(cmd, options, casSyncRecord{
			Machine:     machine,
			Path:        req.RawGuestPath,
			Repo:        req.Repo,
			Incremental: true,
			Applied:     false,
			Unchanged:   plan.Unchanged,
			GuestCalls:  guestCalls,
			ElapsedMS:   time.Since(req.Start).Milliseconds(),
			Conflicts:   plan.Conflicts,
		})
		return clierror.New("SW_TRANSFER_CONFLICT", fmt.Sprintf("incremental sync detected %d conflict(s); no target files were modified", len(plan.Conflicts)))
	}

	if len(plan.Writes) == 0 && len(plan.Deletes) == 0 {
		if saveErr := saveCASBaseline(baselineScope, sourceFiles); saveErr != nil {
			return clierror.New(
				"SW_TRANSFER_RECONCILE_REQUIRED",
				"incremental sync completed with no remote changes, but local CAS baseline could not be persisted",
			).WithCause(saveErr)
		}
		return writeCASSyncRecord(cmd, options, casSyncRecord{
			Machine:     machine,
			Path:        req.RawGuestPath,
			Repo:        req.Repo,
			Incremental: true,
			Applied:     true,
			Unchanged:   plan.Unchanged,
			GuestCalls:  guestCalls,
			ElapsedMS:   time.Since(req.Start).Milliseconds(),
			Conflicts:   plan.Conflicts,
		})
	}

	presentSet := make(map[string]struct{}, len(manifestResp.PresentChunks))
	for _, d := range manifestResp.PresentChunks {
		presentSet[d] = struct{}{}
	}
	chunksSent := 0
	chunksReused := 0
	var payloadBytes int64
	for _, digest := range plan.NeededChunks {
		if _, ok := presentSet[digest]; ok {
			chunksReused++
			continue
		}
		loc := chunkLocs[digest]
		rawChunk, readErr := readLocalChunk(loc)
		if readErr != nil {
			return readErr
		}
		encoded := base64.StdEncoding.EncodeToString(rawChunk)
		putRes, putErr := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:        machine,
			Argv:           []string{"python3", "-c", pyGuestCASPut, digest},
			Dir:            req.Dir,
			Stdin:          encoded,
			TimeoutSeconds: req.TimeoutSeconds,
			LocalHost:      req.LocalHost,
		})
		guestCalls++
		if putErr != nil {
			return putErr
		}
		if putRes.Status != 0 {
			return clierror.New("SW_TRANSFER_INTEGRITY", fmt.Sprintf("guest CAS chunk put failed (exit %d)", putRes.Status))
		}
		chunksSent++
		payloadBytes += int64(len(rawChunk))
	}

	applyPayload, err := marshalCASApplyPayload(req.ConflictPolicy, plan)
	if err != nil {
		return clierror.New("SW_FS_SYNC_FAILED", "could not encode guest CAS apply payload").WithCause(err)
	}
	applyRes, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:        machine,
		Argv:           []string{"python3", "-c", pyGuestCASApply, req.GuestDir},
		Dir:            req.Dir,
		Stdin:          string(applyPayload),
		TimeoutSeconds: req.TimeoutSeconds,
		LocalHost:      req.LocalHost,
	})
	guestCalls++
	if err != nil {
		return err
	}
	if applyRes.Status != 0 {
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("guest CAS apply failed (exit %d)", applyRes.Status))
	}
	applyOut, err := parseCASApplyResponse(applyRes.Stdout)
	if err != nil {
		return err
	}
	allConflicts := append(append([]casConflict(nil), plan.Conflicts...), applyOut.Conflicts...)
	if !applyOut.Applied {
		_ = writeCASSyncRecord(cmd, options, casSyncRecord{
			Machine:          machine,
			Path:             req.RawGuestPath,
			Repo:             req.Repo,
			Incremental:      true,
			Applied:          false,
			Unchanged:        plan.Unchanged,
			ChunksSent:       chunksSent,
			ChunksReused:     chunksReused,
			PayloadBytesSent: payloadBytes,
			GuestCalls:       guestCalls,
			ElapsedMS:        time.Since(req.Start).Milliseconds(),
			Conflicts:        allConflicts,
		})
		if applyOut.Written > 0 || applyOut.Deleted > 0 {
			return clierror.New("SW_TRANSFER_RECONCILE_REQUIRED", fmt.Sprintf("incremental sync detected %d live conflict(s) after applying %d write(s) and %d delete(s); reconcile before retrying", len(allConflicts), applyOut.Written, applyOut.Deleted))
		}
		return clierror.New("SW_TRANSFER_CONFLICT", fmt.Sprintf("incremental sync detected %d live conflict(s) at publication; no target files were modified", len(allConflicts)))
	}
	if saveErr := saveCASBaseline(baselineScope, sourceFiles); saveErr != nil {
		return clierror.New(
			"SW_TRANSFER_RECONCILE_REQUIRED",
			"remote files were applied, but local CAS baseline could not be persisted; reconcile before using --delete",
		).WithCause(saveErr)
	}

	return writeCASSyncRecord(cmd, options, casSyncRecord{
		Machine:          machine,
		Path:             req.RawGuestPath,
		Repo:             req.Repo,
		Incremental:      true,
		Applied:          true,
		Written:          applyOut.Written,
		Unchanged:        plan.Unchanged,
		Deleted:          applyOut.Deleted,
		ChunksSent:       chunksSent,
		ChunksReused:     chunksReused,
		PayloadBytesSent: payloadBytes,
		GuestCalls:       guestCalls,
		ElapsedMS:        time.Since(req.Start).Milliseconds(),
		Conflicts:        allConflicts,
	})
}

func readLocalChunk(loc casChunkLoc) ([]byte, error) {
	f, err := os.Open(loc.SourcePath)
	if err != nil {
		return nil, clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot open %q", loc.SourcePath)).WithCause(err)
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, loc.Length)
	n, err := f.ReadAt(buf, loc.Offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot read chunk from %q", loc.SourcePath)).WithCause(err)
	}
	return buf[:n], nil
}

func writeCASSyncRecord(cmd *cobra.Command, options *globalOptions, rec casSyncRecord) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, rec)
	}
	if options.quiet || options.format == output.Quiet {
		return nil
	}
	out := cmd.OutOrStdout()
	if rec.PlanOnly {
		_, _ = fmt.Fprintf(out, "sync plan (incremental): %d write, %d unchanged, %d delete, %d conflict(s) (%d bytes) for %s:%s\n",
			rec.Written, rec.Unchanged, rec.Deleted, len(rec.Conflicts), rec.PayloadBytesSent, rec.Machine, rec.Path)
		return nil
	}
	if rec.DryRun {
		_, _ = fmt.Fprintf(out, "dry run (incremental): would scan %d files (%d bytes) for %s:%s\n",
			rec.Written, rec.PayloadBytesSent, rec.Machine, rec.Path)
		return nil
	}
	if !rec.Applied {
		_, _ = fmt.Fprintf(out, "incremental sync halted with %d conflict(s) on %s:%s; 0 bytes sent\n",
			len(rec.Conflicts), rec.Machine, rec.Path)
		return nil
	}
	_, _ = fmt.Fprintf(out, "incremental sync: %d written, %d unchanged, %d deleted (%d bytes in %d chunks, %d reused) to %s:%s in %d guest calls, %dms\n",
		rec.Written, rec.Unchanged, rec.Deleted, rec.PayloadBytesSent, rec.ChunksSent, rec.ChunksReused, rec.Machine, rec.Path, rec.GuestCalls, rec.ElapsedMS)
	return nil
}
