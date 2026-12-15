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
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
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
	Conflicts        []casConflict `json:"conflicts,omitempty" yaml:"conflicts,omitempty"`
}

func canonicalCASCollisionKey(p string) string {
	runes := []rune(p)
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if i+1 < len(runes) {
			if composed, ok := composeCASLatinPair(r, runes[i+1]); ok {
				b.WriteString(strings.ToLower(string(composed)))
				i++
				continue
			}
		}
		b.WriteString(strings.ToLower(string(r)))
	}
	return b.String()
}

func composeCASLatinPair(base, comb rune) (rune, bool) {
	switch comb {
	case '\u0300':
		switch base {
		case 'A':
			return '\u00C0', true
		case 'E':
			return '\u00C8', true
		case 'I':
			return '\u00CC', true
		case 'O':
			return '\u00D2', true
		case 'U':
			return '\u00D9', true
		case 'a':
			return '\u00E0', true
		case 'e':
			return '\u00E8', true
		case 'i':
			return '\u00EC', true
		case 'o':
			return '\u00F2', true
		case 'u':
			return '\u00F9', true
		}
	case '\u0301':
		switch base {
		case 'A':
			return '\u00C1', true
		case 'E':
			return '\u00C9', true
		case 'I':
			return '\u00CD', true
		case 'O':
			return '\u00D3', true
		case 'U':
			return '\u00DA', true
		case 'a':
			return '\u00E1', true
		case 'e':
			return '\u00E9', true
		case 'i':
			return '\u00ED', true
		case 'o':
			return '\u00F3', true
		case 'u':
			return '\u00FA', true
		}
	case '\u0308':
		switch base {
		case 'A':
			return '\u00C4', true
		case 'E':
			return '\u00CB', true
		case 'I':
			return '\u00CF', true
		case 'O':
			return '\u00D6', true
		case 'U':
			return '\u00DC', true
		case 'a':
			return '\u00E4', true
		case 'e':
			return '\u00EB', true
		case 'i':
			return '\u00EF', true
		case 'o':
			return '\u00F6', true
		case 'u':
			return '\u00FC', true
		}
	case '\u0303':
		switch base {
		case 'A':
			return '\u00C3', true
		case 'N':
			return '\u00D1', true
		case 'O':
			return '\u00D5', true
		case 'a':
			return '\u00E3', true
		case 'n':
			return '\u00F1', true
		case 'o':
			return '\u00F5', true
		}
	case '\u0327':
		switch base {
		case 'C':
			return '\u00C7', true
		case 'c':
			return '\u00E7', true
		}
	}
	return 0, false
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
			dirs[strings.Join(parts[:i], "/")] = struct{}{}
		}
	}
	for p := range exact {
		if _, isDir := dirs[p]; isDir {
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
		var chunks []string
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

func planCASSync(
	source []casFileEntry,
	target map[string]casFileEntry,
	baseline map[string]string,
	policy string,
	allowDelete bool,
) casSyncPlan {
	var plan casSyncPlan
	srcPaths := make(map[string]struct{}, len(source))
	neededSeen := make(map[string]struct{})

	for _, src := range source {
		srcPaths[src.Path] = struct{}{}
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
			for _, c := range src.Chunks {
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
				Chunks:       src.Chunks,
				BaseSHA256:   baseSHA,
				ConflictCopy: isConflict && policy == "keep_both",
			})
			continue
		}

		for _, c := range src.Chunks {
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
			Chunks:     src.Chunks,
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

func casBaselineFilePath(machine, guestDir string) (string, error) {
	cacheDir, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(cacheDir) == "" {
		cacheDir = os.TempDir()
	}
	dir := filepath.Join(cacheDir, "somewhere", "cas-sync")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(machine + "\x00" + guestDir))
	return filepath.Join(dir, hex.EncodeToString(sum[:12])+".json"), nil
}

func loadCASBaseline(machine, guestDir string) map[string]string {
	path, err := casBaselineFilePath(machine, guestDir)
	if err != nil {
		return map[string]string{}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return map[string]string{}
	}
	out := make(map[string]string)
	if json.Unmarshal(raw, &out) != nil {
		return map[string]string{}
	}
	return out
}

func saveCASBaseline(machine, guestDir string, files []casFileEntry) error {
	path, err := casBaselineFilePath(machine, guestDir)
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
entries = {}
if os.path.isdir(root):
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
for d in json.loads(sys.stdin.read() or "[]"):
    if len(d) == 64 and all(c in "0123456789abcdef" for c in d):
        p = os.path.join(cas_dir, d[:2], d)
        if os.path.isfile(p):
            present.append(d)
print(json.dumps({"entries": entries, "present_chunks": present}))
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
import hashlib, json, os, stat, sys
root = sys.argv[1]
if root == "~": root = os.path.expanduser("~")
elif root.startswith("~/"): root = os.path.join(os.path.expanduser("~"), root[2:])
elif not os.path.isabs(root): root = os.path.join(os.getcwd(), root)
os.makedirs(root, mode=0o755, exist_ok=True)
cas_dir = os.path.join(os.path.expanduser("~"), ".cache", "sw-cas")
spec = json.loads(sys.stdin.read())
written = 0
deleted = 0
for item in spec.get("writes", []):
    rel = item["path"]
    if item.get("conflict_copy"):
        rel = f"{rel}.sw-conflict-{item['sha256'][:8]}"
    dst = os.path.join(root, *rel.split("/"))
    parent = os.path.dirname(dst)
    os.makedirs(parent, mode=0o755, exist_ok=True)
    tmp = os.path.join(parent, f".sw-cas-{os.getpid()}-{written}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    h = hashlib.sha256()
    sz = 0
    try:
        for d in item.get("chunks", []):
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
        try: os.unlink(tmp)
        except OSError: pass
        raise
    os.close(fd)
    os.replace(tmp, dst)
    dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(dfd)
    finally: os.close(dfd)
    written += 1
for d in spec.get("deletes", []):
    dst = os.path.join(root, *d["path"].split("/"))
    if os.path.exists(dst) and stat.S_ISREG(os.lstat(dst).st_mode):
        os.unlink(dst)
        deleted += 1
print(json.dumps({"written": written, "deleted": deleted}))
`

type casSyncRequest struct {
	Machine        string
	Dir            string
	LocalHost      string
	GuestDir       string
	RawGuestPath   string
	Repo           string
	Entries        []fsSyncEntry
	ConflictPolicy string
	AllowDelete    bool
	DryRun         bool
	TimeoutSeconds int
	Start          time.Time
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
	if req.DryRun {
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
	digestsJSON, _ := json.Marshal(allDigests)

	guestCalls := 0
	probe, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:        req.Machine,
		Argv:           []string{"python3", "-c", pyGuestCASManifest, req.GuestDir},
		Dir:            req.Dir,
		Stdin:          string(digestsJSON),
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
		Entries       map[string]casFileEntry `json:"entries"`
		PresentChunks []string                `json:"present_chunks"`
	}
	if err := json.Unmarshal([]byte(probe.Stdout), &manifestResp); err != nil {
		return clierror.New("SW_FS_SYNC_FAILED", "invalid guest CAS manifest response").WithCause(err)
	}
	machine := cmpOr(probe.Machine, req.Machine)
	baseline := loadCASBaseline(machine, req.GuestDir)
	plan := planCASSync(sourceFiles, manifestResp.Entries, baseline, req.ConflictPolicy, req.AllowDelete)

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
		_ = saveCASBaseline(machine, req.GuestDir, sourceFiles)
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

	applyPayload, _ := json.Marshal(struct {
		Writes  []casApplyItem  `json:"writes"`
		Deletes []casDeleteItem `json:"deletes"`
	}{Writes: plan.Writes, Deletes: plan.Deletes})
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
	var applyOut struct {
		Written int `json:"written"`
		Deleted int `json:"deleted"`
	}
	_ = json.Unmarshal([]byte(applyRes.Stdout), &applyOut)
	_ = saveCASBaseline(machine, req.GuestDir, sourceFiles)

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
		Conflicts:        plan.Conflicts,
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
