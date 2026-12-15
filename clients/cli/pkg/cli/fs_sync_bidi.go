package cli

import (
	"context"
	"crypto/rand"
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

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type bidiSyncMode string

const (
	bidiModePush   bidiSyncMode = "push"
	bidiModePull   bidiSyncMode = "pull"
	bidiModeTwoWay bidiSyncMode = "two_way"
)

// pyGuestBidiManifest extends guest manifest probing with explicit root-existence
// and traversal-error reporting so --pull and --two-way never treat a missing root
// or unreadable subtree as source deletion.
const pyGuestBidiManifest = `
import hashlib, json, os, stat, sys
root = sys.argv[1]
if root == "~": root = os.path.expanduser("~")
elif root.startswith("~/"): root = os.path.join(os.path.expanduser("~"), root[2:])
elif not os.path.isabs(root): root = os.path.join(os.getcwd(), root)
entries = {}
traversal_errors = []
root_exists = False
try:
    rst = os.lstat(root)
    if stat.S_ISDIR(rst.st_mode):
        root_exists = True
    else:
        traversal_errors.append(f"guest root {root!r} is not a directory")
except FileNotFoundError:
    root_exists = False
except OSError as exc:
    traversal_errors.append(f"stat root failed: {exc}")

if root_exists:
    def on_err(exc):
        traversal_errors.append(str(exc))
    for dp, dns, fns in os.walk(root, followlinks=False, onerror=on_err):
        kept = []
        for d in sorted(dns):
            if d.startswith(".sw-"):
                continue
            full_d = os.path.join(dp, d)
            try:
                dst = os.lstat(full_d)
                if stat.S_ISLNK(dst.st_mode):
                    rel_d = os.path.relpath(full_d, root).replace(os.sep, "/")
                    entries[rel_d] = {"path": rel_d, "size": dst.st_size, "mode": dst.st_mode & 0o777, "sha256": "__non_regular__"}
                    continue
                kept.append(d)
            except OSError as exc:
                traversal_errors.append(str(exc))
        dns[:] = kept
        for fn in sorted(fns):
            if fn.startswith(".sw-gt-") or fn.startswith(".sw-cas-"):
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if rel.startswith(".cache/sw-cas"):
                continue
            try:
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode):
                    entries[rel] = {"path": rel, "size": st.st_size, "mode": st.st_mode & 0o777, "sha256": "__non_regular__"}
                    continue
                h = hashlib.sha256()
                with open(full, "rb") as f:
                    while True:
                        b = f.read(65536)
                        if not b:
                            break
                        h.update(b)
                entries[rel] = {"path": rel, "size": st.st_size, "mode": st.st_mode & 0o777, "sha256": h.hexdigest()}
            except OSError as exc:
                traversal_errors.append(f"{rel}: {exc}")

cas_dir = os.path.join(os.path.expanduser("~"), ".cache", "sw-cas")
present = []
for d in json.loads(sys.stdin.read() or "[]"):
    if len(d) == 64 and all(c in "0123456789abcdef" for c in d):
        p = os.path.join(cas_dir, d[:2], d)
        if os.path.isfile(p):
            present.append(d)
mid = ""
for cand in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
    try:
        with open(cand, "r", encoding="utf-8") as mf:
            mid = mf.read().strip()
            if mid:
                break
    except OSError:
        pass
try:
    hst = os.stat(os.path.expanduser("~"))
    mid = f"{mid}:{hst.st_dev}:{hst.st_ino}"
except OSError:
    pass
print(json.dumps({
    "root_exists": root_exists,
    "traversal_errors": traversal_errors,
    "entries": entries,
    "present_chunks": present,
    "machine_identity": mid,
}))
`

type bidiSyncRequest struct {
	Machine        string
	Dir            string
	LocalHost      string
	LocalDir       string
	GuestDir       string
	RawGuestPath   string
	Repo           string
	Excludes       []string
	Mode           bidiSyncMode
	ConflictPolicy string
	AllowDelete    bool
	PlanOnly       bool
	TimeoutSeconds int
	Start          time.Time
	CacheDir       string
}

type bidiSyncPlan struct {
	PushWrites   []casApplyItem
	PushDeletes  []casDeleteItem
	PullWrites   []casApplyItem
	PullDeletes  []casDeleteItem
	Unchanged    int
	Converged    map[string]string // paths already identical on both sides at plan time
	Conflicts    []casConflict
	NeededChunks []string
}

type bidiSyncRecord struct {
	Machine          string        `json:"machine" yaml:"machine"`
	Path             string        `json:"path" yaml:"path"`
	LocalDir         string        `json:"local_dir" yaml:"local_dir"`
	Repo             string        `json:"repo,omitempty" yaml:"repo,omitempty"`
	Mode             string        `json:"mode" yaml:"mode"`
	Incremental      bool          `json:"incremental" yaml:"incremental"`
	PlanOnly         bool          `json:"plan_only,omitempty" yaml:"plan_only,omitempty"`
	Applied          bool          `json:"applied" yaml:"applied"`
	Pushed           int           `json:"pushed" yaml:"pushed"`
	Pulled           int           `json:"pulled" yaml:"pulled"`
	Unchanged        int           `json:"unchanged" yaml:"unchanged"`
	DeletedRemote    int           `json:"deleted_remote" yaml:"deleted_remote"`
	DeletedLocal     int           `json:"deleted_local" yaml:"deleted_local"`
	ChunksSent       int           `json:"chunks_sent" yaml:"chunks_sent"`
	ChunksReused     int           `json:"chunks_reused" yaml:"chunks_reused"`
	PayloadBytesSent int64         `json:"payload_bytes_sent" yaml:"payload_bytes_sent"`
	PayloadBytesPull int64         `json:"payload_bytes_pulled" yaml:"payload_bytes_pulled"`
	GuestCalls       int           `json:"guest_calls" yaml:"guest_calls"`
	ElapsedMS        int64         `json:"elapsed_ms" yaml:"elapsed_ms"`
	Conflicts        []casConflict `json:"conflicts,omitempty" yaml:"conflicts,omitempty"`
}

func validateGuestRelPath(rel string) error {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("unsafe guest relative path %q", rel))
	}
	for _, r := range rel {
		if r < 0x20 || r == 0x7f {
			return clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("unsafe control character in guest path %q", rel))
		}
	}
	parts := strings.Split(rel, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.HasPrefix(part, ".sw-") {
			return clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("unsafe guest path component in %q", rel))
		}
	}
	if path.Clean(rel) != rel {
		return clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("non-canonical guest path %q", rel))
	}
	return nil
}

// fsSyncExcludedTree matches rel AND every ancestor directory prefix against excludes,
// keeping guest, local, and baseline filtering consistent with recursive directory walks.
func fsSyncExcludedTree(rel string, excludes []string) bool {
	if len(excludes) == 0 {
		return false
	}
	if fsSyncExcluded(rel, excludes) {
		return true
	}
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		if fsSyncExcluded(strings.Join(parts[:i], "/"), excludes) {
			return true
		}
	}
	return false
}

func normalizeSyncFileMode(mode uint32) uint32 {
	m := mode & 0o777
	if m == 0 {
		return 0o644
	}
	return m
}

func hasNonRegularPrefix(p string, nonRegular map[string]struct{}) bool {
	if _, exact := nonRegular[p]; exact {
		return true
	}
	parts := strings.Split(p, "/")
	for i := 1; i < len(parts); i++ {
		if _, matched := nonRegular[strings.Join(parts[:i], "/")]; matched {
			return true
		}
	}
	return false
}

func planTwoWayCASSync(
	localEntries []casFileEntry,
	guestMap map[string]casFileEntry,
	baseline map[string]string,
	mode bidiSyncMode,
	policy string,
	allowDelete bool,
	excludes []string,
) (bidiSyncPlan, error) {
	localMap := make(map[string]casFileEntry, len(localEntries))
	allPaths := make(map[string]struct{})
	for _, e := range localEntries {
		if fsSyncExcludedTree(e.Path, excludes) {
			continue
		}
		localMap[e.Path] = e
		allPaths[e.Path] = struct{}{}
	}

	filteredGuest := make(map[string]casFileEntry, len(guestMap))
	guestPaths := make([]string, 0, len(guestMap))
	for p, g := range guestMap {
		if fsSyncExcludedTree(p, excludes) {
			continue
		}
		if err := validateGuestRelPath(p); err != nil {
			return bidiSyncPlan{}, err
		}
		g.Path = p
		filteredGuest[p] = g
		guestPaths = append(guestPaths, p)
		allPaths[p] = struct{}{}
	}
	sort.Strings(guestPaths)
	if err := checkCASPathCollisions(guestPaths); err != nil {
		return bidiSyncPlan{}, err
	}

	filteredBaseline := make(map[string]string, len(baseline))
	for p, sha := range baseline {
		if fsSyncExcludedTree(p, excludes) {
			continue
		}
		if err := validateGuestRelPath(p); err != nil {
			return bidiSyncPlan{}, err
		}
		filteredBaseline[p] = sha
		allPaths[p] = struct{}{}
	}

	sortedPaths := make([]string, 0, len(allPaths))
	collisionCheckPaths := make([]string, 0, len(allPaths))
	for p := range allPaths {
		sortedPaths = append(sortedPaths, p)
		if g, ok := filteredGuest[p]; ok && g.SHA256 == "__non_regular__" {
			continue
		}
		collisionCheckPaths = append(collisionCheckPaths, p)
	}
	sort.Strings(sortedPaths)
	sort.Strings(collisionCheckPaths)
	if err := checkCASPathCollisions(collisionCheckPaths); err != nil {
		return bidiSyncPlan{}, err
	}

	plan := bidiSyncPlan{
		PushWrites:   make([]casApplyItem, 0),
		PushDeletes:  make([]casDeleteItem, 0),
		PullWrites:   make([]casApplyItem, 0),
		PullDeletes:  make([]casDeleteItem, 0),
		Converged:    make(map[string]string),
		Conflicts:    make([]casConflict, 0),
		NeededChunks: make([]string, 0),
	}
	neededSeen := make(map[string]struct{})
	addNeeded := func(chunks []string) {
		for _, c := range chunks {
			if _, ok := neededSeen[c]; !ok {
				neededSeen[c] = struct{}{}
				plan.NeededChunks = append(plan.NeededChunks, c)
			}
		}
	}

	nonRegularConflicted := make(map[string]struct{})
	for _, p := range guestPaths {
		if filteredGuest[p].SHA256 == "__non_regular__" {
			nonRegularConflicted[p] = struct{}{}
		}
	}

	if mode == bidiModePull {
		guestList := make([]casFileEntry, 0, len(guestPaths))
		for _, p := range guestPaths {
			g := filteredGuest[p]
			if g.SHA256 == "__non_regular__" {
				plan.Conflicts = append(plan.Conflicts, casConflict{Path: p, Reason: "not_regular"})
				continue
			}
			guestList = append(guestList, g)
		}
		// Never schedule deletes for non-regular guest paths or any descendant under a
		// directory that became a guest symlink / non-regular entry.
		deleteSafeBaseline := make(map[string]string, len(filteredBaseline))
		for p, sha := range filteredBaseline {
			if hasNonRegularPrefix(p, nonRegularConflicted) {
				if _, exact := nonRegularConflicted[p]; !exact {
					plan.Conflicts = append(plan.Conflicts, casConflict{Path: p, Reason: "not_regular_ancestor"})
				}
				continue
			}
			deleteSafeBaseline[p] = sha
		}
		pullPlan := planCASSync(guestList, localMap, deleteSafeBaseline, policy, allowDelete, excludes...)
		plan.PullWrites = pullPlan.Writes
		plan.PullDeletes = pullPlan.Deletes
		plan.Unchanged = pullPlan.Unchanged
		plan.Conflicts = append(plan.Conflicts, pullPlan.Conflicts...)
		for _, g := range guestList {
			if loc, ok := localMap[g.Path]; ok && loc.SHA256 == g.SHA256 && normalizeSyncFileMode(loc.Mode) == normalizeSyncFileMode(g.Mode) {
				plan.Converged[g.Path] = g.SHA256
			}
		}
		return plan, nil
	}

	if mode == bidiModePush {
		filteredLocal := make([]casFileEntry, 0, len(localEntries))
		for _, e := range localEntries {
			if !fsSyncExcludedTree(e.Path, excludes) {
				filteredLocal = append(filteredLocal, e)
			}
		}
		pushPlan := planCASSync(filteredLocal, filteredGuest, filteredBaseline, policy, allowDelete, excludes...)
		plan.PushWrites = pushPlan.Writes
		plan.PushDeletes = pushPlan.Deletes
		plan.Unchanged = pushPlan.Unchanged
		plan.Conflicts = pushPlan.Conflicts
		plan.NeededChunks = pushPlan.NeededChunks
		for _, l := range filteredLocal {
			if g, ok := filteredGuest[l.Path]; ok && g.SHA256 == l.SHA256 && normalizeSyncFileMode(g.Mode) == normalizeSyncFileMode(l.Mode) {
				plan.Converged[l.Path] = l.SHA256
			}
		}
		return plan, nil
	}

	// Bidirectional 3-way planning (no mtime last-writer-wins).
	for _, p := range sortedPaths {
		loc, inL := localMap[p]
		gst, inG := filteredGuest[p]
		baseSHA, inB := filteredBaseline[p]

		if inG && gst.SHA256 == "__non_regular__" {
			plan.Conflicts = append(plan.Conflicts, casConflict{Path: p, Reason: "not_regular"})
			continue
		}
		if hasNonRegularPrefix(p, nonRegularConflicted) {
			plan.Conflicts = append(plan.Conflicts, casConflict{Path: p, Reason: "not_regular_ancestor"})
			continue
		}

		switch {
		case inL && inG:
			locMode := normalizeSyncFileMode(loc.Mode)
			gstMode := normalizeSyncFileMode(gst.Mode)
			if loc.SHA256 == gst.SHA256 && locMode == gstMode {
				plan.Unchanged++
				plan.Converged[p] = loc.SHA256
				continue
			}
			localChanged := !inB || loc.SHA256 != baseSHA
			guestChanged := !inB || gst.SHA256 != baseSHA
			if !localChanged && guestChanged {
				plan.PullWrites = append(plan.PullWrites, casApplyItem{
					Path:         p,
					Size:         gst.Size,
					Mode:         gstMode,
					SHA256:       gst.SHA256,
					BaseSHA256:   baseSHA,
					ExpectExists: true,
				})
				continue
			}
			if localChanged && !guestChanged {
				addNeeded(loc.Chunks)
				plan.PushWrites = append(plan.PushWrites, casApplyItem{
					Path:         p,
					Size:         loc.Size,
					Mode:         locMode,
					SHA256:       loc.SHA256,
					Chunks:       nonNilChunks(loc.Chunks),
					BaseSHA256:   baseSHA,
					ExpectExists: true,
				})
				continue
			}
			if inB && loc.SHA256 == gst.SHA256 && locMode != gstMode {
				plan.Conflicts = append(plan.Conflicts, casConflict{
					Path:         p,
					Reason:       "mode_conflict",
					TargetSHA256: gst.SHA256,
				})
				continue
			}
			reason := "both_modified"
			if !inB {
				reason = "both_exist"
			}
			plan.Conflicts = append(plan.Conflicts, casConflict{
				Path:         p,
				Reason:       reason,
				TargetSHA256: gst.SHA256,
			})
			if policy == "keep_both" {
				plan.PullWrites = append(plan.PullWrites, casApplyItem{
					Path:         p,
					Size:         gst.Size,
					Mode:         gstMode,
					SHA256:       gst.SHA256,
					BaseSHA256:   baseSHA,
					ConflictCopy: true,
					ExpectExists: true,
				})
				addNeeded(loc.Chunks)
				plan.PushWrites = append(plan.PushWrites, casApplyItem{
					Path:         p,
					Size:         loc.Size,
					Mode:         locMode,
					SHA256:       loc.SHA256,
					Chunks:       nonNilChunks(loc.Chunks),
					BaseSHA256:   baseSHA,
					ConflictCopy: true,
					ExpectExists: true,
				})
			}

		case inL && !inG:
			if inB {
				if loc.SHA256 == baseSHA {
					if allowDelete {
						plan.PullDeletes = append(plan.PullDeletes, casDeleteItem{Path: p, BaseSHA256: baseSHA})
					} else {
						plan.Unchanged++
					}
					continue
				}
				plan.Conflicts = append(plan.Conflicts, casConflict{
					Path:   p,
					Reason: "local_modified_remote_deleted",
				})
				if policy == "keep_both" {
					addNeeded(loc.Chunks)
					plan.PushWrites = append(plan.PushWrites, casApplyItem{
						Path:         p,
						Size:         loc.Size,
						Mode:         normalizeSyncFileMode(loc.Mode),
						SHA256:       loc.SHA256,
						Chunks:       nonNilChunks(loc.Chunks),
						BaseSHA256:   "",
						ExpectExists: false,
					})
				}
				continue
			}
			addNeeded(loc.Chunks)
			plan.PushWrites = append(plan.PushWrites, casApplyItem{
				Path:         p,
				Size:         loc.Size,
				Mode:         normalizeSyncFileMode(loc.Mode),
				SHA256:       loc.SHA256,
				Chunks:       nonNilChunks(loc.Chunks),
				ExpectExists: false,
			})

		case !inL && inG:
			if inB {
				if gst.SHA256 == baseSHA {
					if allowDelete {
						plan.PushDeletes = append(plan.PushDeletes, casDeleteItem{Path: p, BaseSHA256: baseSHA})
					} else {
						plan.Unchanged++
					}
					continue
				}
				plan.Conflicts = append(plan.Conflicts, casConflict{
					Path:         p,
					Reason:       "remote_modified_local_deleted",
					TargetSHA256: gst.SHA256,
				})
				if policy == "keep_both" {
					plan.PullWrites = append(plan.PullWrites, casApplyItem{
						Path:         p,
						Size:         gst.Size,
						Mode:         normalizeSyncFileMode(gst.Mode),
						SHA256:       gst.SHA256,
						ExpectExists: false,
					})
				}
				continue
			}
			plan.PullWrites = append(plan.PullWrites, casApplyItem{
				Path:         p,
				Size:         gst.Size,
				Mode:         normalizeSyncFileMode(gst.Mode),
				SHA256:       gst.SHA256,
				ExpectExists: false,
			})
		}
	}

	return plan, nil
}

func nonNilChunks(in []string) []string {
	if in == nil {
		return make([]string, 0)
	}
	return in
}

func scanLocalDirectoryForBidiSync(localDir string, excludes []string, allowMissing bool) ([]casFileEntry, map[string]casChunkLoc, error) {
	info, err := os.Lstat(localDir)
	if err != nil {
		if os.IsNotExist(err) && allowMissing {
			return nil, map[string]casChunkLoc{}, nil
		}
		return nil, nil, clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot inspect local directory %q", localDir)).WithCause(err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, nil, clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("local sync root %q must be a real directory", localDir))
	}
	entries, err := collectFSSyncEntriesWithLimit([]string{localDir}, excludes, 0)
	if err != nil {
		return nil, nil, err
	}
	return scanCASSyncEntries(entries, casSyncChunkBytes)
}

func runBidiCASSync(
	ctx context.Context,
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	req bidiSyncRequest,
) error {
	switch req.ConflictPolicy {
	case "", "fail", "overwrite", "keep_both":
		if req.ConflictPolicy == "" {
			req.ConflictPolicy = "fail"
		}
	default:
		return clierror.New("SW_FS_SYNC_INVALID", fmt.Sprintf("invalid --conflict policy %q (must be fail, overwrite, or keep_both)", req.ConflictPolicy))
	}
	if req.Mode == bidiModeTwoWay && req.ConflictPolicy == "overwrite" {
		return clierror.New("SW_FS_SYNC_INVALID", "--two-way requires --conflict=fail or --conflict=keep_both (overwrite is ambiguous in bidirectional sync)")
	}

	absLocalDir, err := filepath.Abs(req.LocalDir)
	if err != nil {
		return clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("cannot resolve local directory %q", req.LocalDir)).WithCause(err)
	}

	localFiles, chunkLocs, err := scanLocalDirectoryForBidiSync(absLocalDir, req.Excludes, req.Mode == bidiModePull)
	if err != nil {
		return err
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
		Argv:           []string{"python3", "-c", pyGuestBidiManifest, req.GuestDir},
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
		RootExists      bool                    `json:"root_exists"`
		TraversalErrors []string                `json:"traversal_errors"`
		Entries         map[string]casFileEntry `json:"entries"`
		PresentChunks   []string                `json:"present_chunks"`
		MachineIdentity string                  `json:"machine_identity"`
	}
	if err := json.Unmarshal([]byte(probe.Stdout), &manifestResp); err != nil {
		return clierror.New("SW_FS_SYNC_FAILED", "invalid guest CAS manifest response").WithCause(err)
	}
	if len(manifestResp.TraversalErrors) > 0 {
		return clierror.New(
			"SW_FS_SYNC_FAILED",
			fmt.Sprintf("guest manifest traversal failed with %d error(s) (first: %s); refusing unsafe sync", len(manifestResp.TraversalErrors), manifestResp.TraversalErrors[0]),
		)
	}
	machine := cmpOr(probe.Machine, req.Machine)

	baselineScope := casBaselineScope{
		Machine:         machine,
		MachineIdentity: manifestResp.MachineIdentity,
		Dir:             req.Dir,
		GuestDir:        req.GuestDir,
		Repo:            req.Repo,
		Sources:         []string{absLocalDir},
		Excludes:        req.Excludes,
		CacheDir:        req.CacheDir,
	}
	baseline := loadCASBaseline(baselineScope)

	// Fail closed when the guest root does not exist on --pull, --delete, or any existing baseline,
	// so a missing mount or wrong guest path can never delete local files.
	if !manifestResp.RootExists && (req.Mode == bidiModePull || req.AllowDelete || len(baseline) > 0) {
		return clierror.New(
			"SW_FS_SYNC_FAILED",
			fmt.Sprintf("guest root %q does not exist on %s; refusing unsafe %s sync", req.RawGuestPath, machine, req.Mode),
		)
	}

	plan, err := planTwoWayCASSync(localFiles, manifestResp.Entries, baseline, req.Mode, req.ConflictPolicy, req.AllowDelete, req.Excludes)
	if err != nil {
		return err
	}

	if req.PlanOnly {
		return writeBidiSyncRecord(cmd, options, bidiSyncRecord{
			Machine:       machine,
			Path:          req.RawGuestPath,
			LocalDir:      absLocalDir,
			Repo:          req.Repo,
			Mode:          string(req.Mode),
			Incremental:   true,
			PlanOnly:      true,
			Applied:       false,
			Pushed:        len(plan.PushWrites),
			Pulled:        len(plan.PullWrites),
			Unchanged:     plan.Unchanged,
			DeletedRemote: len(plan.PushDeletes),
			DeletedLocal:  len(plan.PullDeletes),
			GuestCalls:    guestCalls,
			ElapsedMS:     time.Since(req.Start).Milliseconds(),
			Conflicts:     plan.Conflicts,
		})
	}

	if len(plan.Conflicts) > 0 && req.ConflictPolicy == "fail" {
		_ = writeBidiSyncRecord(cmd, options, bidiSyncRecord{
			Machine:     machine,
			Path:        req.RawGuestPath,
			LocalDir:    absLocalDir,
			Repo:        req.Repo,
			Mode:        string(req.Mode),
			Incremental: true,
			Applied:     false,
			Unchanged:   plan.Unchanged,
			GuestCalls:  guestCalls,
			ElapsedMS:   time.Since(req.Start).Milliseconds(),
			Conflicts:   plan.Conflicts,
		})
		return clierror.New("SW_TRANSFER_CONFLICT", fmt.Sprintf("%s sync detected %d conflict(s); no files were modified", req.Mode, len(plan.Conflicts)))
	}

	chunksSent := 0
	chunksReused := 0
	var payloadSent int64
	pushedCount := 0
	deletedRemote := 0
	allConflicts := append([]casConflict(nil), plan.Conflicts...)
	appliedPushes := make(map[string]string)
	appliedPulls := make(map[string]string)
	appliedDeletes := make(map[string]struct{})

	// Execute push side (chunks + atomic apply on guest).
	if len(plan.PushWrites) > 0 || len(plan.PushDeletes) > 0 {
		presentSet := make(map[string]struct{}, len(manifestResp.PresentChunks))
		for _, d := range manifestResp.PresentChunks {
			presentSet[d] = struct{}{}
		}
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
			payloadSent += int64(len(rawChunk))
		}

		applyPayload, err := marshalCASApplyPayload(req.ConflictPolicy, casSyncPlan{
			Writes:  plan.PushWrites,
			Deletes: plan.PushDeletes,
		})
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
		allConflicts = append(allConflicts, applyOut.Conflicts...)
		if !applyOut.Applied {
			if applyOut.Written > 0 || applyOut.Deleted > 0 {
				return clierror.New("SW_TRANSFER_RECONCILE_REQUIRED", fmt.Sprintf("%s sync detected %d live remote conflict(s) after partial apply; reconcile before retrying", req.Mode, len(allConflicts)))
			}
			return clierror.New("SW_TRANSFER_CONFLICT", fmt.Sprintf("%s sync detected %d live remote conflict(s); no files were modified", req.Mode, len(allConflicts)))
		}
		pushedCount = applyOut.Written
		deletedRemote = applyOut.Deleted
		for _, w := range plan.PushWrites {
			if !w.ConflictCopy {
				appliedPushes[w.Path] = w.SHA256
			}
		}
		for _, d := range plan.PushDeletes {
			appliedDeletes[d.Path] = struct{}{}
		}
	}

	// Execute pull side (verified bounded download outside synced tree + post-download precondition + atomic publish).
	pulledCount := 0
	deletedLocal := 0
	var payloadPulled int64
	if len(plan.PullWrites) > 0 || len(plan.PullDeletes) > 0 {
		if err := os.MkdirAll(absLocalDir, 0o755); err != nil {
			return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot create local directory %q", absLocalDir)).WithCause(err)
		}
		localRoot, err := os.OpenRoot(absLocalDir)
		if err != nil {
			return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot open local directory %q", absLocalDir)).WithCause(err)
		}
		defer func() { _ = localRoot.Close() }()

		stageDir, err := os.MkdirTemp("", "sw-pull-stage-")
		if err != nil {
			return clierror.New("SW_FS_SYNC_FAILED", "cannot create private pull staging directory").WithCause(err)
		}
		defer func() { _ = os.RemoveAll(stageDir) }()

		for _, item := range plan.PullWrites {
			if err := checkArtifactPathComponentsNoSymlinks(absLocalDir, item.Path); err != nil {
				return err
			}
			remotePath := joinGuestSyncFilePath(req.Dir, req.GuestDir, item.Path)
			stageFile := filepath.Join(stageDir, fmt.Sprintf("f-%d.tmp", pulledCount))
			res, dlErr := downloadVerifiedFileViaDaemonExec(ctx, access, verifiedDownloadRequest{
				Machine:            machine,
				LocalHost:          req.LocalHost,
				RemotePath:         remotePath,
				LocalPath:          stageFile,
				ExpandRelativeHome: true,
				Resume:             false,
				TimeoutSeconds:     req.TimeoutSeconds,
				Arg0:               "sw-sync-pull",
			})
			guestCalls += max(1, res.Chunks)
			if dlErr != nil {
				return dlErr
			}
			if res.SHA256 != item.SHA256 || res.Bytes != item.Size {
				return clierror.New("SW_TRANSFER_SOURCE_CHANGED", fmt.Sprintf("remote file %q changed during pull (got %d bytes %s, planned %d bytes %s)", item.Path, res.Bytes, res.SHA256, item.Size, item.SHA256))
			}

			// Revalidate immediately before publication (inside publishPulledFileInRoot,
			// after staging/chmod/fsync/close of the temp file) so an intervening edit or
			// creation during download or staging is never silently overwritten.
			noReplace := !item.ConflictCopy && req.ConflictPolicy != "overwrite" && !item.ExpectExists
			var beforePublish func() error
			if !item.ConflictCopy && req.ConflictPolicy != "overwrite" {
				beforePublish = func() error {
					if err := checkArtifactPathComponentsNoSymlinks(absLocalDir, item.Path); err != nil {
						return err
					}
					return verifyLocalTargetPrecondition(localRoot, item.Path, item.BaseSHA256, item.ExpectExists)
				}
			}

			mode := os.FileMode(normalizeSyncFileMode(item.Mode))
			if err := publishPulledFileInRoot(localRoot, stageFile, item.Path, item.SHA256, mode, item.ConflictCopy, noReplace, beforePublish); err != nil {
				if errors.Is(err, errLocalPublishConflict) || os.IsExist(err) {
					if pulledCount > 0 || pushedCount > 0 || deletedRemote > 0 || deletedLocal > 0 {
						return clierror.New("SW_TRANSFER_RECONCILE_REQUIRED", fmt.Sprintf("local file %q changed during sync after prior writes; reconcile before retrying", item.Path)).WithCause(err)
					}
					return clierror.New("SW_TRANSFER_CONFLICT", fmt.Sprintf("local file %q changed before publication", item.Path)).WithCause(err)
				}
				return err
			}
			pulledCount++
			payloadPulled += res.Bytes
			if !item.ConflictCopy {
				appliedPulls[item.Path] = item.SHA256
			}
		}

		for _, del := range plan.PullDeletes {
			if err := checkArtifactPathComponentsNoSymlinks(absLocalDir, del.Path); err != nil {
				return err
			}
			if err := verifyLocalTargetPrecondition(localRoot, del.Path, del.BaseSHA256, true); err != nil {
				return clierror.New("SW_TRANSFER_RECONCILE_REQUIRED", fmt.Sprintf("refusing local delete of %q: file changed since baseline", del.Path)).WithCause(err)
			}
			if err := localRoot.Remove(filepath.FromSlash(del.Path)); err != nil && !os.IsNotExist(err) {
				return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot delete local file %q", del.Path)).WithCause(err)
			}
			deletedLocal++
			appliedDeletes[del.Path] = struct{}{}
		}
	}

	// Build updated baseline strictly from confirmed convergence and successful operations:
	// never re-scan local disk (which would sweep in local-only files or concurrent edits).
	nextBaseline := buildConvergedBaseline(baseline, plan.Converged, appliedPushes, appliedPulls, appliedDeletes, allConflicts, req.Excludes, req.AllowDelete, manifestResp.Entries, localFiles)
	if saveErr := saveCASBaselineMap(baselineScope, nextBaseline); saveErr != nil {
		return clierror.New("SW_TRANSFER_RECONCILE_REQUIRED", "sync applied files, but local baseline could not be persisted; reconcile before using --delete").WithCause(saveErr)
	}

	return writeBidiSyncRecord(cmd, options, bidiSyncRecord{
		Machine:          machine,
		Path:             req.RawGuestPath,
		LocalDir:         absLocalDir,
		Repo:             req.Repo,
		Mode:             string(req.Mode),
		Incremental:      true,
		Applied:          true,
		Pushed:           pushedCount,
		Pulled:           pulledCount,
		Unchanged:        plan.Unchanged,
		DeletedRemote:    deletedRemote,
		DeletedLocal:     deletedLocal,
		ChunksSent:       chunksSent,
		ChunksReused:     chunksReused,
		PayloadBytesSent: payloadSent,
		PayloadBytesPull: payloadPulled,
		GuestCalls:       guestCalls,
		ElapsedMS:        time.Since(req.Start).Milliseconds(),
		Conflicts:        allConflicts,
	})
}

func buildConvergedBaseline(
	prevBaseline map[string]string,
	converged map[string]string,
	appliedPushes map[string]string,
	appliedPulls map[string]string,
	appliedDeletes map[string]struct{},
	conflicts []casConflict,
	excludes []string,
	allowDelete bool,
	guestEntries map[string]casFileEntry,
	localEntries []casFileEntry,
) map[string]string {
	conflictSet := make(map[string]struct{}, len(conflicts))
	for _, c := range conflicts {
		conflictSet[c.Path] = struct{}{}
	}
	localPresent := make(map[string]struct{}, len(localEntries))
	for _, e := range localEntries {
		localPresent[e.Path] = struct{}{}
	}

	next := make(map[string]string, len(converged)+len(appliedPushes)+len(appliedPulls))
	// Preserve prior baseline entries for excluded paths, conflicted paths, and
	// paths intentionally retained because --delete was off.
	for p, sha := range prevBaseline {
		if _, deleted := appliedDeletes[p]; deleted {
			continue
		}
		if fsSyncExcludedTree(p, excludes) {
			next[p] = sha
			continue
		}
		if _, hasConflict := conflictSet[p]; hasConflict {
			next[p] = sha
			continue
		}
		_, inLocal := localPresent[p]
		_, inGuest := guestEntries[p]
		if !inLocal && !inGuest {
			// Absent on both sides: retire stale baseline entry.
			continue
		}
		if !allowDelete && (inLocal != inGuest) {
			next[p] = sha
		}
	}
	for p, sha := range converged {
		if _, hasConflict := conflictSet[p]; !hasConflict {
			next[p] = sha
		}
	}
	for p, sha := range appliedPushes {
		if _, hasConflict := conflictSet[p]; !hasConflict {
			next[p] = sha
		}
	}
	for p, sha := range appliedPulls {
		if _, hasConflict := conflictSet[p]; !hasConflict {
			next[p] = sha
		}
	}
	return next
}

func saveCASBaselineMap(scope casBaselineScope, entries map[string]string) error {
	files := make([]casFileEntry, 0, len(entries))
	for p, sha := range entries {
		files = append(files, casFileEntry{Path: p, SHA256: sha})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return saveCASBaseline(scope, files)
}

func joinGuestSyncFilePath(scopeDir, guestDir, rel string) string {
	base := guestDir
	if scopeDir != "" && !strings.HasPrefix(base, "/") && base != "~" && !strings.HasPrefix(base, "~/") {
		base = path.Join(scopeDir, base)
	}
	if base == "~" {
		return "~/" + rel
	}
	return strings.TrimRight(base, "/") + "/" + rel
}

func verifyLocalTargetPrecondition(root *os.Root, rel, baseSHA string, expectExists bool) error {
	relNative := filepath.FromSlash(rel)
	info, err := root.Lstat(relNative)
	if err != nil {
		if os.IsNotExist(err) {
			if expectExists {
				return fmt.Errorf("expected local file %q vanished before publication", rel)
			}
			return nil
		}
		return err
	}
	if !expectExists {
		return fmt.Errorf("local file %q was created concurrently before publication", rel)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("target %q is not a regular file", rel)
	}
	if baseSHA == "" {
		return fmt.Errorf("target %q already exists without baseline", rel)
	}
	f, err := root.Open(relNative)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != baseSHA {
		return fmt.Errorf("target %q digest %s != baseline %s", rel, got, baseSHA)
	}
	return nil
}

var errLocalPublishConflict = errors.New("local target precondition failed before publish")

func publishPulledFileInRoot(root *os.Root, stageFile, rel, expectedSHA string, mode os.FileMode, conflictCopy, noReplace bool, beforePublish func() error) error {
	relNative := filepath.FromSlash(rel)
	parentRel := filepath.Dir(relNative)
	if parentRel != "." && parentRel != "" {
		if err := root.MkdirAll(parentRel, 0o755); err != nil {
			return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot create local parent dir for %q", rel)).WithCause(err)
		}
	}

	src, err := os.Open(stageFile)
	if err != nil {
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot open staged pull file for %q", rel)).WithCause(err)
	}
	defer func() { _ = src.Close() }()

	if conflictCopy {
		base := fmt.Sprintf("%s.sw-conflict-%s", rel, expectedSHA[:8])
		for i := 0; i < 100; i++ {
			cand := base
			if i > 0 {
				cand = fmt.Sprintf("%s-%d", base, i)
			}
			candNative := filepath.FromSlash(cand)
			if existing, statErr := root.Lstat(candNative); statErr == nil && existing.Mode().IsRegular() {
				if ef, openErr := root.Open(candNative); openErr == nil {
					h := sha256.New()
					_, _ = io.Copy(h, ef)
					_ = ef.Close()
					if hex.EncodeToString(h.Sum(nil)) == expectedSHA {
						return nil
					}
				}
				continue
			}
			if _, seekErr := src.Seek(0, io.SeekStart); seekErr != nil {
				return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot rewind staged file for %q", rel)).WithCause(seekErr)
			}
			dst, openErr := root.OpenFile(candNative, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if openErr != nil {
				if os.IsExist(openErr) {
					continue
				}
				return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot create conflict copy %q", cand)).WithCause(openErr)
			}
			if _, copyErr := io.Copy(dst, src); copyErr != nil {
				_ = dst.Close()
				_ = root.Remove(candNative)
				return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot write conflict copy %q", cand)).WithCause(copyErr)
			}
			if err := dst.Sync(); err != nil {
				_ = dst.Close()
				_ = root.Remove(candNative)
				return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot sync conflict copy %q", cand)).WithCause(err)
			}
			if err := dst.Close(); err != nil {
				_ = root.Remove(candNative)
				return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot close conflict copy %q", cand)).WithCause(err)
			}
			return syncArtifactDirFn(root, parentRel)
		}
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("could not allocate conflict copy name for %q", rel))
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return clierror.New("SW_FS_SYNC_FAILED", "cannot generate staging nonce").WithCause(err)
	}
	tmpName := ".sw-pull-" + hex.EncodeToString(rnd[:]) + ".tmp"
	tmpRel := tmpName
	if parentRel != "." && parentRel != "" {
		tmpRel = filepath.Join(parentRel, tmpName)
	}
	dst, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot create staging file for %q", rel)).WithCause(err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpRel)
		}
	}()
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot write staged pull file for %q", rel)).WithCause(err)
	}
	if err := dst.Chmod(mode); err != nil {
		_ = dst.Close()
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot set mode on %q", rel)).WithCause(err)
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot sync %q", rel)).WithCause(err)
	}
	if err := dst.Close(); err != nil {
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot close %q", rel)).WithCause(err)
	}
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			var typed *clierror.Error
			if errors.As(err, &typed) {
				return err
			}
			return fmt.Errorf("%w: %w", errLocalPublishConflict, err)
		}
	}
	if noReplace {
		// Kernel-atomic no-replace inside *os.Root: fails with os.ErrExist if target appeared.
		if err := root.Link(tmpRel, relNative); err != nil {
			return err
		}
		_ = root.Remove(tmpRel)
		cleanup = false
		return syncArtifactDirFn(root, parentRel)
	}
	if err := root.Rename(tmpRel, relNative); err != nil {
		return clierror.New("SW_FS_SYNC_FAILED", fmt.Sprintf("cannot publish %q", rel)).WithCause(err)
	}
	cleanup = false
	return syncArtifactDirFn(root, parentRel)
}

func writeBidiSyncRecord(cmd *cobra.Command, options *globalOptions, rec bidiSyncRecord) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, rec)
	}
	if options.quiet || options.format == output.Quiet {
		return nil
	}
	out := cmd.OutOrStdout()
	if rec.PlanOnly {
		_, _ = fmt.Fprintf(out, "sync plan (%s): %d push, %d pull, %d unchanged, %d remote deletes, %d local deletes, %d conflict(s) for %s:%s\n",
			rec.Mode, rec.Pushed, rec.Pulled, rec.Unchanged, rec.DeletedRemote, rec.DeletedLocal, len(rec.Conflicts), rec.Machine, rec.Path)
		return nil
	}
	if !rec.Applied {
		_, _ = fmt.Fprintf(out, "%s sync halted with %d conflict(s) on %s:%s; 0 files modified\n",
			rec.Mode, len(rec.Conflicts), rec.Machine, rec.Path)
		return nil
	}
	_, _ = fmt.Fprintf(out, "%s sync: %d pushed, %d pulled, %d unchanged, %d remote deleted, %d local deleted (%d bytes sent, %d bytes pulled) with %s:%s in %d guest calls, %dms\n",
		rec.Mode, rec.Pushed, rec.Pulled, rec.Unchanged, rec.DeletedRemote, rec.DeletedLocal,
		rec.PayloadBytesSent, rec.PayloadBytesPull, rec.Machine, rec.Path, rec.GuestCalls, rec.ElapsedMS)
	return nil
}
