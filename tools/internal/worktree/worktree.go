// Package worktree makes, lists and removes the agent worktrees of the development loop
// (development-loop-plan.md, phase 4 item 1). Each agent works in a worktree of its own under
// <primary>/.claude/worktrees/<lane>-<name>, on the branch lane/<lane>/<name> made from the local
// main. Removing a worktree also removes what the pre-commit hook cached for it, and prune
// removes the cache entries whose owner is gone.
package worktree

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/tools/internal/lane"
)

// Lanes are the lanes of the plan's Orchestration section, from the ownership map, and the
// orchestrator.
var Lanes = append(slices.Clone(lane.Lanes), lane.Orchestrator)

// GiB is the unit of the disk floor.
const GiB = uint64(1) << 30

// DefaultMinFreeGiB is the free space a host must keep after a new worktree's target directory.
const DefaultMinFreeGiB = 150

// DefaultReserveGiB is the space set aside for a new worktree's own Cargo target directory.
const DefaultReserveGiB = 40

// LaneFile is the file in a worktree's own git directory that names its lane, which the
// pre-commit hook's lane check reads.
const LaneFile = lane.LaneFile

// AdoptedFile is the file in a worktree's own git directory that marks a branch the worktree
// adopted rather than made; remove keeps such a branch unless forced.
const AdoptedFile = "forge-adopted"

// worktreesDir is where agent worktrees live, relative to the primary checkout.
const worktreesDir = ".claude/worktrees"

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// Env is what the commands read from the host. Tests replace each part.
type Env struct {
	// Dir is where git runs: any worktree of the repository.
	Dir string
	// CacheRoot is the pre-commit hook's cache root; PushRoot is the pre-push hook's.
	CacheRoot, PushRoot string
	// FreeBytes answers the free space of the file system that holds path.
	FreeBytes func(path string) (uint64, error)
	// PushHookRunning answers whether a pre-push hook process is running on the host.
	PushHookRunning func(context.Context) bool
	// Sccache answers the version of the sccache on PATH, or "" when there is none; SccacheDir
	// is the shared compilation cache the worktrees' Cargo configuration names.
	Sccache    func(context.Context) string
	SccacheDir string
	// SccacheStart starts the sccache server with the worktrees' cache folder, or finds it
	// running, and answers why it cannot.
	SccacheStart func(ctx context.Context, dir string) error
	// SccacheState answers one line on the sccache server: whether it answers, its cache and
	// its hit rate.
	SccacheState func(ctx context.Context, dir string) string
	// CargoHome holds the user's Cargo configuration, config.toml, which make -C cli
	// sccache-setup writes the sccache settings into.
	CargoHome string
	// Go runs the go command with its arguments and answers its standard output, trimmed;
	// Docker runs docker so. Prune measures and cleans the Go build cache, and removes Docker's
	// orphan volumes, through them. Nil leaves that cache alone.
	Go, Docker func(ctx context.Context, args ...string) (string, error)
	// BunInstall runs an offline bun install in dir after Add creates a worktree containing
	// bun.lock. Nil uses hostBunInstall, which skips cleanly when bun is not on PATH.
	BunInstall func(ctx context.Context, dir string) error
	// Out receives each step as it is done.
	Out io.Writer
}

// HostEnv is the host's own environment, started from dir.
func HostEnv(dir string) Env {
	base := os.Getenv("XDG_CACHE_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".cache")
	}
	return Env{
		Dir:             dir,
		CacheRoot:       filepath.Join(base, "somewhere", "pre-commit"),
		PushRoot:        filepath.Join(base, "somewhere", "pre-push"),
		FreeBytes:       freeBytes,
		PushHookRunning: pushHookRunning,
		Sccache:         installedSccache,
		SccacheStart:    startSccache,
		SccacheDir:      filepath.Join(base, "somewhere", "sccache"),
		CargoHome:       CargoHome(),
		SccacheState:    sccacheServerState,
		Go:              hostCommand("go"),
		Docker:          hostCommand("docker"),
		BunInstall:      hostBunInstall,
	}
}

func (e Env) say(format string, args ...any) {
	if e.Out != nil {
		_, _ = fmt.Fprintf(e.Out, format+"\n", args...)
	}
}

// pushHookRunning answers true when pgrep finds a pre-push hook, or cannot tell.
func pushHookRunning(ctx context.Context) bool {
	res, err := runner.ExecRunner{}.Run(ctx, runner.Command{
		Name:          "pgrep",
		Args:          []string{"-f", "git-hooks/pre-push"},
		DiscardOutput: true,
	})
	return err == nil || res.ExitCode != 1
}

// HookKey is the key pre-commit.sh derives for a worktree from its absolute git dir:
// `git rev-parse --absolute-git-dir | cksum | cut -d' ' -f1`, a POSIX cksum of the path and
// its newline.
func HookKey(absoluteGitDir string) string {
	return strconv.FormatUint(uint64(cksum([]byte(absoluteGitDir+"\n"))), 10)
}

// cksum is the POSIX cksum CRC: polynomial 0x04C11DB7, most significant bit first, over the
// data and then its length in as few bytes as hold it, least significant first, inverted.
func cksum(data []byte) uint32 {
	var crc uint32
	step := func(b byte) {
		crc ^= uint32(b) << 24
		for range 8 {
			if crc&0x80000000 != 0 {
				crc = crc<<1 ^ 0x04C11DB7
			} else {
				crc <<= 1
			}
		}
	}
	for _, b := range data {
		step(b)
	}
	for n := len(data); n > 0; n >>= 8 {
		step(byte(n))
	}
	return ^crc
}

// repo is the repository the commands act on.
type repo struct {
	env Env
	// common is the absolute common git dir; primary is the primary checkout that holds it.
	common, primary string
}

func open(ctx context.Context, env Env) (repo, error) {
	common, err := git(ctx, env.Dir, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return repo{}, err
	}
	if filepath.Base(common) != ".git" {
		return repo{}, fmt.Errorf("the common git dir %s is not a checkout's .git", common)
	}
	return repo{env: env, common: common, primary: filepath.Dir(common)}, nil
}

func (r repo) root() string { return filepath.Join(r.primary, worktreesDir) }

// AddRequest names a new worktree.
type AddRequest struct {
	Lane, Name string
	// Adopt is an existing branch to check out instead of a new lane branch.
	Adopt string
	// Remote says the worktree builds in a remote sandbox, so the default local target reserve
	// is 0 GiB instead of DefaultReserveGiB. An explicit ReserveGiB still wins.
	Remote bool
	// MinFreeGiB is the floor of free space after the reserve, and ReserveGiB the space set
	// aside for the new target directory. Nil means the default.
	MinFreeGiB, ReserveGiB *uint64
}

// Added is a new worktree.
type Added struct {
	Path, Branch, Commit, Lane string
	Adopted                    bool
	Remote                     bool
	// Sccache says whether the worktrees' Cargo configuration uses sccache, and why.
	Sccache string
}

// Add makes a worktree for an agent from the local main, or for an existing branch.
func Add(ctx context.Context, env Env, req AddRequest) (Added, error) {
	if !slices.Contains(Lanes, req.Lane) {
		return Added{}, fmt.Errorf("lane %q is not one of %s", req.Lane, strings.Join(Lanes, ", "))
	}
	if !namePattern.MatchString(req.Name) {
		return Added{}, fmt.Errorf("name %q must match %s", req.Name, namePattern)
	}
	r, err := open(ctx, env)
	if err != nil {
		return Added{}, err
	}
	path := filepath.Join(r.root(), req.Lane+"-"+req.Name)
	if exists(path) {
		return Added{}, fmt.Errorf("%s already exists", path)
	}
	if err := r.checkDisk(path, req.MinFreeGiB, req.ReserveGiB, req.Remote); err != nil {
		return Added{}, err
	}
	branch, start := req.Adopt, req.Adopt
	args := []string{"worktree", "add", path, req.Adopt}
	if req.Adopt == "" {
		branch, start = "lane/"+req.Lane+"/"+req.Name, "main"
		args = []string{"worktree", "add", "-b", branch, path, "main"}
	}
	commit, err := git(ctx, r.primary, "rev-parse", "--verify", "--quiet", start+"^{commit}")
	if err != nil {
		return Added{}, fmt.Errorf("%s names no commit: %w", start, err)
	}
	if _, err := git(ctx, r.primary, args...); err != nil {
		return Added{}, err
	}
	gitDir, err := git(ctx, path, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return Added{}, err
	}
	if err := atomicfile.Write(filepath.Join(gitDir, LaneFile), []byte(req.Lane+"\n"), 0o600, 0o700); err != nil {
		return Added{}, err
	}
	if req.Adopt != "" {
		if err := atomicfile.Write(filepath.Join(gitDir, AdoptedFile), []byte(req.Adopt+"\n"), 0o600, 0o700); err != nil {
			return Added{}, err
		}
	}
	sccache, err := r.configureSccache(ctx)
	if err != nil {
		return Added{}, fmt.Errorf("the worktree %s is made; writing its Cargo configuration failed: %w", path, err)
	}
	r.populateBunModules(ctx, path)
	return Added{Path: path, Branch: branch, Commit: commit, Lane: req.Lane, Adopted: req.Adopt != "", Remote: req.Remote, Sccache: sccache}, nil
}

var errBunNotFound = errors.New("bun is not on PATH")

// hostBunInstall runs a best-effort offline bun install inside dir. It returns errBunNotFound
// when bun is absent from PATH so zero-Bun hosts skip cleanly.
func hostBunInstall(ctx context.Context, dir string) error {
	bunPath, err := exec.LookPath("bun")
	if err != nil {
		return errBunNotFound
	}
	res, err := runner.ExecRunner{}.Run(ctx, runner.Command{
		Name: bunPath,
		Args: []string{"install", "--frozen-lockfile", "--offline"},
		Dir:  dir,
	})
	if err != nil {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail == "" {
			detail = strings.TrimSpace(string(res.Stdout))
		}
		if detail != "" {
			return fmt.Errorf("bun install --frozen-lockfile --offline: %w: %s", err, detail)
		}
		return fmt.Errorf("bun install --frozen-lockfile --offline: %w", err)
	}
	return nil
}

// populateBunModules runs a fast best-effort offline bun install when the new worktree holds
// a bun.lock. Missing bun or an offline cache miss never fails worktree creation.
func (r repo) populateBunModules(ctx context.Context, path string) {
	if !exists(filepath.Join(path, "bun.lock")) {
		return
	}
	install := r.env.BunInstall
	if install == nil {
		install = hostBunInstall
	}
	if err := install(ctx, path); err != nil {
		if errors.Is(err, errBunNotFound) {
			r.env.say("bun: not on PATH; skipping offline bun install in %s", path)
			return
		}
		r.env.say("bun: offline bun install skipped in %s (%v); run `bun install --frozen-lockfile` when online", path, err)
		return
	}
	r.env.say("bun: populated node_modules offline in %s", path)
}

// checkDisk refuses when the free space, less the reserve, falls under the floor.
func (r repo) checkDisk(path string, minFreeGiB, reserveGiB *uint64, remote bool) error {
	floor, reserve := uint64(DefaultMinFreeGiB), uint64(DefaultReserveGiB)
	if remote {
		reserve = 0
	}
	if minFreeGiB != nil {
		floor = *minFreeGiB
	}
	if reserveGiB != nil {
		reserve = *reserveGiB
	}
	probe := filepath.Dir(path)
	for !exists(probe) && probe != filepath.Dir(probe) {
		probe = filepath.Dir(probe)
	}
	free, err := r.env.FreeBytes(probe)
	if err != nil {
		return fmt.Errorf("free space of %s: %w", probe, err)
	}
	if free < reserve*GiB || free-reserve*GiB < floor*GiB {
		return fmt.Errorf("%s has %d GiB free; after %d GiB for the new target directory (--reserve-gb) that is under the floor of %d GiB (--min-free-gb)",
			probe, free/GiB, reserve, floor)
	}
	return nil
}

// entry is one worktree as git lists it.
type entry struct {
	path, branch, head string
	locked, prunable   bool
}

func (r repo) entries(ctx context.Context) ([]entry, error) {
	text, err := git(ctx, r.primary, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, err
	}
	var out []entry
	for _, block := range strings.Split(text, "\n\n") {
		var e entry
		for _, line := range strings.Split(block, "\n") {
			key, value, _ := strings.Cut(line, " ")
			switch key {
			case "worktree":
				e.path = value
			case "HEAD":
				e.head = value
			case "branch":
				e.branch = strings.TrimPrefix(value, "refs/heads/")
			case "locked":
				e.locked = true
			case "prunable":
				e.prunable = true
			}
		}
		if e.path != "" {
			out = append(out, e)
		}
	}
	return out, nil
}

// adminDir is the git dir git keeps for the worktree at path, found from git's own records
// rather than from the worktree, which may be gone. It answers "" when there is none.
func (r repo) adminDir(path string) string {
	dirs, _ := os.ReadDir(filepath.Join(r.common, "worktrees"))
	for _, d := range dirs {
		dir := filepath.Join(r.common, "worktrees", d.Name())
		pointer, err := os.ReadFile(filepath.Join(dir, "gitdir")) // #nosec G304 -- git's own record of the worktree.
		if err == nil && filepath.Dir(strings.TrimSpace(string(pointer))) == path {
			return dir
		}
	}
	return ""
}

// Row is one worktree in the list.
type Row struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Branch  string `json:"branch"`
	Lane    string `json:"lane"`
	Ahead   int    `json:"ahead"`
	Behind  int    `json:"behind"`
	Dirty   bool   `json:"dirty"`
	Primary bool   `json:"primary"`
	Missing bool   `json:"missing,omitempty"`
	Bytes   int64  `json:"bytes"`
	// TargetBytes is the part of Bytes in the worktree's Cargo target directory.
	TargetBytes int64 `json:"target_bytes"`
	HookBytes   int64 `json:"hook_cache_bytes"`
}

// List describes each worktree, the primary checkout first.
func List(ctx context.Context, env Env) ([]Row, error) {
	r, err := open(ctx, env)
	if err != nil {
		return nil, err
	}
	entries, err := r.entries(ctx)
	if err != nil {
		return nil, err
	}
	var skip []string
	for _, e := range entries[1:] {
		skip = append(skip, e.path)
	}
	var rows []Row
	for i, e := range entries {
		row := Row{Name: filepath.Base(e.path), Path: e.path, Branch: e.branch, Primary: i == 0}
		if row.Primary {
			row.Name = "(primary)"
		}
		if !exists(e.path) {
			row.Missing = true
			rows = append(rows, row)
			continue
		}
		gitDir, err := git(ctx, e.path, "rev-parse", "--absolute-git-dir")
		if err != nil {
			return nil, err
		}
		if lane, err := os.ReadFile(filepath.Join(gitDir, LaneFile)); err == nil { // #nosec G304 -- the worktree's own git dir.
			row.Lane = strings.TrimSpace(string(lane))
		}
		counts, err := git(ctx, e.path, "rev-list", "--left-right", "--count", "main...HEAD")
		if err != nil {
			return nil, err
		}
		if fields := strings.Fields(counts); len(fields) == 2 {
			row.Behind, _ = strconv.Atoi(fields[0])
			row.Ahead, _ = strconv.Atoi(fields[1])
		}
		status, err := git(ctx, e.path, "status", "--porcelain")
		if err != nil {
			return nil, err
		}
		row.Dirty = status != ""
		target := filepath.Join(e.path, "target")
		row.TargetBytes = diskUsage(target, nil)
		row.Bytes = diskUsage(e.path, append(slices.Clone(skip), target)) + row.TargetBytes
		key := HookKey(gitDir)
		row.HookBytes = diskUsage(filepath.Join(env.CacheRoot, key), nil) + diskUsage(filepath.Join(env.CacheRoot, key+"-cargo-target"), nil)
		rows = append(rows, row)
	}
	return rows, nil
}

// diskUsage is the space the files under path take, skipping the folders in skip.
func diskUsage(path string, skip []string) int64 {
	var total int64
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		// An entry that cannot be read counts as nothing; the walk goes on.
		if err == nil && d.IsDir() && p != path && slices.Contains(skip, p) {
			return filepath.SkipDir
		}
		if err == nil {
			total += entrySize(d)
		}
		return nil
	})
	return total
}

// entrySize is the space one entry takes on disk, or its length where the platform does not say.
func entrySize(d fs.DirEntry) int64 {
	info, err := d.Info()
	if err != nil {
		return 0
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return info.Size()
}

func exists(path string) bool {
	_, err := os.Lstat(path) // #nosec G703 -- paths this package builds under the repository and the cache roots.
	return err == nil
}

// localEnvVars are the variables that point git at a repository, as `git rev-parse
// --local-env-vars` lists them. A hook runs with GIT_DIR set; git here must find the
// repository from its working directory instead.
var localEnvVars = []string{
	"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
	"GIT_OBJECT_DIRECTORY", "GIT_DIR", "GIT_WORK_TREE", "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE",
	"GIT_INDEX_FILE", "GIT_NO_REPLACE_OBJECTS", "GIT_REPLACE_REF_BASE", "GIT_PREFIX",
	"GIT_SHALLOW_FILE", "GIT_COMMON_DIR",
}

// git runs git in dir and answers its standard output, trimmed.
func git(ctx context.Context, dir string, args ...string) (string, error) {
	unset := slices.Clone(localEnvVars)
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "GIT_CONFIG_KEY_") || strings.HasPrefix(name, "GIT_CONFIG_VALUE_") {
			unset = append(unset, name)
		}
	}
	res, err := runner.ExecRunner{}.Run(ctx, runner.Command{
		Name:     "git",
		Args:     args,
		Dir:      dir,
		UnsetEnv: unset,
	})
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(res.Stderr)))
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}
