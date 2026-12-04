package worktree

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// SccacheConfig is the Cargo configuration forge-worktree add wrote once for every agent
// worktree before 17 November 2026, relative to the primary checkout. Cargo reads
// .cargo/config.toml in each parent of the folder it runs in, so it applied under
// .claude/worktrees only. make sccache-setup now writes the same settings into the
// user's Cargo configuration, for every build; add no longer writes this file, and prune and
// the setup remove it once the user's configuration makes it redundant.
const SccacheConfig = worktreesDir + "/.cargo/config.toml"

// SccacheCacheSize is the most the shared compilation cache holds. 40G since sccache serves
// every build of the user: the dev, gates, dist and release profiles' registry crates and the
// C objects of each, where the worktrees alone filled 8.8 GiB of 20G (docs/contributing/README.md,
// "sccache").
const SccacheCacheSize = "40G"

// SccacheInstall is how to install the pinned sccache without sudo; docs/contributing/README.md
// gives the prebuilt release as the faster way.
const SccacheInstall = "cargo install --locked sccache --version %s"

var (
	sccachePin     = regexp.MustCompile(`(?m)^SCCACHE_VERSION \?= *(\S+)\s*$`)
	sccacheVersion = regexp.MustCompile(`sccache (\d+(?:\.\d+)*)`)
)

// installedSccache answers the version of the sccache on PATH, or "" when there is none.
func installedSccache(ctx context.Context) string {
	res, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: "sccache", Args: []string{"--version"}})
	if err != nil {
		return ""
	}
	if m := sccacheVersion.FindSubmatch(res.Stdout); m != nil {
		return string(m[1])
	}
	return ""
}

// atLeast answers whether the dotted version have is at or after want.
func atLeast(have, want string) bool {
	h, w := strings.Split(have, "."), strings.Split(want, ".")
	for i := range max(len(h), len(w)) {
		var a, b int
		if i < len(h) {
			a, _ = strconv.Atoi(h[i])
		}
		if i < len(w) {
			b, _ = strconv.Atoi(w[i])
		}
		if a != b {
			return a > b
		}
	}
	return true
}

// sccacheEnv is the environment the worktrees' sccache runs with, as the configuration's [env]
// table gives it to every rustc Cargo starts.
func sccacheEnv(dir string) map[string]string {
	return map[string]string{"SCCACHE_DIR": dir, "SCCACHE_CACHE_SIZE": SccacheCacheSize, "SCCACHE_IGNORE_SERVER_IO_ERROR": "1"}
}

// startSccache starts the sccache server with the worktrees' environment, or finds one already
// running; it answers why neither works.
func startSccache(ctx context.Context, dir string) error {
	start, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: "sccache", Args: []string{"--start-server"}, Env: sccacheEnv(dir)})
	if err == nil {
		return nil
	}
	// A server that already runs refuses a second start; asking it for its statistics shows it
	// answers.
	if _, statsErr := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: "sccache", Args: []string{"--show-stats"}, Env: sccacheEnv(dir)}); statsErr == nil {
		return nil
	}
	return fmt.Errorf("sccache --start-server: %w: %s", err, strings.TrimSpace(string(start.Stderr)))
}

// sccacheServerState asks the sccache server for its statistics, with the cache settings
// the user's Cargo configuration gives every build, and answers one line: its cache, its
// limit, and the Rust compilations it served since it started. sccache-setup-check prints it,
// because SCCACHE_IGNORE_SERVER_IO_ERROR makes a dead server or a full disk show only as
// slower builds. It may start a server, as the next build would.
func sccacheServerState(ctx context.Context, dir string) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: "sccache", Args: []string{"--show-stats", "--stats-format", "json"}, Env: sccacheEnv(dir)})
	if err != nil {
		return fmt.Sprintf("sccache: the server does not answer (%v): builds run rustc themselves, slower; sccache --stop-server, when no build runs, lets the next build start it again", err)
	}
	var st struct {
		Stats struct {
			Hits struct {
				Counts map[string]int `json:"counts"`
			} `json:"cache_hits"`
			Misses struct {
				Counts map[string]int `json:"counts"`
			} `json:"cache_misses"`
		} `json:"stats"`
		Location string `json:"cache_location"`
		Size     int64  `json:"cache_size"`
		Max      int64  `json:"max_cache_size"`
	}
	if err := json.Unmarshal(res.Stdout, &st); err != nil {
		return "sccache: the server answers, with statistics this check cannot read: " + err.Error()
	}
	hits, misses := st.Stats.Hits.Counts["Rust"], st.Stats.Misses.Counts["Rust"]
	rate := "no Rust compilation yet"
	if hits+misses > 0 {
		rate = fmt.Sprintf("%d of %d Rust compilations served (%.0f%%)", hits, hits+misses, 100*float64(hits)/float64(hits+misses))
	}
	return fmt.Sprintf("sccache: the server answers: %s, %.1f of %.0f GiB used, %s since it started", strings.TrimSpace(st.Location), float64(st.Size)/(1<<30), float64(st.Max)/(1<<30), rate)
}

// SccacheServerState is sccacheServerState for the host's cache.
func SccacheServerState(ctx context.Context, env Env) string {
	if env.SccacheState == nil {
		return ""
	}
	return env.SccacheState(ctx, env.SccacheDir)
}

// sccachePinned is the SCCACHE_VERSION the primary checkout's cli/Makefile pins, or "".
func (r repo) sccachePinned() (string, error) {
	makefile, err := os.ReadFile(filepath.Join(r.primary, "cli", "Makefile")) // #nosec G304 -- the primary checkout's Makefile.
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if m := sccachePin.FindSubmatch(makefile); m != nil {
		return string(m[1]), nil
	}
	return "", nil
}

// sccacheOnPath answers "" when an sccache of at least pin is on PATH, else why not.
func (r repo) sccacheOnPath(ctx context.Context, pin string) (string, string) {
	have := ""
	if r.env.Sccache != nil {
		have = r.env.Sccache(ctx)
	}
	switch {
	case have == "":
		return have, "no sccache is on PATH"
	case pin != "" && !atLeast(have, pin):
		return have, fmt.Sprintf("the sccache on PATH is %s, older than the pinned %s", have, pin)
	}
	return have, ""
}

// configureSccache answers one line for add on the sccache a new worktree builds with. It
// writes nothing: the user's Cargo configuration, which make sccache-setup writes, is
// the one place that makes sccache the wrapper. Incremental compilation stays on and no base
// directories are set: sccache hits for registry crates and never for workspace crates, which
// incremental builds serve.
func (r repo) configureSccache(ctx context.Context) (string, error) {
	pin, err := r.sccachePinned()
	if err != nil {
		return "", err
	}
	if path, wrapper, set := userKache(r.env.CargoHome); set {
		res, runErr := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: wrapper, Args: []string{"--version"}})
		if runErr != nil {
			return fmt.Sprintf("kache: WARNING: %s makes %s the rustc wrapper, but it does not run (%v), so every Cargo build fails; reinstall kache or unset [build] rustc-wrapper", path, wrapper, runErr), nil
		}
		ver := strings.TrimSpace(string(res.Stdout))
		if ver == "" {
			ver = "kache"
		}
		return fmt.Sprintf("kache: %s makes %s the rustc wrapper of every Cargo build of this user", path, ver), nil
	}
	if path, set := userSccache(r.env.CargoHome); set {
		have, why := r.sccacheOnPath(ctx, pin)
		if why != "" {
			return fmt.Sprintf("sccache: WARNING: %s makes sccache the rustc wrapper, but %s, so every Cargo build fails; install it with `"+SccacheInstall+"`, or run make sccache-unset", path, why, pin), nil
		}
		return fmt.Sprintf("sccache: %s makes sccache %s the rustc wrapper of every Cargo build of this user", path, have), nil
	}
	legacy := filepath.Join(r.primary, SccacheConfig)
	if data, err := os.ReadFile(legacy); err == nil && bytes.Contains(data, []byte(`rustc-wrapper = "sccache"`)) { // #nosec G304 -- the worktrees' own Cargo configuration.
		if _, why := r.sccacheOnPath(ctx, pin); why != "" {
			return fmt.Sprintf("sccache: WARNING: %s makes sccache the rustc wrapper, but %s, so Cargo fails in every agent worktree; install it with `"+SccacheInstall+"`, or run make worktree-prune to remove the configuration", legacy, why, pin), nil
		}
		return "sccache: " + legacy + " makes sccache the rustc wrapper of every agent worktree; make sccache-setup replaces it with the user's configuration, for every build", nil
	}
	return "sccache: not set up for this user: make sccache-setup makes it the rustc wrapper of every Cargo build; the worktree builds without it", nil
}

// sccacheBroken answers the worktrees' old configuration, when prune should remove it, and
// why: it names sccache as the wrapper but no usable sccache is on PATH, or the user's Cargo
// configuration makes it redundant and it holds only what add wrote. Else "", "".
func (r repo) sccacheBroken(ctx context.Context) (string, string, error) {
	path := filepath.Join(r.primary, SccacheConfig)
	data, err := os.ReadFile(path) // #nosec G304 -- the worktrees' own Cargo configuration.
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", nil
	}
	if err != nil || !bytes.Contains(data, []byte(`rustc-wrapper = "sccache"`)) {
		return "", "", err
	}
	pin, err := r.sccachePinned()
	if err != nil {
		return "", "", err
	}
	if _, why := r.sccacheOnPath(ctx, pin); why != "" {
		return path, "it makes sccache the rustc wrapper, but " + why + ", so Cargo fails in every agent worktree", nil
	}
	if user, set := userSccache(r.env.CargoHome); set && r.legacySccacheConfigIsOurs() {
		return path, user + " makes sccache the wrapper of every build, so it is redundant", nil
	}
	if user, _, set := userKache(r.env.CargoHome); set && r.legacySccacheConfigIsOurs() {
		return path, user + " makes kache the wrapper of every build, so it is redundant", nil
	}
	return "", "", nil
}

// SccacheWarning is a line for list for each Cargo configuration that names an sccache that
// is not usable, the user's and the worktrees' old one, so Cargo fails; else "".
func SccacheWarning(ctx context.Context, env Env) (string, error) {
	r, err := open(ctx, env)
	if err != nil {
		return "", err
	}
	var lines []string
	if _, set := userSccache(env.CargoHome); set {
		line, usable, err := SccacheStatus(ctx, env, env.CargoHome)
		if err != nil {
			return "", err
		}
		if !usable {
			lines = append(lines, line)
		}
	}
	path, why, err := r.sccacheBroken(ctx)
	if err != nil {
		return "", err
	}
	if path != "" && strings.HasPrefix(why, "it makes sccache") {
		lines = append(lines, fmt.Sprintf("WARNING: %s: %s; make worktree-prune removes it", path, why))
	}
	return strings.Join(lines, "\n"), nil
}

// removeSccacheConfig deletes the worktrees' Cargo configuration and its folder when empty.
func (r repo) removeSccacheConfig() error {
	path := filepath.Join(r.primary, SccacheConfig)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_ = os.Remove(filepath.Dir(path)) // only when empty
	return nil
}
