package landqueue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// The prebuilt daemon harness (development-loop-plan.md, "Phase 4", item 7; gates.md, "The
// harness cache"). The gates of make swd-rust run against four binaries: forged
// with the gates profile, or with the shipped dist profile when FORGE_HARNESS_PROFILE=dist,
// forged-harness, the Docker kind's bundle and forge-broker. The binary key names everything
// they are built from, the profile among them, and the cache keeps the binaries under it, so a
// checkout whose binary key is in the cache runs the gates without building the daemon. The
// tests key names forged's harness tests and the binary key; a pass of them is recorded in the
// binary key's folder, under tests/, so a checkout whose tests key is recorded skips them.
// After a land, the queue builds the new main's binary key off its lock and runs the tests its
// tests key lacks; forged-rust builds a key the cache lacks and stores it.

// HarnessKeep is how many binary keys the cache keeps: the ones used last. A key's tests
// records go with its folder.
const HarnessKeep = 5

// manifestFile marks a whole key folder. It is written last, so a folder without it is a build
// that did not finish, which no reader uses.
const manifestFile = "key.json"

// passesFolder is the folder in a binary key's folder that holds a record for each tests key
// whose tests passed with the key's binaries.
const passesFolder = "tests"

var keyName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// HarnessCache is the folder of prebuilt harness binaries, one folder for each key.
type HarnessCache struct {
	Root string
	Keep int
	Out  io.Writer

	now func() time.Time
}

// harnessManifest is key.json: what the key stands for and what was stored under it.
type harnessManifest struct {
	Key     string            `json:"key"`
	BuiltAt time.Time         `json:"built_at"`
	From    string            `json:"from"`
	Profile string            `json:"profile"`
	Spec    *harnessSpec      `json:"spec,omitempty"`
	Inputs  string            `json:"inputs"`
	Files   map[string]string `json:"files"`
}

// DefaultHarnessCache is the cache under SOMEWHERE_HARNESS_CACHE, else
// $XDG_CACHE_HOME/somewhere/harness, else ~/.cache/somewhere/harness.
func DefaultHarnessCache(out io.Writer) (*HarnessCache, error) {
	root := os.Getenv("SOMEWHERE_HARNESS_CACHE")
	if root == "" {
		base := os.Getenv("XDG_CACHE_HOME")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			base = filepath.Join(home, ".cache")
		}
		root = filepath.Join(base, "somewhere", "harness")
	}
	return &HarnessCache{Root: root, Keep: HarnessKeep, Out: out, now: time.Now}, nil
}

func (c *HarnessCache) say(format string, args ...any) {
	_, _ = fmt.Fprintf(c.Out, "harness: "+format+"\n", args...)
}

// Dir is the key's folder.
func (c *HarnessCache) Dir(key string) string { return filepath.Join(c.Root, key) }

func (c *HarnessCache) lockPath(name string) string {
	return filepath.Join(c.Root, "locks", name+".lock")
}

// complete says whether the key's folder holds a finished build.
func (c *HarnessCache) complete(key string) bool {
	_, err := os.Stat(filepath.Join(c.Dir(key), manifestFile))
	return err == nil
}

// verify checks a finished key's folder against its key.json: every binary the gates run is
// there, executable, with the SHA-256 recorded when it was stored. An entry that fails is
// treated as missing and built again.
func (c *HarnessCache) verify(key string) error {
	dir := c.Dir(key)
	data, err := os.ReadFile(filepath.Join(dir, manifestFile)) // #nosec G304 -- the cache's own file.
	if err != nil {
		return err
	}
	var m harnessManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("key.json: %w", err)
	}
	if m.Key != key {
		return fmt.Errorf("key.json names key %.12s", m.Key)
	}
	if m.Profile != DevProfile && m.Profile != GatesProfile && m.Profile != DistProfile {
		return fmt.Errorf("key.json names the profile %q, not %s, %s or %s", m.Profile, DevProfile, GatesProfile, DistProfile)
	}
	spec := defaultHarnessSpec()
	if m.Spec != nil {
		spec = m.Spec.normalized()
	}
	for _, bin := range spec.binaries(m.Profile) {
		want, ok := m.Files[bin.Dest]
		if !ok {
			return fmt.Errorf("key.json records no %s", bin.Dest)
		}
		path := filepath.Join(dir, bin.Dest)
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if info.Mode()&0o111 == 0 {
			return fmt.Errorf("%s is not executable", bin.Dest)
		}
		got, err := fileSHA256(path)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("%s's SHA-256 is %.12s, not the %.12s key.json records", bin.Dest, got, want)
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- a binary of the cache.
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// use takes a shared lock on the key and answers its folder when it holds a verified build;
// the caller runs the gates and then calls release. The prune skips a key in use. ok is false,
// with no lock held, when the cache lacks the key or its entry fails verify.
func (c *HarnessCache) use(ctx context.Context, key string) (dir string, release func(), ok bool, err error) {
	l, _, err := takeLockMode(ctx, c.lockPath(key), syscall.LOCK_SH, func() {
		c.say("waiting for the build of key %.12s that is running", key)
	})
	if err != nil {
		return "", nil, false, err
	}
	if !c.complete(key) {
		return "", nil, false, l.release()
	}
	if verr := c.verify(key); verr != nil {
		c.say("key %.12s fails its check, so it is built again: %v", key, verr)
		return "", nil, false, l.release()
	}
	c.touch(key)
	return c.Dir(key), func() { _ = l.release() }, true, nil
}

// touch marks the key as used now, which keeps it from the prune.
func (c *HarnessCache) touch(key string) {
	at := c.now()
	_ = os.Chtimes(filepath.Join(c.Dir(key), manifestFile), at, at)
}

// HarnessBuild builds a key's binaries into dir and answers what key.json records.
type HarnessBuild func(ctx context.Context, dir string) (from string, files map[string]string, err error)

// Ensure answers the key's folder, built by build when the cache lacks it. It holds the key's
// lock while it looks and builds, so a second caller for the same key waits, then finds the
// folder and builds nothing. waiting runs once when another holds the lock. A build that fails
// leaves no folder for the key.
func (c *HarnessCache) Ensure(ctx context.Context, key HarnessKey, build HarnessBuild, waiting func()) (dir string, built bool, err error) {
	l, _, err := takeLock(ctx, c.lockPath(key.Hex), waiting)
	if err != nil {
		return "", false, err
	}
	defer func() { err = errors.Join(err, l.release()) }()
	dir = c.Dir(key.Hex)
	if c.complete(key.Hex) {
		verr := c.verify(key.Hex)
		if verr == nil {
			c.touch(key.Hex)
			return dir, false, nil
		}
		c.say("key %s fails its check: building it again: %v", key.Short(), verr)
	}
	// A folder without key.json is a build that was killed, and one that fails verify is
	// damaged: start again.
	if err := os.RemoveAll(dir); err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- executables every checkout of the user runs.
		return "", false, err
	}
	from, files, err := build(ctx, dir)
	if err != nil {
		return "", false, errors.Join(err, os.RemoveAll(dir))
	}
	var spec *harnessSpec
	if norm := key.spec.normalized(); !norm.isDefault() {
		spec = &norm
	}
	m := harnessManifest{Key: key.Hex, BuiltAt: c.now().UTC(), From: from, Profile: key.Profile, Spec: spec, Inputs: key.Text, Files: files}
	data, err := json.MarshalIndent(m, "", "  ")
	if err == nil {
		err = atomicfile.Write(filepath.Join(dir, manifestFile), append(data, '\n'), 0o644, 0o755)
	}
	if err != nil {
		return "", false, errors.Join(err, os.RemoveAll(dir))
	}
	c.touch(key.Hex)
	if perr := c.prune(); perr != nil {
		c.say("prune the cache: %v", perr)
	}
	return dir, true, nil
}

// prune keeps the Keep keys used last and removes the others, and the folders of builds that
// were killed. It skips a key whose lock another holds: a build of it, or a forged-rust that
// runs the gates against it, is running.
func (c *HarnessCache) prune() error {
	entries, err := os.ReadDir(c.Root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	type used struct {
		key string
		at  time.Time
	}
	var keys []used
	var errs []error
	for _, e := range entries {
		if !e.IsDir() || !keyName.MatchString(e.Name()) {
			continue
		}
		info, err := os.Stat(filepath.Join(c.Root, e.Name(), manifestFile))
		if err != nil {
			errs = append(errs, c.remove(e.Name(), "a build that did not finish"))
			continue
		}
		keys = append(keys, used{e.Name(), info.ModTime()})
	}
	slices.SortFunc(keys, func(a, b used) int {
		if c := b.at.Compare(a.at); c != 0 {
			return c
		}
		return compareStrings(a.key, b.key)
	})
	for i, k := range keys {
		if i >= c.Keep {
			errs = append(errs, c.remove(k.key, fmt.Sprintf("older than the %d keys used last", c.Keep)))
		}
	}
	return errors.Join(errs...)
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// remove removes a key's folder when no one holds its lock.
func (c *HarnessCache) remove(key, why string) error {
	l, ok, err := tryLock(c.lockPath(key))
	if err != nil || !ok {
		return err
	}
	err = os.RemoveAll(c.Dir(key))
	if err == nil {
		c.say("removed key %.12s: %s", key, why)
	}
	return errors.Join(err, l.release())
}

// lookup answers the key's folder when the cache holds a verified build of it.
func (c *HarnessCache) lookup(key string) (string, bool) {
	if !c.complete(key) || c.verify(key) != nil {
		return "", false
	}
	c.touch(key)
	return c.Dir(key), true
}

// testsPass is a tests key's record: forged's harness tests passed with the binary key's
// binaries. Its presence is the pass.
type testsPass struct {
	Tests    string    `json:"tests"`
	Binary   string    `json:"binary"`
	PassedAt time.Time `json:"passed_at"`
	From     string    `json:"from"`
	Inputs   string    `json:"inputs"`
}

func (c *HarnessCache) passPath(keys HarnessKeys) string {
	return filepath.Join(c.Dir(keys.Binary.Hex), passesFolder, keys.Tests.Hex+".json")
}

// passed says whether the binary key's folder records a pass of the tests key. The caller
// holds the binary key.
func (c *HarnessCache) passed(keys HarnessKeys) bool {
	data, err := os.ReadFile(c.passPath(keys)) // #nosec G304 -- the cache's own file.
	if err != nil {
		return false
	}
	var p testsPass
	return json.Unmarshal(data, &p) == nil && p.Tests == keys.Tests.Hex && p.Binary == keys.Binary.Hex
}

// recordPass records that forged's harness tests of the tests key passed with the binary key's
// binaries. The caller holds the binary key.
func (c *HarnessCache) recordPass(keys HarnessKeys, from string) error {
	data, err := json.MarshalIndent(testsPass{
		Tests: keys.Tests.Hex, Binary: keys.Binary.Hex, PassedAt: c.now().UTC(), From: from, Inputs: keys.Tests.Text,
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(c.passPath(keys), append(data, '\n'), 0o644, 0o755); err != nil {
		return err
	}
	c.say("tests key %s passed with binary key %s: recorded", keys.Tests.Short(), keys.Binary.Short())
	return nil
}
