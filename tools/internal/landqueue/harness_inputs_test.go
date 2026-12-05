package landqueue

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/tools/internal/checktier"
)

// keyOf is the binary key of the checkout at root, or of rev.
func keyOf(t *testing.T, tc *fakeToolchain, root, rev string) HarnessKey {
	t.Helper()
	return keysOf(t, tc, root, rev).Binary
}

// keysOf is both keys of the checkout at root, or of rev.
func keysOf(t *testing.T, tc *fakeToolchain, root, rev string) HarnessKeys {
	t.Helper()
	k, _, err := harnessKey(t.Context(), toolchain{run: tc}, root, rev)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// binaryKeyOf is the working tree's binary key with the binary closure and the tree it was
// computed from.
func binaryKeyOf(ctx context.Context, tc *fakeToolchain, root string) (HarnessKey, []checktier.Crate, string, error) {
	k, closure, err := harnessKey(ctx, toolchain{run: tc}, root, "")
	return k.Binary, closure, k.tree, err
}

// A same-size edit made in the second the index was last written reads as unchanged to git
// unless the entry is checked as "racily clean", which compares the entry with the index file's
// own time. The key's temporary index keeps that time, so the edit changes the key. The test
// makes the race certain: git compares only mtime seconds and size (core.checkStat=minimal),
// and the edited file and the index share the second the entry records.
func TestASameSizeEditInTheSecondOfTheIndexChangesTheKey(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	f.git(root, "config", "core.checkStat", "minimal")
	f.git(root, "config", "core.trustctime", "false")
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
	base := keyOf(t, tc, root, "")
	file := filepath.Join(root, "core/kernel/src/lib.rs")
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	edited := []byte(strings.ToUpper(string(old)))
	if len(edited) != len(old) || string(edited) == string(old) {
		t.Fatal("the edit must keep the size and change the content")
	}
	if err := os.WriteFile(file, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	same := info.ModTime()
	index := filepath.Join(root, ".git", "index")
	for _, p := range []string{file, index} {
		if err := os.Chtimes(p, same, same); err != nil {
			t.Fatal(err)
		}
	}
	if got := keyOf(t, tc, root, ""); got.Hex == base.Hex {
		t.Fatal("a same-size edit in the index's second kept the key: the temporary index lost the index's time")
	}
}

// The stamp's variables never reach a cached build from the shell: every build unsets them and
// the stamped one sets them from the key, so they are not part of the key. The optimised
// forged is stamped with either profile: the stamp is the key, which names the profile.
func TestTheStampsVariablesAreUnsetForEveryBuild(t *testing.T) {
	for _, profile := range []string{GatesProfile, DistProfile} {
		t.Run(profile, func(t *testing.T) {
			t.Setenv(HarnessProfileEnv, profile)
			_, root := harnessRepo(t)
			tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
			base := keyOf(t, tc, root, "")
			t.Setenv("SOMEWHERE_VERSION", "dev-from-the-shell")
			t.Setenv("SOMEWHERE_BUILD_DATE", "2026-11-17")
			key, closure, tree, err := binaryKeyOf(t.Context(), tc, root)
			if err != nil || key.Hex != base.Hex || key.Profile != profile {
				t.Fatalf("the stamp's variables changed the key, or the profile is not %s: %v", profile, err)
			}
			target := t.TempDir()
			plantBinaries(t, target, root)
			b := harnessBuilder{run: tc, root: root, target: target, key: key, tree: tree, closure: closure, out: &syncBuffer{}}
			if err := b.compile(t.Context()); err != nil {
				t.Fatal(err)
			}
			stampedBuilds := 0
			for _, c := range tc.builds {
				stamped := strings.Contains(strings.Join(c.Args, " "), "--profile "+profile)
				if stamped {
					stampedBuilds++
				}
				for _, v := range stampVars {
					_, set := c.Env[v]
					unset := slices.Contains(c.UnsetEnv, v)
					buildDate := strings.HasSuffix(v, "_BUILD_DATE")
					want := !stamped || buildDate
					if unset != want || (stamped && !buildDate && !set) {
						t.Errorf("cargo %v: %s set %t unset %t", c.Args, v, set, unset)
					}
				}
			}
			if stampedBuilds != 1 {
				t.Errorf("%d builds with the %s profile, want the stamped forged alone: %v", stampedBuilds, profile, tc.builds)
			}
		})
	}
}

func TestTheKeyReadsTheCBuildAndTheCompiler(t *testing.T) {
	_, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
	base := keyOf(t, tc, root, "")
	tc.cc = "cc 15"
	if keyOf(t, tc, root, "").Hex == base.Hex {
		t.Error("another C compiler kept the key")
	}
	tc.cc = "cc 14"
	for _, kv := range [][2]string{{"CFLAGS", "-O0"}, {"CC_x86_64_unknown_linux_gnu", "/usr/bin/fakecc"}, {"RUSTFLAGS", "-Cdebuginfo=0"}, {"CARGO_PROFILE_DEV_DEBUG", "0"}, {"AWS_LC_SYS_NO_ASM", "1"}} {
		t.Setenv(kv[0], kv[1])
		if keyOf(t, tc, root, "").Hex == base.Hex {
			t.Errorf("%s kept the key", kv[0])
		}
		if err := os.Unsetenv(kv[0]); err != nil {
			t.Fatal(err)
		}
	}
	for _, kv := range [][2]string{{"RUSTC_WRAPPER", "sccache"}, {"RUSTC_WRAPPER", "kache"}, {"CARGO_BUILD_JOBS", "4"}, {"CARGO_TARGET_DIR", "/elsewhere"}} {
		t.Setenv(kv[0], kv[1])
		if keyOf(t, tc, root, "").Hex != base.Hex {
			t.Errorf("%s changed the key", kv[0])
		}
		if err := os.Unsetenv(kv[0]); err != nil {
			t.Fatal(err)
		}
	}
}

// Cargo configuration found from the checkout upward and in CARGO_HOME is part of the key,
// apart from the settings that do not change what a build makes, such as the rustc wrapper
// agent worktrees set; a build target refuses the cache.
func TestTheKeyReadsCargoConfigurationButNotTheWrapper(t *testing.T) {
	t.Setenv("CARGO_HOME", t.TempDir())
	_, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
	base := keyOf(t, tc, root, "")
	parent := filepath.Join(filepath.Dir(root), ".cargo")
	if err := os.MkdirAll(parent, 0o750); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(parent, "config.toml")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("[build]\nrustc-wrapper = \"sccache\"\njobs = 4\n\n[alias]\nb = \"build\"\n\n[env] # forge sccache-setup\nSCCACHE_DIR = \"/c\"\nSCCACHE_CACHE_SIZE = \"40G\" # forge sccache-setup\nSCCACHE_IGNORE_SERVER_IO_ERROR = \"1\"\n\n[build] # forge sccache-setup\nrustc-wrapper = \"sccache\" # forge sccache-setup\n")
	if keyOf(t, tc, root, "").Hex != base.Hex {
		t.Error("a rustc wrapper, its sccache settings, a job count and an alias changed the key")
	}
	write("[build]\nrustc-wrapper = \"kache\"\njobs = 4\n\n[env]\nKACHE_DIR = \"/c\"\n")
	if keyOf(t, tc, root, "").Hex != base.Hex {
		t.Error("kache rustc-wrapper and KACHE_ settings changed the key")
	}
	// The same setting in two files, as an agent worktree reads the committed configuration
	// in its own checkout and in the primary checkout above it, is keyed once: a worktree has
	// the key of the merge queue's own checkout.
	flags := "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"link-arg=-fuse-ld=mold\"]\n"
	write(flags)
	once := keyOf(t, tc, root, "")
	if err := os.MkdirAll(filepath.Join(root, ".cargo"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".cargo", "config.toml"), []byte(flags), 0o600); err != nil {
		t.Fatal(err)
	}
	if twice := keyOf(t, tc, root, ""); twice.Hex != once.Hex || once.Hex == base.Hex {
		t.Error("the same rustflags read from two files are not keyed once")
	}
	if err := os.Remove(filepath.Join(root, ".cargo", "config.toml")); err != nil {
		t.Fatal(err)
	}
	write("[build]\nrustc-wrapper = \"sccache\"\nrustflags = [\"-Ctarget-cpu=native\"]\n")
	if keyOf(t, tc, root, "").Hex == base.Hex {
		t.Error("[build] rustflags in a parent folder's configuration kept the key")
	}
	write("[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"link-arg=-fuse-ld=mold\"]\n")
	if keyOf(t, tc, root, "").Hex == base.Hex {
		t.Error("[target] rustflags that change the linker kept the key")
	}
	write("[profile.dev]\ndebug = 0\n")
	if keyOf(t, tc, root, "").Hex == base.Hex {
		t.Error("a [profile] setting kept the key")
	}
	write("[build]\ntarget = \"x86_64-unknown-linux-musl\"\n")
	if _, _, err := harnessKey(t.Context(), toolchain{run: tc}, root, ""); !errors.Is(err, errCrossBuild) {
		t.Errorf("a build target: %v", err)
	}
	write("")
	t.Setenv("CARGO_BUILD_TARGET", "x86_64-unknown-linux-musl")
	if _, _, err := harnessKey(t.Context(), toolchain{run: tc}, root, ""); !errors.Is(err, errCrossBuild) {
		t.Errorf("CARGO_BUILD_TARGET: %v", err)
	}
}

// plantBinaries puts the binaries a build of either profile makes, and their dependency
// files, in target.
func plantBinaries(t *testing.T, target, src string) {
	t.Helper()
	for _, bin := range append(harnessBinaries(GatesProfile), harnessBinaries(DistProfile)[0]) {
		built := filepath.Join(target, profileDir(bin.Profile), bin.Bin)
		if err := os.MkdirAll(filepath.Dir(built), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(built, []byte(bin.Bin), 0o700); err != nil { // #nosec G306 -- a planted binary.
			t.Fatal(err)
		}
		d := built + ": " + filepath.Join(src, "core/kernel/src/lib.rs") + "\n"
		if err := os.WriteFile(built+".d", []byte(d), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestABuildWhoseForgedReportsAnotherStampIsNotStored(t *testing.T) {
	t.Parallel()
	_, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14", wrongStamp: "dev"}
	key, closure, tree, err := binaryKeyOf(t.Context(), tc, root)
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	plantBinaries(t, target, root)
	b := harnessBuilder{run: tc, root: root, target: target, key: key, tree: tree, closure: closure, out: &syncBuffer{}}
	if err := b.compile(t.Context()); err == nil || !strings.Contains(err.Error(), "not the stamp") {
		t.Fatalf("compile: %v", err)
	}
}

// The real stamp script, which make build-all passes to the forged that is installed,
// still prints dev-<UTC commit time>-<short commit>.
func TestTheBuildStampScriptPrintsACommitStamp(t *testing.T) {
	t.Parallel()
	script, err := filepath.Abs("../../scripts/build-version.sh")
	if err != nil {
		t.Fatal(err)
	}
	res, err := runner.ExecRunner{}.Run(t.Context(), runner.Command{Name: script, Dir: "."})
	if err != nil {
		t.Fatalf("%s: %v\n%s", script, err, res.Stderr)
	}
	if got := strings.TrimSpace(string(res.Stdout)); !regexp.MustCompile(`^dev-\d{8}T\d{6}Z-[0-9a-f]{7,}$`).MatchString(got) {
		t.Fatalf("the stamp is %q", got)
	}
}

// A key whose binary was changed, removed or made not executable after it was stored is not
// used, and the next build replaces it.
func TestADamagedKeyIsBuiltAgain(t *testing.T) {
	t.Parallel()
	for _, damage := range []string{"changed", "removed", "not executable"} {
		c := testCache(t, &syncBuffer{})
		key := testKey(1)
		if _, _, err := c.Ensure(t.Context(), key, writingAll, func() {}); err != nil {
			t.Fatal(err)
		}
		if _, ok := c.lookup(key.Hex); !ok {
			t.Fatal("a whole key is not used")
		}
		bin := filepath.Join(c.Dir(key.Hex), "swd-harness")
		var err error
		switch damage {
		case "changed":
			err = os.WriteFile(bin, []byte("other"), 0o700) // #nosec G306 -- a planted binary.
		case "removed":
			err = os.Remove(bin)
		case "not executable":
			err = os.Chmod(bin, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := c.lookup(key.Hex); ok {
			t.Fatalf("%s: the damaged key was used", damage)
		}
		if _, built, err := c.Ensure(t.Context(), key, writingAll, func() {}); err != nil || !built {
			t.Fatalf("%s: rebuild: built %t, %v", damage, built, err)
		}
		if _, ok := c.lookup(key.Hex); !ok {
			t.Fatalf("%s: the rebuilt key is not used", damage)
		}
	}
}

// writingAll writes every binary a key holds.
func writingAll(_ context.Context, dir string) (string, map[string]string, error) {
	files := map[string]string{}
	for _, bin := range harnessBinaries(GatesProfile) {
		path := filepath.Join(dir, bin.Dest)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return "", nil, err
		}
		if err := os.WriteFile(path, []byte(bin.Bin), 0o700); err != nil { // #nosec G306 -- a planted binary.
			return "", nil, err
		}
		sum, err := fileSHA256(path)
		if err != nil {
			return "", nil, err
		}
		files[bin.Dest] = sum
	}
	return "a test", files, nil
}

// A key in use by a forged-rust, which holds it shared, is not pruned.
func TestTheCacheDoesNotPruneAKeyInUse(t *testing.T) {
	t.Parallel()
	c := testCache(t, &syncBuffer{})
	c.Keep = 1
	first := testKey(1)
	if _, _, err := c.Ensure(t.Context(), first, writingAll, func() {}); err != nil {
		t.Fatal(err)
	}
	_, release, ok, err := c.use(t.Context(), first.Hex)
	if err != nil || !ok {
		t.Fatalf("use: %t, %v", ok, err)
	}
	if _, _, err := c.Ensure(t.Context(), testKey(2), writingAll, func() {}); err != nil {
		t.Fatal(err)
	}
	if !c.complete(first.Hex) {
		t.Fatal("the prune removed a key in use")
	}
	release()
	if err := c.prune(); err != nil {
		t.Fatal(err)
	}
	if c.complete(first.Hex) {
		t.Fatal("the prune kept a key past Keep once it was released")
	}
	l, ok, err := tryLockMode(c.lockPath(first.Hex), syscall.LOCK_SH)
	if err != nil || !ok {
		t.Fatalf("shared lock after release: %t, %v", ok, err)
	}
	_ = l.release()
}

// forged-rust's path through HarnessRun: a clean checkout builds, stores, then uses its key; a
// checkout with an uncommitted change the daemon builds from builds and runs against target/
// and stores nothing.
func TestOnlyACleanCheckoutStoresItsKey(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
	c := testCache(t, f.out)
	var ran []map[string]string
	h := harnessRun{cache: c, t: toolchain{run: tc}, out: f.out, run: func(_ context.Context, env map[string]string) error {
		ran = append(ran, env)
		return nil
	}}
	plantBinaries(t, filepath.Join(root, "target"), root)
	if err := h.harness(t.Context(), root); err != nil {
		t.Fatalf("clean: %v\n%s", err, f.out)
	}
	clean := keyOf(t, tc, root, "HEAD")
	if !c.complete(clean.Hex) || len(ran) != 1 || ran[0]["SOMEWHERE_SWD_HARNESS"] != filepath.Join(c.Dir(clean.Hex), "swd-harness") {
		t.Fatalf("clean: stored %t, runs %v", c.complete(clean.Hex), ran)
	}
	builds := tc.buildCount()
	if err := h.harness(t.Context(), root); err != nil || tc.buildCount() != builds || len(ran) != 2 {
		t.Fatalf("a hit built again or did not run: %v, %d builds", err, tc.buildCount()-builds)
	}
	f.write(root, map[string]string{"core/kernel/src/lib.rs": "// an uncommitted edit\n"})
	if err := h.harness(t.Context(), root); err != nil {
		t.Fatalf("dirty: %v", err)
	}
	dirty := keyOf(t, tc, root, "")
	if c.complete(dirty.Hex) || len(ran) != 3 || ran[2]["SOMEWHERE_SWD_HARNESS"] != filepath.Join(root, "target", "debug", "swd-harness") {
		t.Fatalf("dirty: stored %t, runs %v", c.complete(dirty.Hex), ran)
	}
}

// The linker is an input: the mold that links the debug binaries, its absence, and the
// configuration the dist build passes each change the key, and the dist build passes it.
func TestTheKeyReadsTheLinker(t *testing.T) {
	t.Setenv("CARGO_HOME", t.TempDir())
	f, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
	none := keyOf(t, tc, root, "")
	if !strings.Contains(none.Text, "toolchain mold none\n") {
		t.Errorf("no mold on PATH is not in the key:\n%s", none.Text)
	}
	tc.mold = "mold 2.40.4 (compatible with GNU ld)"
	withMold := keyOf(t, tc, root, "")
	if withMold.Hex == none.Hex {
		t.Error("installing mold kept the key")
	}
	tc.mold = "mold 2.41.0 (compatible with GNU ld)"
	if keyOf(t, tc, root, "").Hex == withMold.Hex {
		t.Error("another mold kept the key")
	}
	dist := filepath.Join(root, ".cargo", "dist.toml")
	if err := os.MkdirAll(filepath.Dir(dist), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dist, []byte("[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"link-arg=-fuse-ld=bfd\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.git(root, "add", ".cargo/dist.toml")
	f.git(root, "commit", "-q", "-m", "dist linker")
	head := keyOf(t, tc, root, "HEAD")
	if err := os.WriteFile(dist, []byte("[target.x86_64-unknown-linux-gnu]\nrustflags = []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if keyOf(t, tc, root, "").Hex == head.Hex {
		t.Error("an edit to the dist build's configuration kept the key")
	}
	t.Setenv(HarnessProfileEnv, DistProfile)
	distHead := keyOf(t, tc, root, "HEAD")
	if keyOf(t, tc, root, "").Hex == distHead.Hex {
		t.Error("an edit to the dist build's configuration kept the dist key")
	}
	heads := map[string]HarnessKey{GatesProfile: head, DistProfile: distHead}
	for _, bin := range append(harnessBinaries(GatesProfile), harnessBinaries(DistProfile)[0]) {
		args := strings.Join(bin.cargoArgs(), " ")
		if passes := strings.Contains(args, "--config .cargo/dist.toml"); passes != (bin.Profile == DistProfile) {
			t.Errorf("%s: cargo %s: the dist build alone passes the dist configuration", bin.Dest, args)
		}
		if k, ok := heads[bin.Profile]; ok && !strings.Contains(k.Text, "cargo "+args) {
			t.Errorf("the %s key does not name the build cargo %s", k.Profile, args)
		}
	}
}

// The optimised forged's profile is an input. FORGE_HARNESS_PROFILE=dist builds the shipped
// profile, with the dist configuration, under a key of its own; gates, the default, builds the
// gates profile without it. A key stored for one profile is never served for the other, and a
// key.json whose profile is not the key's fails its check.
func TestTheProfileIsInTheKey(t *testing.T) {
	f, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
	t.Setenv(HarnessProfileEnv, "")
	gates := keyOf(t, tc, root, "HEAD")
	t.Setenv(HarnessProfileEnv, GatesProfile)
	if spelled := keyOf(t, tc, root, "HEAD"); spelled.Hex != gates.Hex {
		t.Error("FORGE_HARNESS_PROFILE=gates is not the default's key")
	}
	t.Setenv(HarnessProfileEnv, DevProfile)
	dev := keyOf(t, tc, root, "HEAD")
	t.Setenv(HarnessProfileEnv, DistProfile)
	dist := keyOf(t, tc, root, "HEAD")
	if dev.Hex == gates.Hex || dev.Hex == dist.Hex || dist.Hex == gates.Hex || dev.Profile != DevProfile || gates.Profile != GatesProfile || dist.Profile != DistProfile {
		t.Fatalf("the profile is not in the key: dev %.12s %s, gates %.12s %s, dist %.12s %s", dev.Hex, dev.Profile, gates.Hex, gates.Profile, dist.Hex, dist.Profile)
	}
	for _, c := range []struct {
		key        HarnessKey
		want, lack string
	}{
		{dev, "profile dev\nbinary dev/swd cargo build -p swd --locked --bin swd stamped=true\n", "gates"},
		{gates, "profile gates\nbinary gates/swd cargo build -p swd --locked --bin swd --profile gates stamped=true\n", "dist"},
		{dist, "profile dist\nbinary dist/swd cargo build -p swd --locked --bin swd --profile dist --config .cargo/dist.toml stamped=true\n", "gates"},
	} {
		if !strings.Contains(c.key.Text, c.want) || strings.Contains(c.key.Text, c.lack+"/swd") {
			t.Errorf("the %s key's text:\n%s", c.key.Profile, c.key.Text)
		}
	}
	t.Setenv(HarnessProfileEnv, "release")
	if _, _, err := harnessKey(t.Context(), toolchain{run: tc}, root, ""); err == nil || !strings.Contains(err.Error(), "SOMEWHERE_HARNESS_PROFILE=release") {
		t.Errorf("an unknown profile: %v", err)
	}

	c := testCache(t, f.out)
	var ran []map[string]string
	h := harnessRun{cache: c, t: toolchain{run: tc}, out: f.out, run: func(_ context.Context, env map[string]string) error {
		ran = append(ran, env)
		return nil
	}}
	plantBinaries(t, filepath.Join(root, "target"), root)
	t.Setenv(HarnessProfileEnv, "")
	if err := h.harness(t.Context(), root); err != nil {
		t.Fatalf("gates: %v\n%s", err, f.out)
	}
	if !c.complete(gates.Hex) || c.complete(dist.Hex) || ran[0]["SOMEWHERE_SWD_BINARY"] != filepath.Join(c.Dir(gates.Hex), "gates", "swd") || ran[0][HarnessProfileEnv] != GatesProfile {
		t.Fatalf("gates: stored gates %t, dist %t, runs %v", c.complete(gates.Hex), c.complete(dist.Hex), ran)
	}
	builds := tc.buildCount()
	t.Setenv(HarnessProfileEnv, DistProfile)
	if err := h.harness(t.Context(), root); err != nil {
		t.Fatalf("dist: %v\n%s", err, f.out)
	}
	// The four builds, the tests built ahead, and their run.
	if tc.buildCount() != builds+len(harnessBinaries(DistProfile))+2 || !c.complete(dist.Hex) || ran[1]["SOMEWHERE_SWD_BINARY"] != filepath.Join(c.Dir(dist.Hex), "dist", "swd") || ran[1][HarnessProfileEnv] != DistProfile {
		t.Fatalf("dist: the gates key served it or it was not built: %d builds, runs %v", tc.buildCount()-builds, ran)
	}
	distBuild := tc.cargoSince(t, builds, "--bin swd --profile")
	if args := strings.Join(distBuild.Args, " "); args != "build -p swd --locked --bin swd --profile dist --config .cargo/dist.toml" {
		t.Errorf("the dist forged's build: cargo %s", args)
	}
	if wrapper, set := distBuild.Env["RUSTC_WRAPPER"]; !set || wrapper != "" {
		t.Errorf("the dist forged's build may use a rustc wrapper: %q %t", wrapper, set)
	}
	if _, set := tc.cargoSince(t, 0, "--bin swd --profile gates").Env["RUSTC_WRAPPER"]; set {
		t.Error("the gates forged's build turns the wrapper off")
	}
	for _, k := range []HarnessKey{gates, dist} {
		if err := c.verify(k.Hex); err != nil {
			t.Errorf("%s: %v", k.Profile, err)
		}
	}
	manifest := filepath.Join(c.Dir(dist.Hex), manifestFile)
	data, err := os.ReadFile(manifest) // #nosec G304 -- the test's own cache.
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte(strings.Replace(string(data), `"profile": "dist"`, `"profile": "release"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.verify(dist.Hex); err == nil || !strings.Contains(err.Error(), `"release"`) {
		t.Errorf("a key.json with another profile: %v", err)
	}
}

// Only a whole file next to an identical one collapses: values that differ in one line of a
// multi-line array stay in the key, and so does the order of files, whose last linker flag
// Cargo uses.
func TestTheKeyCollapsesOnlyIdenticalFiles(t *testing.T) {
	dir := t.TempDir()
	file := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := func(files ...string) string {
		t.Helper()
		lines, err := cargoConfig(files)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(lines, "\n")
	}
	const table = "[target.x86_64-unknown-linux-gnu]\n"
	mold := file("mold", table+"rustflags = [\"-C\", \"link-arg=-fuse-ld=mold\"]\n")
	mold2 := file("mold2", table+"rustflags = [\"-C\", \"link-arg=-fuse-ld=mold\"]\n")
	bfd := file("bfd", table+"rustflags = [\"-C\", \"link-arg=-fuse-ld=bfd\"]\n")
	wrapper := file("wrapper", "[build] # forge sccache-setup\nrustc-wrapper = \"sccache\"\n[env]\nSCCACHE_DIR = \"/c\"\n")
	multi := file("multi", table+"rustflags = [\n  \"-C\",\n  \"link-arg=-fuse-ld=mold\",\n]\n")
	multi2 := file("multi2", table+"rustflags = [\n  \"-C\",\n  \"-C\",\n  \"link-arg=-fuse-ld=mold\",\n]\n")

	if key(mold, mold2) != key(mold) || key(mold, wrapper, mold2) != key(mold) {
		t.Error("two identical files, as a worktree reads, are not keyed once")
	}
	if key(multi, multi2) == key(multi) || key(multi, multi2) == key(multi2) {
		t.Error("a second array that differs in one line was folded into the first")
	}
	if key(mold, bfd, mold2) == key(mold, bfd) {
		t.Error("mold, bfd, mold, which links with mold, has the key of mold, bfd, which links with GNU ld")
	}
	if key(mold, bfd) == key(bfd, mold) {
		t.Error("the order of two files is not in the key")
	}
}

// A user Cargo configuration that names a rustc wrapper that does not run stops the harness
// build before its first cargo, with the two ways out.
func TestTheHarnessBuildStopsOnAWrapperThatDoesNotRun(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CARGO_HOME", home)
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte("[build]\nrustc-wrapper = \"no-such-wrapper\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.100.0\n", cc: "cc 14"}
	key, closure, tree, err := binaryKeyOf(t.Context(), tc, root)
	if err != nil {
		t.Fatal(err)
	}
	b := harnessBuilder{run: tc, root: root, target: t.TempDir(), key: key, tree: tree, closure: closure, out: &syncBuffer{}}
	err = b.compile(t.Context())
	if err == nil || !strings.Contains(err.Error(), "makes no-such-wrapper the rustc wrapper, and it does not run") || !strings.Contains(err.Error(), "make sccache-unset") || !strings.Contains(err.Error(), "RUSTC_WRAPPER=") || tc.buildCount() != 0 {
		t.Fatalf("a wrapper that does not run: %v, %d cargo runs", err, tc.buildCount())
	}
	t.Logf("%v", err)
}

// Shared embedded files listed in harnessFiles outside the Rust crate closure are part of the
// binary key, so adding or editing them changes HarnessKey.Hex.
func TestOfficialTrustRootsChangeTheBinaryKey(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
	absent := keyOf(t, tc, root, "")
	edit := edits(t, f, root)
	undo := edit("cli/internal/updater/official_trust_roots.json", "{\"roots\":[\"a\"]}\n")
	defer undo()
	first := keyOf(t, tc, root, "")
	if first.Hex == absent.Hex {
		t.Fatal("adding cli/internal/updater/official_trust_roots.json kept the binary key")
	}
	edit("cli/internal/updater/official_trust_roots.json", "{\"roots\":[\"b\"]}\n")
	if second := keyOf(t, tc, root, ""); second.Hex == first.Hex {
		t.Fatal("editing cli/internal/updater/official_trust_roots.json kept the binary key")
	}
}
