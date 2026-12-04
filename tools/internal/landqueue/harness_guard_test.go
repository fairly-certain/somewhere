package landqueue

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// guardFixture is a committed harness repository with extra files, its binary key's builder
// and a writer of a dependency file naming paths.
type guardFixture struct {
	t       *testing.T
	root    string
	b       harnessBuilder
	allowed []string
	tracked map[string]bool
}

func newGuardFixture(t *testing.T, files map[string]string, links map[string]string) *guardFixture {
	t.Helper()
	f, root := harnessRepo(t)
	for name := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	f.write(root, files)
	for name, to := range links {
		if err := os.Symlink(to, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	f.git(root, "add", "--all")
	f.git(root, "commit", "-q", "--allow-empty", "-m", "the guard's files")
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n"}
	keys, closure, _, err := harnessKey(t.Context(), toolchain{run: tc}, root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	// Cargo's home behind a symbolic link, as every temporary folder is on macOS (/var to
	// /private/var): the guard resolves the folders it allows as it resolves each source.
	home := filepath.Join(t.TempDir(), "cargo")
	if err := os.Symlink(t.TempDir(), home); err != nil {
		t.Fatal(err)
	}
	registry := filepath.Join(home, "registry")
	g := &guardFixture{t: t, root: root, allowed: []string{registry}}
	g.b = harnessBuilder{run: tc, root: root, target: filepath.Join(root, "target"), key: keys.Binary, tree: keys.tree, closure: closure}
	if g.tracked, err = g.b.trackedFiles(); err != nil {
		t.Fatal(err)
	}
	return g
}

// check writes a dependency file naming deps, relative to the checkout unless absolute, and
// runs the guard over it.
func (g *guardFixture) check(deps ...string) error {
	g.t.Helper()
	var escaped []string
	for _, d := range deps {
		if !filepath.IsAbs(d) {
			d = filepath.Join(g.root, d)
		}
		escaped = append(escaped, strings.ReplaceAll(d, " ", `\ `))
	}
	dep := filepath.Join(g.t.TempDir(), "swd.d")
	text := filepath.Join(g.root, "target/debug/swd") + ": " + strings.Join(escaped, " ") + "\n"
	if err := os.WriteFile(dep, []byte(text), 0o600); err != nil {
		g.t.Fatal(err)
	}
	return g.b.inside(dep, g.allowed, g.tracked)
}

func (g *guardFixture) create(path string) string {
	g.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		g.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
		g.t.Fatal(err)
	}
	return path
}

func refused(t *testing.T, why string, err error, names string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "is not stored") || !strings.Contains(err.Error(), names) {
		t.Fatalf("%s: %v, want a refusal naming %s", why, err, names)
	}
}

// The guard passes what the binary key covers: a tracked source of a closure crate, files in
// harnessFiles/harnessFolders, a file the build generates in the target folder, a registry
// source (its path with a space), and a symbolic link to another tracked source of the closure.
func TestTheGuardPassesTheKeysOwnSources(t *testing.T) {
	t.Parallel()
	g := newGuardFixture(t, map[string]string{
		"cli/internal/assets/provision/guest/repos.txt":    "r\n",
		"cli/internal/assets/provision/guest/provision.sh": "#!/bin/sh\n",
		"cli/internal/updater/official_trust_roots.json":   "{}\n",
	}, map[string]string{"daemon/broker/src/kernel.rs": "../../../core/kernel/src/lib.rs"})
	gen := g.create(filepath.Join(g.root, "target/debug/build/out/gen.rs"))
	reg := g.create(filepath.Join(g.allowed[0], "src/a b/lib.rs"))
	if err := g.check("core/kernel/src/lib.rs", "Cargo.toml", "cli/internal/assets/provision/guest/repos.txt", "cli/internal/assets/provision/guest/provision.sh", "cli/internal/updater/official_trust_roots.json", gen, reg, "daemon/broker/src/kernel.rs"); err != nil {
		t.Fatalf("sources inside the key: %v", err)
	}
}

// What the guard refused before the review: a source outside every crate, one in a crate's
// tests folder, and one of a crate only the tests build from.
func TestTheGuardRefusesSourcesOutsideTheClosure(t *testing.T) {
	t.Parallel()
	g := newGuardFixture(t, map[string]string{
		"docs/policy.yaml": "p\n", "core/kernel/tests/fixture.json": "{}\n",
	}, nil)
	refused(t, "a file outside every crate", g.check("core/kernel/src/lib.rs", "docs/policy.yaml"), "docs/policy.yaml")
	refused(t, "a crate's tests folder", g.check("core/kernel/tests/fixture.json"), "core/kernel/tests/fixture.json")
	refused(t, "the harness crate", g.check("testing/harness/src/lib.rs"), "testing/harness/src/lib.rs")
}

// Gap 1: a tracked symbolic link in a crate that leads out of the key. Its path is in the
// crate, but its content is the target's, which the key does not read.
func TestTheGuardRefusesASymlinkOutOfTheKey(t *testing.T) {
	t.Parallel()
	g := newGuardFixture(t, map[string]string{"docs/review.txt": "r\n"},
		map[string]string{"daemon/broker/src/review.txt": "../../../docs/review.txt"})
	if !g.tracked["daemon/broker/src/review.txt"] {
		t.Fatal("the link is not tracked")
	}
	refused(t, "a link out of the key", g.check("daemon/broker/src/review.txt"), "docs/review.txt")
}

// Gap 2: a source outside the checkout that is neither the sysroot nor Cargo's registry or
// git checkouts: an absolute include, or a path dependency outside the workspace.
func TestTheGuardRefusesASourceOutsideTheCheckout(t *testing.T) {
	t.Parallel()
	g := newGuardFixture(t, nil, nil)
	outside := g.create(filepath.Join(t.TempDir(), "elsewhere", "src", "lib.rs"))
	refused(t, "a source outside the checkout", g.check("core/kernel/src/lib.rs", outside), outside)
	missing := filepath.Join(t.TempDir(), "gone.rs")
	refused(t, "a source that is not there", g.check(missing), missing)
}

// Gap 5: an ignored file in a crate folder, which the key's tree does not hold.
func TestTheGuardRefusesAnIgnoredFileInACrate(t *testing.T) {
	t.Parallel()
	g := newGuardFixture(t, map[string]string{".gitignore": "target/\n.env\n"}, nil)
	g.create(filepath.Join(g.root, "daemon/swd/.env"))
	refused(t, "an ignored file", g.check("daemon/swd/.env"), "daemon/swd/.env")
}

// The folders outside the checkout the guard allows: the sysroot the configured rustc prints,
// and Cargo's registry and git folders.
func TestTheGuardAllowsTheSysrootAndCargosSources(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CARGO_HOME", home)
	t.Setenv("RUSTC", "/opt/rust/bin/rustc")
	tc := &fakeToolchain{}
	got, err := harnessBuilder{run: tc, root: t.TempDir()}.sourceRoots(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{fakeSysroot, filepath.Join(home, "registry"), filepath.Join(home, "git")}; !slices.Equal(got, want) {
		t.Fatalf("source roots %v, want %v", got, want)
	}
}

// Gaps 3 and 4: the variables that change what rustc makes are keyed: a wrapper that is not a
// cache, the workspace wrapper, another rustc, unstable features and the data and pkg-config
// variables of build scripts. sccache, by any path, is not.
func TestTheKeyReadsTheWrappersAndTheCompiler(t *testing.T) {
	t.Parallel()
	env := []string{
		"RUSTC_WORKSPACE_WRAPPER=/w/overflow-off", "RUSTC_WRAPPER=/w/cov", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER=/w/x",
		"RUSTC=/opt/rust/bin/rustc", "CARGO_BUILD_RUSTC=/opt/rustc", "RUSTC_BOOTSTRAP=1", "CARGO_UNSTABLE_BUILD_STD=std",
		"ICU4X_DATA_DIR=/d", "PKG_CONFIG_PATH=/p", "PATH=/bin",
	}
	want := slices.Clone(env[:9])
	slices.Sort(want)
	if got := keyEnv(env); !slices.Equal(got, want) {
		t.Fatalf("keyEnv %v, want %v", got, want)
	}
	for _, v := range []string{
		"RUSTC_WRAPPER=sccache", "RUSTC_WRAPPER=/home/u/.cargo/bin/sccache", "CARGO_BUILD_RUSTC_WRAPPER=sccache",
		"RUSTC_WRAPPER=kache", "RUSTC_WRAPPER=/home/u/.cargo/bin/kache", "CARGO_BUILD_RUSTC_WRAPPER=kache",
		"RUSTC_WRAPPER=",
	} {
		if got := keyEnv([]string{v}); len(got) != 0 {
			t.Errorf("%s is keyed: %v", v, got)
		}
	}
	keyed, err := fileSettings("[build]\nrustc-wrapper = \"/w/cov\"\nrustc-workspace-wrapper = \"/w/x\"\n")
	if err != nil || len(keyed) != 2 {
		t.Errorf("a configuration's wrappers: %v, %v", keyed, err)
	}
	for _, cfg := range []string{
		"[build]\nrustc-wrapper = \"sccache\"\n",
		"[build]\nrustc-wrapper = \"kache\"\n[env]\nKACHE_DIR = \"/c\"\n",
	} {
		if cached, err := fileSettings(cfg); err != nil || len(cached) != 0 {
			t.Errorf("caching wrapper in configuration %q: %v, %v", cfg, cached, err)
		}
	}
	for _, text := range []string{"include = \"other.toml\"\n", "[[include]]\npath = \"other.toml\"\n"} {
		if _, err := fileSettings(text); !errors.Is(err, errConfigInclude) {
			t.Errorf("%q: %v, want the include refused", text, err)
		}
	}
}

// Gap 4: the key's rustc -vV and the guard's sysroot ask the rustc cargo runs.
func TestTheKeyAsksTheRustcCargoRuns(t *testing.T) {
	_, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n"}
	t.Setenv("RUSTC", "/opt/other/rustc")
	if _, _, _, err := harnessKey(t.Context(), toolchain{run: tc}, root, ""); err == nil || !strings.Contains(err.Error(), "/opt/other/rustc -vV") {
		t.Fatalf("the key ran another rustc: %v", err)
	}
}
