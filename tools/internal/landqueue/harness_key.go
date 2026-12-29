package landqueue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/tools/internal/checktier"
)

// harnessBinary is one binary the gates run, and how it is built.
type harnessBinary struct {
	Package  string
	Bin      string
	Profile  string // a cargo profile: dev, gates or dist
	Features []string
	// Dest is its path in the key's folder. The optimised forged sits in a folder of its own,
	// named for its profile, as it does in target/gates or target/dist, so it finds no
	// forge-broker beside it; forged-harness finds the debug forge-broker beside it, as it does
	// in target/debug.
	Dest string
	// Env names the variable the gates read the binary's path from, if any.
	Env string
	// Stamped builds take the key as their build stamp (stamp.rs): see harnessStamp.
	Stamped bool
}

// The profiles the harness can build its swd binary with (gates.md, "The harness
// cache"). DevProfile is the debug build used by make targeted for fast iteration;
// GatesProfile is dist without link-time optimisation and with 16 codegen units, the
// root Cargo.toml's [profile.gates]; DistProfile is the shipped one, which a cut may ask for
// with SOMEWHERE_HARNESS_PROFILE=dist.
const (
	DevProfile        = "dev"
	GatesProfile      = "gates"
	DistProfile       = "dist"
	HarnessProfileEnv = "SOMEWHERE_HARNESS_PROFILE"
)

// harnessProfile is the profile SOMEWHERE_HARNESS_PROFILE names: gates when unset or empty.
func harnessProfile() (string, error) {
	p := os.Getenv(HarnessProfileEnv)
	switch p {
	case "", GatesProfile:
		return GatesProfile, nil
	case DevProfile:
		return DevProfile, nil
	case DistProfile:
		return DistProfile, nil
	default:
		return "", fmt.Errorf("%s=%s: the harness builds swd with the %s, %s or shipped %s profile", HarnessProfileEnv, p, DevProfile, GatesProfile, DistProfile)
	}
}

// harnessSpec names the Rust packages and binaries a checkout's daemon harness uses.
type harnessSpec struct {
	DaemonPkg  string `json:"daemon_pkg"`
	DaemonBin  string `json:"daemon_bin"`
	HarnessBin string `json:"harness_bin"`
	DockerPkg  string `json:"docker_pkg"`
	DockerBin  string `json:"docker_bin"`
	BrokerPkg  string `json:"broker_pkg"`
	BrokerBin  string `json:"broker_bin"`
}

func defaultHarnessSpec() harnessSpec {
	return harnessSpec{
		DaemonPkg:  "swd",
		DaemonBin:  "swd",
		HarnessBin: "swd-harness",
		DockerPkg:  "sw-provider-docker",
		DockerBin:  "sw-kind-docker",
		BrokerPkg:  "sw-broker",
		BrokerBin:  "sw-broker",
	}
}

func (s harnessSpec) normalized() harnessSpec {
	d := defaultHarnessSpec()
	if s.DaemonPkg == "" {
		s.DaemonPkg = d.DaemonPkg
	}
	if s.DaemonBin == "" {
		s.DaemonBin = d.DaemonBin
	}
	if s.HarnessBin == "" {
		s.HarnessBin = d.HarnessBin
	}
	if s.DockerPkg == "" {
		s.DockerPkg = d.DockerPkg
	}
	if s.DockerBin == "" {
		s.DockerBin = d.DockerBin
	}
	if s.BrokerPkg == "" {
		s.BrokerPkg = d.BrokerPkg
	}
	if s.BrokerBin == "" {
		s.BrokerBin = d.BrokerBin
	}
	return s
}

func (s harnessSpec) isDefault() bool {
	return s.normalized() == defaultHarnessSpec()
}

func (s harnessSpec) binaries(profile string) []harnessBinary {
	s = s.normalized()
	return []harnessBinary{
		{Package: s.DaemonPkg, Bin: s.DaemonBin, Profile: profile, Dest: profile + "/" + s.DaemonBin, Env: "SOMEWHERE_SWD_BINARY", Stamped: true},
		{Package: s.DaemonPkg, Bin: s.HarnessBin, Profile: "dev", Features: []string{"harness"}, Dest: s.HarnessBin, Env: "SOMEWHERE_SWD_HARNESS"},
		{Package: s.DockerPkg, Bin: s.DockerBin, Profile: "dev", Dest: s.DockerBin, Env: "SOMEWHERE_DOCKER_BUNDLE"},
		{Package: s.BrokerPkg, Bin: s.BrokerBin, Profile: "dev", Dest: s.BrokerBin},
	}
}

func (s harnessSpec) roots() []string {
	s = s.normalized()
	return []string{s.DaemonPkg, s.DockerPkg, s.BrokerPkg}
}

func (s harnessSpec) testArgs() []string {
	s = s.normalized()
	if s.DaemonPkg == "swd" {
		return harnessTest
	}
	return []string{"test", "-p", s.DaemonPkg, "--locked", "--features", "harness"}
}

// harnessBinaries are what make swd-rust builds and passes to the gates, with swd
// built with profile.
func harnessBinaries(profile string) []harnessBinary {
	return defaultHarnessSpec().binaries(profile)
}

// cargoArgs is the cargo build of the binary. A dist build passes checktier.DistConfig, as
// every dist build does, so the dist forged keeps the default linker of the shipped one. The
// gates and debug binaries link with the mold that the Cargo configuration names: none ships.
func (bin harnessBinary) cargoArgs() []string {
	args := []string{"build", "-p", bin.Package, "--locked", "--bin", bin.Bin}
	if bin.Profile != "dev" {
		args = append(args, "--profile", bin.Profile)
	}
	if bin.Profile == DistProfile {
		args = append(args, "--config", checktier.DistConfig)
	}
	if len(bin.Features) > 0 {
		args = append(args, "--features", strings.Join(bin.Features, ","))
	}
	return args
}

// harnessTest is the harness's own tests, which forged-rust runs before the gates. A pass is
// recorded under the tests key, in the binary key's folder, so a checkout with the same tests
// key against the same binaries skips them.
var harnessTest = []string{"test", "-p", "swd", "--locked", "--features", "harness"}

// harnessRoots are the crates whose closure the keys cover: the binaries' packages. swd's
// tests add its development dependencies, which only the tests key covers.
var harnessRoots = []string{"swd", "sw-provider-docker", "sw-broker"}

// testsFolder is the folder of a crate's integration tests. Cargo builds no binary from it, so
// the binary key leaves it out; the tests key covers it. A binary whose dependency file names a
// source in it is not stored (harnessBuilder.inside).
const testsFolder = "tests"

// harnessFiles are the files outside the binary closure's crate folders that change what cargo
// builds: the manifest with its profiles, the lock file, a toolchain file when there is one,
// and the configuration every dist build passes with --config. The configuration cargo finds
// itself is read apart, from every folder cargo reads it from: see cargoConfig.
var harnessFiles = []string{
	"Cargo.toml",
	"Cargo.lock",
	"rust-toolchain.toml",
	"rust-toolchain",
	checktier.DistConfig,
	// Embedded via include_str! by families/machines and families/vpn (pre- and post-split).
	"cli/internal/updater/official_trust_roots.json",
	"clients/cli/internal/updater/official_trust_roots.json",
	"clients/cli/pkg/updater/official_trust_roots.json",
}

// harnessFolders are whole directories outside the binary closure's crate folders whose
// files are embedded via include_bytes!/include_str!. The binary key hashes each folder's
// git tree ID so any edit under it invalidates cached binaries.
var harnessFolders = []string{
	"cli/internal/assets/provision",
	"clients/cli/internal/assets/provision",
	"clients/cli/pkg/assets/provision",
	"tools/internal/assets/provision",
	"runtime/internal/assets/provision",
	"clients/web",
}

// stampVars are the build stamp's variables, which stamp.rs reads with option_env!. Every
// harness build unsets them, and the stamped one sets them from the key, so a shell's values
// never reach a cached binary.
var stampVars = []string{
	"SOMEWHERE_VERSION", "SOMEWHERE_COMMIT", "SOMEWHERE_BUILD_DATE",
}

// HarnessKey is the binary key: it names the inputs of the four binaries' build. Profile is
// the optimised forged's, which the text names too, so a key of one profile never serves the
// other.
type HarnessKey struct {
	Hex     string
	Text    string
	Profile string
	spec    harnessSpec
}

// Short is the key's first 12 hex digits.
func (k HarnessKey) Short() string { return k.Hex[:12] }

// binaries are the key's binaries.
func (k HarnessKey) binaries() []harnessBinary { return k.spec.normalized().binaries(k.Profile) }

// TestsKey names what forged's harness tests are, and the binary key they ran beside: a pass is
// recorded under it.
type TestsKey struct {
	Hex  string
	Text string
}

// Short is the key's first 12 hex digits.
func (k TestsKey) Short() string { return k.Hex[:12] }

// HarnessKeys are a checkout's two keys: the binaries', and the tests', which covers the
// binary key.
type HarnessKeys struct {
	Binary HarnessKey
	Tests  TestsKey
	// tree is the git tree the keys were computed from: a commit's, or the working tree's.
	tree string
}

// harnessStamp is the build stamp of a cached optimised daemon: the binary key, not a commit.
// A key stands for every commit with the same inputs, so a commit in the stamp would name only
// one of them.
func harnessStamp(k HarnessKey) map[string]string {
	stamp := "harness-" + k.Short()
	return map[string]string{
		"SOMEWHERE_VERSION": stamp,
		"SOMEWHERE_COMMIT":  stamp,
	}
}

// keyInputs are what a binary key is the digest of.
type keyInputs struct {
	// Profile is the optimised forged's cargo profile: GatesProfile when empty.
	Profile string
	// Spec selects pre-rename (forged) or post-rename (swd) crate/binary names.
	Spec harnessSpec
	// Crates are the entries of the binary closure's crate folders but their tests folder,
	// each "name path id".
	Crates []string
	// Files are the root files, each "path id", or "path absent".
	Files []string
	// Config is the output-affecting lines of every Cargo configuration file cargo reads.
	Config []string
	// Toolchain is rustc -vV, cargo -V, the C compiler's --version and mold --version.
	Toolchain string
	// Env are the variables that change cargo's output, each NAME=value.
	Env []string
}

// profile is the optimised forged's cargo profile.
func (in keyInputs) profile() string {
	if in.Profile == "" {
		return GatesProfile
	}
	return in.Profile
}

// text is the key's inputs, one per line, in a fixed order.
func (in keyInputs) text() string {
	var b strings.Builder
	// 6: the key covers the binaries alone; the harness's tests have a key of their own.
	b.WriteString("forge harness binary key 6\n")
	fmt.Fprintf(&b, "profile %s\n", in.profile())
	for _, bin := range in.Spec.normalized().binaries(in.profile()) {
		fmt.Fprintf(&b, "binary %s cargo %s stamped=%t\n", bin.Dest, strings.Join(bin.cargoArgs(), " "), bin.Stamped)
	}
	fmt.Fprintf(&b, "unset %s\n", strings.Join(stampVars, " "))
	for _, list := range []struct {
		name  string
		lines []string
	}{{"crate", in.Crates}, {"file", in.Files}, {"config", in.Config}} {
		for _, l := range list.lines {
			fmt.Fprintf(&b, "%s %s\n", list.name, l)
		}
	}
	for line := range strings.SplitSeq(strings.TrimSpace(in.Toolchain), "\n") {
		fmt.Fprintf(&b, "toolchain %s\n", strings.TrimSpace(line))
	}
	for _, e := range in.Env {
		fmt.Fprintf(&b, "env %s\n", e)
	}
	return b.String()
}

func (in keyInputs) key() HarnessKey {
	text := in.text()
	sum := sha256.Sum256([]byte(text))
	return HarnessKey{Hex: hex.EncodeToString(sum[:]), Text: text, Profile: in.profile(), spec: in.Spec.normalized()}
}

// testsInputs are what a tests key is the digest of: the binary key, which covers the root
// files, the configuration, the toolchain and the variables, the tests' cargo command, every
// crate folder of the tests' closure, whole, and the top-level folders that hold one.
type testsInputs struct {
	Binary string
	Spec   harnessSpec
	// Crates are the tests' closure's crates, each "name dir tree-id".
	Crates []string
	// Groups are the top-level folders that hold a closure crate, each "dir tree-id": the
	// harness's tests read every crate's sources in them, the closure's or not.
	Groups []string
}

func (in testsInputs) key() TestsKey {
	var b strings.Builder
	b.WriteString("forge harness tests key 1\n")
	fmt.Fprintf(&b, "binary %s\n", in.Binary)
	fmt.Fprintf(&b, "tests cargo %s\n", strings.Join(in.Spec.normalized().testArgs(), " "))
	for _, list := range []struct {
		name  string
		lines []string
	}{{"crate", in.Crates}, {"group", in.Groups}} {
		for _, l := range list.lines {
			fmt.Fprintf(&b, "%s %s\n", list.name, l)
		}
	}
	text := b.String()
	sum := sha256.Sum256([]byte(text))
	return TestsKey{Hex: hex.EncodeToString(sum[:]), Text: text}
}

// binaryClosure is every workspace crate the binaries build from: the normal and build
// dependencies of each root, followed to the end, with every optional one, whatever features a
// build turns on. No development dependency is followed: cargo build --bin builds none.
func binaryClosure(crates []checktier.Crate, spec harnessSpec) []checktier.Crate {
	return closureOf(crates, spec.roots(), false)
}

// harnessClosure is every workspace crate the binaries and the harness's tests build from:
// the normal dependencies of each root, and the development dependencies the tests add,
// followed to the end. It answers the crates sorted by name.
func harnessClosure(crates []checktier.Crate, spec harnessSpec) []checktier.Crate {
	return closureOf(crates, spec.roots(), true)
}

func closureOf(crates []checktier.Crate, roots []string, dev bool) []checktier.Crate {
	byName := map[string]checktier.Crate{}
	for _, c := range crates {
		byName[c.Name] = c
	}
	seen := map[string]bool{}
	var walk func(string)
	walk = func(name string) {
		c, ok := byName[name]
		if !ok || seen[name] {
			return
		}
		seen[name] = true
		for _, d := range c.Deps {
			walk(d)
		}
		if dev {
			for _, d := range c.DevDeps {
				walk(d)
			}
		}
	}
	if len(roots) == 0 {
		roots = harnessRoots
	}
	for _, root := range roots {
		walk(root)
	}
	var out []checktier.Crate
	for _, c := range crates {
		if seen[c.Name] {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b checktier.Crate) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// groupsOf are the top-level folders of the crates.
func groupsOf(crates []checktier.Crate) []string {
	var out []string
	for _, c := range crates {
		top, _, _ := strings.Cut(c.Dir, "/")
		if !slices.Contains(out, top) {
			out = append(out, top)
		}
	}
	slices.Sort(out)
	return out
}

// cBuildVars are the variables the C builds of aws-lc-sys, ring and libsqlite3-sys read
// through the cc crate, with or without a target suffix, and the build scripts' own.
var cBuildVars = []string{"CC", "CXX", "AR", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "CRATE_CC_NO_DEFAULTS"}

// keyEnv are the variables of the environment that change what cargo builds. A caching rustc
// wrapper (sccache), the job count, the target folder and the stamp's variables, which every
// build unsets, do not; any other wrapper, RUSTC_WORKSPACE_WRAPPER among them, does.
//
// Knowingly not keyed: PATH, since rustc -vV, cargo -V, the C compiler's and mold's
// --version name the tools it finds; HOME and CARGO_HOME, since the registry's sources are
// named by Cargo.lock's checksums; and every variable a build script reads that no crate the
// binaries build from reads (on 18 November 2026 libsqlite3-sys builds its bundled SQLite, so
// the system's pkg-config is not asked, but PKG_CONFIG* are keyed in case that changes).
func keyEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		if affectsOutput(name) || (wrapperVar(name) && !cachingWrapper(value)) {
			out = append(out, kv)
		}
	}
	slices.Sort(out)
	return out
}

// wrapperVar names the variables that name a rustc wrapper for every crate.
func wrapperVar(name string) bool {
	return name == "RUSTC_WRAPPER" || name == "CARGO_BUILD_RUSTC_WRAPPER"
}

// cachingWrappers are the rustc wrappers that hand back what rustc would make, and so do not
// change a build's output: the key leaves them out, so every worktree shares a key.
var cachingWrappers = []string{"", "sccache", "kache"}

// cachingWrapper says whether a wrapper's value, from the environment or a configuration line
// with its comment, names a caching wrapper.
func cachingWrapper(value string) bool {
	value, _, _ = strings.Cut(value, "#")
	v := strings.Trim(strings.TrimSpace(value), `"'`)
	return slices.Contains(cachingWrappers, filepath.Base(v)) || v == ""
}

// rustcCommand is the rustc cargo runs: RUSTC, else CARGO_BUILD_RUSTC, else rustc on PATH. Both
// variables are keyed by value too. A [build] rustc in a configuration is keyed by its line.
func rustcCommand() string {
	for _, v := range []string{"RUSTC", "CARGO_BUILD_RUSTC"} {
		if c := os.Getenv(v); c != "" {
			return c
		}
	}
	return "rustc"
}

func affectsOutput(name string) bool {
	switch {
	case strings.Contains(name, "RUSTFLAGS"), strings.HasPrefix(name, "CARGO_PROFILE_"),
		strings.HasPrefix(name, "CARGO_ENCODED_"), name == "SOURCE_DATE_EPOCH",
		strings.HasPrefix(name, "AWS_LC_SYS_"), strings.HasPrefix(name, "LIBSQLITE3_"),
		strings.HasPrefix(name, "SQLITE_"), strings.HasPrefix(name, "RING_"),
		name == "RUSTC", name == "RUSTC_WORKSPACE_WRAPPER", name == "RUSTC_BOOTSTRAP",
		strings.HasPrefix(name, "CARGO_UNSTABLE_"), name == "ICU4X_DATA_DIR",
		strings.HasPrefix(name, "PKG_CONFIG"):
		return true
	case strings.HasPrefix(name, "CARGO_BUILD_"):
		return !slices.Contains([]string{"CARGO_BUILD_JOBS", "CARGO_BUILD_TARGET_DIR", "CARGO_BUILD_RUSTC_WRAPPER"}, name)
	case strings.HasPrefix(name, "CARGO_TARGET_"):
		return name != "CARGO_TARGET_DIR"
	}
	bare := strings.TrimPrefix(strings.TrimPrefix(name, "TARGET_"), "HOST_")
	for _, v := range cBuildVars {
		if bare == v || strings.HasPrefix(bare, v+"_") {
			return true
		}
	}
	return false
}

// ignoredConfig are the Cargo configuration tables and [build] keys that do not change what a
// build makes: aliases, the terminal, the network and registries, the job count and the
// target folder, and a caching rustc wrapper (sccache, which the user's configuration sets,
// with its SCCACHE_ settings in [env]: see fileSettings). A [source] replacement that serves
// other sources is caught by the dependency-file guard, which allows sources outside the
// checkout only under Cargo's registry and git folders and the sysroot. Every other line,
// [build] rustflags, rustc and rustc-workspace-wrapper, any other rustc wrapper, [target],
// [profile] and [env] among them, is part of the key, once however many files repeat it.
var (
	ignoredTables = []string{"alias", "term", "net", "http", "registries", "registry", "source", "cargo-new", "credential-alias", "doc"}
	ignoredBuild  = []string{"jobs", "target-dir"}
)

// cargoConfigFiles are the configuration files cargo reads for a build in root: .cargo/config
// and .cargo/config.toml in root and every folder above it, and in CARGO_HOME.
func cargoConfigFiles(root string) []string {
	var dirs []string
	for dir := filepath.Clean(root); ; dir = filepath.Dir(dir) {
		dirs = append(dirs, filepath.Join(dir, ".cargo"))
		if filepath.Dir(dir) == dir {
			break
		}
	}
	home := os.Getenv("CARGO_HOME")
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = filepath.Join(h, ".cargo")
		}
	}
	if home != "" && !slices.Contains(dirs, filepath.Clean(home)) {
		dirs = append(dirs, filepath.Clean(home))
	}
	var files []string
	for _, d := range dirs {
		for _, name := range []string{"config", "config.toml"} {
			if info, err := os.Stat(filepath.Join(d, name)); err == nil && info.Mode().IsRegular() { // #nosec G703 -- the developer's own config directories.
				files = append(files, filepath.Join(d, name))
			}
		}
	}
	return files
}

// errCrossBuild refuses the cache for a build that names a target: its binaries are not in
// target/debug and target/dist, where the cache copies them from.
var errCrossBuild = errors.New("a build target is set (CARGO_BUILD_TARGET or [build] target in a Cargo configuration): the harness cache serves only host builds; unset it to run forged-rust")

// errConfigInclude refuses the cache for a Cargo configuration that includes another file,
// whose settings the key does not read.
var errConfigInclude = errors.New("a Cargo configuration includes another file (include): the harness key does not read included files, so the harness cache refuses it; remove the include to run forged-rust")

// cargoConfig is the output-affecting settings of the configuration files, in cargo's order,
// each prefixed with its table, and errCrossBuild when one sets [build] target. Settings set
// in the same table read the same wherever their file is. It reads TOML a line at a time:
// table headers, and key = value lines, whose keys it filters; a value over several lines keeps
// its other lines, which can only make the key stricter.
//
// A file whose settings are exactly those of the file kept before it is keyed once: an agent
// worktree reads the committed .cargo/config.toml in its checkout and again in the primary
// checkout above it, so Cargo passes its rustflags twice, which builds what passing them once
// does; without this no worktree would have the key of a build the merge queue stored. Only a
// whole file next to its twin collapses (a file with no keyed setting between them aside):
// two files that differ in any line, or the order mold, bfd, mold, whose last linker Cargo
// uses, stay whole in the key. Cargo's own resolved view, cargo config get, is nightly-only.
func cargoConfig(files []string) ([]string, error) {
	var out, last []string
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304 -- a Cargo configuration file cargo itself reads.
		if err != nil {
			return nil, err
		}
		settings, err := fileSettings(string(data))
		if err != nil {
			return nil, err
		}
		if len(settings) == 0 || slices.Equal(settings, last) {
			continue
		}
		out = append(out, settings...)
		last = settings
	}
	return out, nil
}

// fileSettings is one configuration file's output-affecting lines, each prefixed with its
// table.
func fileSettings(text string) ([]string, error) {
	var out []string
	table := ""
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			// The header's name, without a comment after it, such as the one
			// make sccache-setup writes: [env] # forge sccache-setup.
			name, _, _ := strings.Cut(line, "]")
			table = strings.Trim(name, "[ ")
			continue
		}
		key, _, _ := strings.Cut(line, "=")
		key = strings.Trim(strings.TrimSpace(key), `"`)
		full := key
		if table != "" {
			full = table + "." + key
		}
		if full == "build.target" {
			return nil, errCrossBuild
		}
		// Another file's settings would reach the build unkeyed: refuse the cache.
		if full == "include" || table == "include" {
			return nil, errConfigInclude
		}
		// A caching wrapper (sccache or kache) is left out, so every worktree shares a key; any
		// other wrapper is keyed.
		if _, value, _ := strings.Cut(line, "="); full == "build.rustc-wrapper" && cachingWrapper(value) {
			continue
		}
		if ignoredTable(full) || (strings.HasPrefix(full, "build.") && slices.Contains(ignoredBuild, strings.TrimPrefix(full, "build."))) {
			continue
		}
		// The wrapper's own settings in [env] change how the cache runs, not what rustc makes.
		if strings.HasPrefix(full, "env.SCCACHE_") || strings.HasPrefix(full, "env.KACHE_") {
			continue
		}
		out = append(out, table+": "+line)
	}
	return out, nil
}

func ignoredTable(name string) bool {
	top, _, _ := strings.Cut(name, ".")
	return slices.Contains(ignoredTables, top)
}

// toolchain runs cargo, rustc and the C compiler for a key, and the binaries a build makes.
type toolchain struct{ run runner.Runner }

// cargoEnvUnset are make's variables, which a make that starts the queue or forged-rust passes
// on and which would hand cargo a jobserver it cannot reach, the Ohm/dev toolchain overrides
// that must never leak into pinned dist/harness builds, and the stamp's variables.
var cargoEnvUnset = append([]string{
	"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "CARGO_MAKEFLAGS",
	"RUSTUP_TOOLCHAIN", "RUSTFLAGS", "CARGO_BUILD_BUILD_DIR",
}, stampVars...)

func (t toolchain) output(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	res, err := t.run.Run(ctx, runner.Command{Name: name, Args: args, Dir: dir, UnsetEnv: cargoEnvUnset})
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(res.Stderr)))
	}
	return res.Stdout, nil
}

// metadata is cargo metadata --no-deps for the workspace at root.
func (t toolchain) metadata(ctx context.Context, root string) ([]checktier.Crate, string, error) {
	data, err := t.output(ctx, root, "cargo", "metadata", "--format-version", "1", "--no-deps", "--locked")
	if err != nil {
		return nil, "", err
	}
	crates, err := checktier.ParseMetadata(root, data)
	if err != nil {
		return nil, "", err
	}
	var meta struct {
		TargetDirectory string `json:"target_directory"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, "", fmt.Errorf("cargo metadata: %w", err)
	}
	return crates, meta.TargetDirectory, nil
}

// versions is rustc -vV, cargo -V, the C compiler's --version, the compiler CC names or cc,
// and mold --version, or none when no mold runs. All four probes run concurrently.
func (t toolchain) versions(ctx context.Context, root string) (string, error) {
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	var rustc, cargo, ccVersion, mold []byte
	var rustcErr, cargoErr, ccErr, moldErr error
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		rustc, rustcErr = t.output(ctx, root, rustcCommand(), "-vV")
	}()
	go func() {
		defer wg.Done()
		cargo, cargoErr = t.output(ctx, root, "cargo", "-V")
	}()
	go func() {
		defer wg.Done()
		ccVersion, ccErr = t.output(ctx, root, cc, "--version")
	}()
	go func() {
		defer wg.Done()
		// The Cargo configuration links Linux builds with mold: another mold, or none, links
		// other binaries.
		mold, moldErr = t.output(ctx, root, "mold", "--version")
	}()
	wg.Wait()
	if rustcErr != nil {
		return "", rustcErr
	}
	if cargoErr != nil {
		return "", cargoErr
	}
	if ccErr != nil {
		ccVersion = []byte("cc: none: " + ccErr.Error())
	}
	if moldErr != nil {
		mold = []byte("none")
	}
	return string(rustc) + string(cargo) + "cc " + string(ccVersion) + "\nmold " + string(mold), nil
}

// harnessHostSnapshot holds the revision-independent workspace metadata and toolchain
// versions shared when computing both working-tree and HEAD harness keys.
type harnessHostSnapshot struct {
	profile   string
	config    []string
	crates    []checktier.Crate
	target    string
	toolchain string
	env       []string
}

func loadHarnessHostSnapshot(ctx context.Context, t toolchain, root string) (harnessHostSnapshot, error) {
	if os.Getenv("CARGO_BUILD_TARGET") != "" {
		return harnessHostSnapshot{}, errCrossBuild
	}
	var snap harnessHostSnapshot
	var err error
	if snap.profile, err = harnessProfile(); err != nil {
		return harnessHostSnapshot{}, err
	}
	if snap.config, err = cargoConfig(cargoConfigFiles(root)); err != nil {
		return harnessHostSnapshot{}, err
	}
	var metaErr, verErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		snap.crates, snap.target, metaErr = t.metadata(ctx, root)
	}()
	go func() {
		defer wg.Done()
		snap.toolchain, verErr = t.versions(ctx, root)
	}()
	wg.Wait()
	if metaErr != nil {
		return harnessHostSnapshot{}, metaErr
	}
	if verErr != nil {
		return harnessHostSnapshot{}, verErr
	}
	snap.env = keyEnv(os.Environ())
	return snap, nil
}

// harnessKey computes the keys of the checkout at root: of commit rev's tree, or of the working
// tree, untracked files included, when rev is empty. It answers the binary closure's crates
// too, which the build reads. A build target in the environment or the Cargo configuration
// is errCrossBuild.
func harnessKey(ctx context.Context, t toolchain, root, rev string) (HarnessKeys, []checktier.Crate, error) {
	snap, err := loadHarnessHostSnapshot(ctx, t, root)
	if err != nil {
		return HarnessKeys{}, nil, err
	}
	return harnessKeyWithSnapshot(ctx, root, rev, snap)
}

func harnessKeyWithSnapshot(ctx context.Context, root, rev string, snap harnessHostSnapshot) (HarnessKeys, []checktier.Crate, error) {
	in := keyInputs{
		Profile:   snap.profile,
		Config:    snap.config,
		Toolchain: snap.toolchain,
		Env:       snap.env,
	}
	spec := defaultHarnessSpec()
	in.Spec = spec
	closure := harnessClosure(snap.crates, spec)
	binaries := binaryClosure(snap.crates, spec)
	groups := groupsOf(closure)
	var paths []string
	for _, c := range closure {
		paths = append(paths, c.Dir)
	}
	paths = append(append(append(paths, groups...), harnessFiles...), harnessFolders...)
	tree, err := treeOf(ctx, root, rev, paths)
	if err != nil {
		return HarnessKeys{}, nil, err
	}
	// Apart, since ls-tree shows a folder's children, not the folder, when a path names one
	// inside it: groups (e.g. "clients") must also be queried apart from harnessFiles and
	// harnessFolders (e.g. "clients/web").
	ids, err := treeIDs(root, tree, paths[:len(closure)])
	if err != nil {
		return HarnessKeys{}, nil, err
	}
	groupIDs, err := treeIDs(root, tree, groups)
	if err != nil {
		return HarnessKeys{}, nil, err
	}
	for p, id := range groupIDs {
		ids[p] = id
	}
	extraIDs, err := treeIDs(root, tree, paths[len(closure)+len(groups):])
	if err != nil {
		return HarnessKeys{}, nil, err
	}
	for p, id := range extraIDs {
		ids[p] = id
	}
	// The binary closure's folders, each named with a slash, so that ls-tree lists their
	// entries.
	var folders []string
	for _, c := range binaries {
		folders = append(folders, c.Dir+"/")
	}
	entries, err := treeIDs(root, tree, folders)
	if err != nil {
		return HarnessKeys{}, nil, err
	}
	for _, c := range binaries {
		if _, ok := ids[c.Dir]; !ok {
			return HarnessKeys{}, nil, fmt.Errorf("%s's folder %s is not in the tree", c.Name, c.Dir)
		}
		var mine []string
		for p := range entries {
			if strings.HasPrefix(p, c.Dir+"/") && !strings.Contains(strings.TrimPrefix(p, c.Dir+"/"), "/") {
				mine = append(mine, p)
			}
		}
		slices.Sort(mine)
		for _, p := range mine {
			if p != c.Dir+"/"+testsFolder {
				in.Crates = append(in.Crates, fmt.Sprintf("%s %s %s", c.Name, p, entries[p]))
			}
		}
	}
	for _, f := range append(slices.Clone(harnessFiles), harnessFolders...) {
		id, ok := ids[f]
		if !ok {
			id = "absent"
		}
		in.Files = append(in.Files, f+" "+id)
	}
	keys := HarnessKeys{Binary: in.key()}
	tests := testsInputs{Binary: keys.Binary.Hex, Spec: spec}
	for _, c := range closure {
		id, ok := ids[c.Dir]
		if !ok {
			return HarnessKeys{}, nil, fmt.Errorf("%s's folder %s is not in the tree", c.Name, c.Dir)
		}
		tests.Crates = append(tests.Crates, fmt.Sprintf("%s %s %s", c.Name, c.Dir, id))
	}
	for _, g := range groups {
		tests.Groups = append(tests.Groups, g+" "+ids[g])
	}
	keys.Tests = tests.key()
	keys.tree = tree
	return keys, binaries, nil
}

// treeOf is rev's tree, or a tree of the working tree's paths written through a temporary
// copy of the index, so that the real index is left as it is.
//
// The copy keeps the index's own modification time. Git reads an entry whose file was changed
// in the same second as the index was written as "racily clean" and compares its content; a
// copy with a new time would switch that off, and a same-size edit made just after the last
// index write would read as unchanged. The copy is then refreshed with --really-refresh, which
// checks every entry's file again.
func treeOf(ctx context.Context, root, rev string, paths []string) (string, error) {
	if rev != "" {
		return git(root, "rev-parse", rev+"^{tree}")
	}
	index, err := git(root, "rev-parse", "--path-format=absolute", "--git-path", "index")
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "forge-harness-index")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	copied := filepath.Join(tmp, "index")
	data, err := os.ReadFile(index) // #nosec G304 -- the checkout's own index.
	switch {
	case err == nil:
		info, serr := os.Stat(index)
		if serr != nil {
			return "", serr
		}
		if err := atomicfile.Write(copied, data, 0o600, 0o700); err != nil {
			return "", err
		}
		if err := os.Chtimes(copied, info.ModTime(), info.ModTime()); err != nil {
			return "", err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", err
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	env := []string{"GIT_INDEX_FILE=" + copied}
	// It exits 1 when a file needs updating, which the add below does; the refresh is what
	// matters, so its status is not an error.
	_, _ = gitWith(root, env, "update-index", "-q", "--really-refresh")
	var present []string
	for _, p := range paths {
		if _, err := os.Lstat(filepath.Join(root, p)); err == nil {
			present = append(present, p)
		}
	}
	// Paths gone from the working tree leave the index through --all.
	if _, err := gitWith(root, env, append([]string{"add", "--all", "--"}, paths...)...); err != nil {
		if _, err := gitWith(root, env, append([]string{"add", "--all", "--"}, present...)...); err != nil {
			return "", err
		}
	}
	return gitWith(root, env, "write-tree")
}

// treeIDs answers the object id of each path in tree that exists there.
func treeIDs(root, tree string, paths []string) (map[string]string, error) {
	out, err := git(root, append([]string{"ls-tree", "--full-tree", tree, "--"}, paths...)...)
	if err != nil {
		return nil, err
	}
	ids := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		meta, path, ok := strings.Cut(line, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 {
			continue
		}
		ids[path] = fields[2]
	}
	return ids, nil
}
