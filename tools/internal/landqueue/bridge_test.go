package landqueue

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestMakeCheckSupportsBothCLIMakefileAndRootMakefile(t *testing.T) {
	t.Parallel()

	// Pre-split layout: cli/Makefile exists -> MakeCheck runs `make <tier> BASE=main`.
	cliRepo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cliRepo, "cli"), 0o750); err != nil {
		t.Fatal(err)
	}
	cliMakefile := "smoke:\n\t@printf 'cli-makefile base=%s\\n' '$(BASE)'\n"
	if err := os.WriteFile(filepath.Join(cliRepo, "cli", "Makefile"), []byte(cliMakefile), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := MakeCheck()(t.Context(), cliRepo, Smoke, &out); err != nil {
		t.Fatalf("MakeCheck with cli/Makefile failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "cli-makefile base=main") {
		t.Fatalf("expected cli/Makefile output, got: %q", out.String())
	}

	// Post-split layout: cli/Makefile absent, root Makefile present -> MakeCheck runs `make <tier> BASE=main`.
	rootRepo := t.TempDir()
	rootMakefile := "smoke:\n\t@printf 'root-makefile base=%s\\n' '$(BASE)'\n"
	if err := os.WriteFile(filepath.Join(rootRepo, "Makefile"), []byte(rootMakefile), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := MakeCheck()(t.Context(), rootRepo, Smoke, &out); err != nil {
		t.Fatalf("MakeCheck with root Makefile failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "root-makefile base=main") {
		t.Fatalf("expected root Makefile output, got: %q", out.String())
	}
}

func TestCheckStaticDebtRatchetSplitLayoutZeroFalseDelta(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cliWaitPoll := "package sample\n\nimport \"github.com/fairly-certain/somewhere/cli/internal/testutil/wait\"\n\nfunc f() { wait.Until(nil) }\n"
	runtimeWaitPoll := "package sample\n\nimport \"github.com/fairly-certain/somewhere/runtime/internal/testutil/wait\"\n\nfunc f() { wait.Until(nil) }\n"

	f.commitNested(f.primary, "chore: baseline in cli/", map[string]string{
		thresholdsRelPath:    sampleThresholds,
		knownFailuresRelPath: "[]\n",
		"cli/pkg/a.go":       goDebtFiles(2),
		"cli/pkg/a_test.go":  cliWaitPoll,
	})

	// Dissolve cli/ into clients/cli/, runtime/, and tools/ with identical debt/poll counts:
	// MUST produce zero false ratchet deltas and land cleanly!
	dissolveDir := filepath.Join(f.root, "dissolve-cli")
	f.git(f.primary, "worktree", "add", "-q", "-b", "dissolve-cli", dissolveDir, "main")
	if err := os.RemoveAll(filepath.Join(dissolveDir, "cli")); err != nil {
		t.Fatal(err)
	}
	f.commitNested(dissolveDir, "refactor: dissolve cli/ into clients/cli, runtime, tools", map[string]string{
		toolsThresholdsRelPath:    sampleThresholds,
		toolsKnownFailuresRelPath: "[]\n",
		"clients/cli/pkg/a.go":    goDebtFiles(2),
		"runtime/pkg/a_test.go":   runtimeWaitPoll,
	})

	rec, err := f.queueWithRatchet(passing).Land(t.Context(), "dissolve-cli", Smoke)
	if err != nil || rec.Result != Landed {
		t.Fatalf("dissolving cli/ with unchanged debt/poll counts must pass ratchet: rec=%+v err=%v\n%s", rec, err, f.out)
	}

	// On the post-split layout (no cli/), adding debt in tools/ or a sleep poll in tools/internal/gates/
	// MUST be caught and refused against tools/testdata/scorecard/thresholds.json!
	gateSleep := "package gates\n\nimport \"time\"\n\nfunc slow() { time.Sleep(time.Second) }\n"
	f.branchNested("split-regression", map[string]string{
		"tools/pkg/b.go":            goDebtFiles(1),
		"tools/internal/gates/g.go": gateSleep,
	})
	rec, err = f.queueWithRatchet(passing).Land(t.Context(), "split-regression", Smoke)
	if rec.Result != RatchetRefused {
		t.Fatalf("split-regression result = %q, want %q (err=%v)\n%s", rec.Result, RatchetRefused, err, f.out)
	}
	var rerr *RatchetError
	if !errors.As(err, &rerr) {
		t.Fatalf("expected *RatchetError, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), toolsThresholdsRelPath) {
		t.Fatalf("expected error to name %s, got: %v", toolsThresholdsRelPath, err)
	}
	gotMetrics := map[string]bool{}
	for _, v := range rerr.Violations {
		gotMetrics[v.Metric] = true
	}
	for _, want := range []string{"devloop.marked.go.files", "devloop.polls.go"} {
		if !gotMetrics[want] {
			t.Fatalf("missing expected ratchet violation %s in %+v", want, rerr.Violations)
		}
	}
}

func TestCheckToolBuildsSwToolsFromToolsDir(t *testing.T) {
	t.Parallel()

	checkToolScript, err := os.ReadFile(filepath.Join("..", "..", "scripts", "lib", "check-tool.sh"))
	if err != nil {
		t.Fatal(err)
	}

	for _, tool := range []string{"sw-lane", "sw-register"} {
		t.Run(tool, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			files := map[string]string{
				"tools/go.mod":                    "module example.com/test-tools\n\ngo 1.24\n",
				"tools/cmd/" + tool + "/main.go":  "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"ok-" + tool + "\") }\n",
				"tools/scripts/lib/check-tool.sh": string(checkToolScript),
			}
			f.commitNested(f.primary, "add tools/"+tool, files)
			common := filepath.Join(f.primary, ".git")
			var out bytes.Buffer
			bin, err := CheckTool(t.Context(), common, tool, &out)
			if err != nil {
				t.Fatalf("CheckTool(%s) failed: %v\n%s", tool, err, out.String())
			}
			wantDir := "/somewhere/bin/" + tool + "-"
			if !strings.Contains(filepath.ToSlash(bin), wantDir) {
				t.Fatalf("cached bin path = %q, want substring %q", bin, wantDir)
			}
			res, err := (runner.ExecRunner{}).Run(t.Context(), runner.Command{Name: bin})
			if err != nil {
				t.Fatalf("run built %s: %v (%s)", bin, err, res.Stderr)
			}
			if strings.TrimSpace(string(res.Stdout)) != "ok-"+tool {
				t.Fatalf("built tool output = %q, want %q", strings.TrimSpace(string(res.Stdout)), "ok-"+tool)
			}
		})
	}
}

func TestHarnessKeyAndGuardSupportSplitLayout(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
	edit := edits(t, f, root)

	// Adding post-split trust roots, provision assets, and clients/web each change the binary key
	// even when cli/ does not contain them.
	before := keyOf(t, tc, root, "")
	undoTrust := edit("clients/cli/internal/updater/official_trust_roots.json", "{\"roots\":[\"split\"]}\n")
	defer undoTrust()
	afterTrust := keyOf(t, tc, root, "")
	if afterTrust.Hex == before.Hex {
		t.Fatal("adding clients/cli/internal/updater/official_trust_roots.json kept the binary key")
	}

	undoProv := edit("tools/internal/assets/provision/guest/repos.txt", "r\n")
	defer undoProv()
	afterProv := keyOf(t, tc, root, "")
	if afterProv.Hex == afterTrust.Hex {
		t.Fatal("adding tools/internal/assets/provision/guest/repos.txt kept the binary key")
	}

	undoWeb := edit("clients/web/index.html", "<html></html>\n")
	defer undoWeb()
	afterWeb := keyOf(t, tc, root, "")
	if afterWeb.Hex == afterProv.Hex {
		t.Fatal("adding clients/web/index.html kept the binary key")
	}

	// Guard passes post-split paths covered by the binary key.
	g := newGuardFixture(t, map[string]string{
		"clients/cli/internal/updater/official_trust_roots.json": "{}\n",
		"tools/internal/assets/provision/guest/repos.txt":        "r\n",
		"runtime/internal/assets/provision/guest/provision.sh":   "#!/bin/sh\n",
		"clients/web/index.html":                                 "<html></html>\n",
	}, nil)
	if err := g.check(
		"core/kernel/src/lib.rs",
		"clients/cli/internal/updater/official_trust_roots.json",
		"tools/internal/assets/provision/guest/repos.txt",
		"runtime/internal/assets/provision/guest/provision.sh",
		"clients/web/index.html",
	); err != nil {
		t.Fatalf("guard refused post-split sources covered by binary key: %v", err)
	}
}

func TestHarnessSupportsSwdWorkspace(t *testing.T) {
	swCrates := []fixtureCrate{
		{"swd", "daemon/swd", []string{"sw-kernel", "sw-broker"}, []string{"sw-harness"}},
		{"sw-harness", "testing/harness", []string{"sw-kernel"}, nil},
		{"sw-broker", "daemon/broker", nil, nil},
		{"sw-provider-docker", "providers/compute/docker", []string{"sw-kernel"}, nil},
		{"sw-kernel", "core/kernel", nil, nil},
	}

	f := newFixture(t)
	files := map[string]string{"Cargo.toml": "[workspace]\n", "Cargo.lock": "# lock\n", ".gitignore": "target/\n"}
	for _, c := range swCrates {
		files[filepath.Join(c.dir, "Cargo.toml")] = "[package]\nname = \"" + c.name + "\"\n"
		files[filepath.Join(c.dir, "src", "lib.rs")] = "// " + c.name + "\n"
	}
	files["daemon/swd/tests/harness/wiring.rs"] = "// rows\n"
	f.commitNested(f.primary, "post-rename workspace", files)
	root := f.primary

	t.Setenv(HarnessProfileEnv, DevProfile)
	t.Setenv("SOMEWHERE_VERSION", "dev-from-shell")
	t.Setenv("SOMEWHERE_BUILD_DATE", "2026-11-29")

	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14", crates: swCrates}
	base, closure, _, err := harnessKey(t.Context(), toolchain{run: tc}, root, "HEAD")
	if err != nil {
		t.Fatalf("harnessKey(swd): %v", err)
	}
	if base.Binary.Profile != DevProfile {
		t.Fatalf("profile = %q, want %q (from SOMEWHERE_HARNESS_PROFILE)", base.Binary.Profile, DevProfile)
	}
	if !strings.Contains(base.Binary.Text, "binary dev/swd cargo build -p swd --locked --bin swd stamped=true\n") {
		t.Fatalf("binary key text missing swd:\n%s", base.Binary.Text)
	}
	if !strings.Contains(base.Tests.Text, "tests cargo test -p swd --locked --features harness\n") {
		t.Fatalf("tests key text missing swd:\n%s", base.Tests.Text)
	}
	var names []string
	for _, c := range closure {
		names = append(names, c.Name)
	}
	if want := []string{"sw-broker", "sw-kernel", "sw-provider-docker", "swd"}; !slices.Equal(names, want) {
		t.Fatalf("swd binary closure = %v, want %v", names, want)
	}

	// Editing daemon/swd/tests/ moves only the tests key, never the binary key.
	edit := edits(t, f, root)
	undoRow := edit("daemon/swd/tests/harness/wiring.rs", "// updated row\n")
	afterRow := keysOf(t, tc, root, "")
	undoRow()
	if afterRow.Binary.Hex != base.Binary.Hex || afterRow.Tests.Hex == base.Tests.Hex {
		t.Fatalf("swd harness row edit: binary moved=%t tests moved=%t, want false true",
			afterRow.Binary.Hex != base.Binary.Hex, afterRow.Tests.Hex != base.Tests.Hex)
	}

	// Build, store, verify, test, and run gates through harnessRun on the swd workspace.
	c := testCache(t, f.out)
	plantSwd := func(target, src string) {
		t.Helper()
		for _, bin := range defaultHarnessSpec().binaries(DevProfile) {
			built := filepath.Join(target, profileDir(bin.Profile), bin.Bin)
			if err := os.MkdirAll(filepath.Dir(built), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(built, []byte(bin.Bin), 0o700); err != nil { // #nosec G306 -- planted test binary.
				t.Fatal(err)
			}
			d := built + ": " + filepath.Join(src, "core/kernel/src/lib.rs") + "\n"
			if err := os.WriteFile(built+".d", []byte(d), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	plantSwd(filepath.Join(root, "target"), root)

	var ran []map[string]string
	h := harnessRun{cache: c, t: toolchain{run: tc}, out: f.out, run: func(_ context.Context, env map[string]string) error {
		ran = append(ran, env)
		return nil
	}}
	if err := h.harness(t.Context(), root); err != nil {
		t.Fatalf("swd harnessRun: %v\n%s", err, f.out)
	}
	if err := c.verify(base.Binary.Hex); err != nil {
		t.Fatalf("verify cached swd key: %v", err)
	}
	if !c.passed(base) {
		t.Fatal("swd tests pass was not recorded")
	}
	if len(ran) != 1 {
		t.Fatalf("expected 1 gate run, got %d", len(ran))
	}
	wantSwd := filepath.Join(c.Dir(base.Binary.Hex), "dev", "swd")
	wantHarness := filepath.Join(c.Dir(base.Binary.Hex), "swd-harness")
	wantDocker := filepath.Join(c.Dir(base.Binary.Hex), "sw-kind-docker")
	for k, want := range map[string]string{
		"SOMEWHERE_SWD_BINARY":      wantSwd,
		"SOMEWHERE_SWD_HARNESS":     wantHarness,
		"SOMEWHERE_DOCKER_BUNDLE":   wantDocker,
		"SOMEWHERE_HARNESS_KEY":     base.Binary.Hex,
		"SOMEWHERE_HARNESS_PROFILE": DevProfile,
	} {
		if got := ran[0][k]; got != want {
			t.Errorf("binaryEnv[%s] = %q, want %q", k, got, want)
		}
	}

	// Second run hits the cache with zero additional cargo builds/tests.
	buildsBefore := tc.buildCount()
	if err := h.harness(t.Context(), root); err != nil {
		t.Fatalf("cached swd harnessRun: %v", err)
	}
	if tc.buildCount() != buildsBefore {
		t.Fatalf("cached swd run executed %d cargo commands, want 0", tc.buildCount()-buildsBefore)
	}
}
