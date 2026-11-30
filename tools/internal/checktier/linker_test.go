package checktier

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestLinkerPreflightNamesTheInstallCommand(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".cargo"), 0o750); err != nil {
		t.Fatal(err)
	}
	missing := func(string) (string, error) { return "", errors.New("not found") }
	found := func(name string) (string, error) { return "/usr/bin/" + name, nil }
	// No configuration, as on a branch from before it: nothing to check.
	if err := LinkerPreflight(root, "linux", "amd64", missing); err != nil {
		t.Errorf("no configuration: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, CargoConfig), []byte("[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"link-arg=-fuse-ld=mold\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := LinkerPreflight(root, "linux", "amd64", missing)
	if err == nil || !strings.Contains(err.Error(), "sudo apt install mold") || !strings.Contains(err.Error(), "no ld.mold is on PATH") {
		t.Errorf("a Linux x86_64 host without ld.mold: %v, want the install command", err)
	}
	if err := LinkerPreflight(root, "linux", "amd64", found); err != nil {
		t.Errorf("with ld.mold on PATH: %v", err)
	}
	// The table applies to x86_64-unknown-linux-gnu alone: the Mac and an arm64 Linux host
	// build without mold.
	for _, host := range [][2]string{{"darwin", "arm64"}, {"linux", "arm64"}} {
		if err := LinkerPreflight(root, host[0], host[1], missing); err != nil {
			t.Errorf("%s/%s: %v", host[0], host[1], err)
		}
	}
}

// The committed configuration links x86_64 Linux builds with mold through rustflags, which
// name no path, so sccache keys stay the same in every worktree; and dist.toml puts the
// default GNU linker after it.
func TestTheCargoConfigurationLinksWithMoldAndDistWithTheDefault(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(repositoryRoot(), name)) // #nosec G304 -- a committed configuration file.
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, c := range []struct{ file, want string }{
		{CargoConfig, `rustflags = ["-C", "` + MoldFlag + `"]`},
		{DistConfig, `rustflags = ["-C", "link-arg=-fuse-ld=bfd"]`},
	} {
		text := read(c.file)
		if !strings.Contains(text, "[target.x86_64-unknown-linux-gnu]\n"+c.want+"\n") {
			t.Errorf("%s does not set %s under [target.x86_64-unknown-linux-gnu]", c.file, c.want)
		}
		// A linker setting names a path, which differs in each worktree and so in each
		// sccache key; [build] rustflags would reach the Mac and the musl guest agent.
		for _, refused := range []string{"linker", "[build]"} {
			if regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(refused)).MatchString(text) {
				t.Errorf("%s sets %s", c.file, refused)
			}
		}
	}
}

// distBuild is a cargo build with the dist profile on one line of a Makefile or workflow.
var distBuild = regexp.MustCompile(`cargo build\b.*--profile[ =]dist\b`)

// buildTarget is the --target of a build, if it names one.
var buildTarget = regexp.MustCompile(`--target[ =](\S+)`)

// Every dist build in cli/Makefile, cli/mk and the workflows passes .cargo/dist.toml, so the
// shipped binaries keep the default linker, unless it builds for another target, which the
// mold table does not reach. The harness build is held by a test of cli/internal/landqueue.
func TestEveryDistBuildKeepsTheDefaultLinker(t *testing.T) {
	root := repositoryRoot()
	files := []string{filepath.Join(root, "Makefile")}
	for _, glob := range []string{"tools/mk/*.mk", ".github/workflows/*.yml"} {
		matches, err := filepath.Glob(filepath.Join(root, glob))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, matches...)
	}
	seen := 0
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304 -- a committed Makefile or workflow.
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if !distBuild.MatchString(line) {
				continue
			}
			seen++
			// Every dist build compiles each crate itself: an empty RUSTC_WRAPPER on its line in
			// a Makefile, or in its step's env in a workflow, keeps the user's sccache out.
			if strings.HasSuffix(file, ".yml") {
				lines := strings.Split(string(data), "\n")
				if !slices.ContainsFunc(lines[max(0, i-30):i], func(l string) bool { return strings.TrimSpace(l) == `RUSTC_WRAPPER: ""` }) {
					t.Errorf("%s:%d: a dist build whose step sets no empty RUSTC_WRAPPER could take compilations from sccache: %s", file, i+1, strings.TrimSpace(line))
				}
			} else if !strings.Contains(line, "RUSTC_WRAPPER= cargo build") {
				t.Errorf("%s:%d: a dist build without RUSTC_WRAPPER= before it could take compilations from sccache: %s", file, i+1, strings.TrimSpace(line))
			}
			if m := buildTarget.FindStringSubmatch(line); m != nil && m[1] != "x86_64-unknown-linux-gnu" {
				continue
			}
			if !strings.Contains(line, "--config "+DistConfig) {
				t.Errorf("%s:%d: a dist build without --config %s would link the shipped binary with mold: %s", file, i+1, DistConfig, strings.TrimSpace(line))
			}
		}
	}
	if seen == 0 {
		t.Error("no dist build found: the pattern no longer matches the Makefiles")
	}
}

// cargo-mutants replaces the configuration's rustflags with its own RUSTFLAGS, so the mutants
// target passes the mold flag itself: it must be the configuration's. Its copies leave out what
// .gitignore names, so no agent worktree or target/ is copied.
func TestTheMutantsCopiesLinkAsTheConfigurationDoes(t *testing.T) {
	root := repositoryRoot()
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(root, name)) // #nosec G304 -- a committed file.
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	flags := regexp.MustCompile(`(?m)^MUTANTS_RUSTFLAGS \?= (.*)$`).FindStringSubmatch(read("tools/mk/scorecard.mk"))
	if flags == nil || !strings.Contains(flags[1], "Linux-x86_64") || !strings.Contains(flags[1], ",-C "+MoldFlag+")") {
		t.Errorf("MUTANTS_RUSTFLAGS in tools/mk/scorecard.mk does not give Linux x86_64 the flag -C %s: %v", MoldFlag, flags)
	}
	config := read(".config/mutants.toml")
	if !strings.Contains(config, "\ngitignore = true\n") {
		t.Error(".config/mutants.toml does not set gitignore = true")
	}
}
