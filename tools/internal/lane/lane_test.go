package lane

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const testMap = `
[lanes.core]
paths = ["core/", "testing/"]
[lanes.checks]
paths = [
    "cli/mk/",
    "cli/Makefile",
    "cli/cmd/forge-*/",   # a glob within one element
]
[lanes.families]
paths = []
[lanes.providers]
paths = []
[lanes.interfaces]
paths = ["cli/", "cli/cmd/sw-guestd/"]
[lanes.scenarios]
paths = ["testing/scenario/", "fixtures/*.yaml"]
[shared]
paths = ["Cargo.lock", "cli/internal/contract/*.gen.go", "docs/"]
[orchestrator]
paths = ["Cargo.toml", "docs/plan.md"]
`

func TestOwnerTakesTheMostSpecificRule(t *testing.T) {
	m, err := Parse([]byte(testMap))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ path, owner, pattern string }{
		{"core/kernel/src/lib.rs", "core", "core/"},
		{"testing/boundary/src/lib.rs", "core", "testing/"},
		{"testing/scenario/src/lib.rs", "scenarios", "testing/scenario/"},
		{"cli/internal/cli/root.go", "interfaces", "cli/"},
		{"cli/Makefile", "checks", "cli/Makefile"},
		{"cli/mk/loop.mk", "checks", "cli/mk/"},
		{"cli/cmd/forge-land/main.go", "checks", "cli/cmd/forge-*/"},
		// The literal folder outscores the glob over the same depth.
		{"cli/cmd/sw-guestd/main.go", "interfaces", "cli/cmd/sw-guestd/"},
		{"cli/cmd/llm-review/main.go", "interfaces", "cli/"},
		{"cli/internal/contract/contract.gen.go", "shared", "cli/internal/contract/*.gen.go"},
		{"cli/internal/contract/contract.go", "interfaces", "cli/"},
		{"Cargo.toml", "orchestrator", "Cargo.toml"},
		// An exact path matches only at its own depth.
		{"core/kernel/Cargo.toml", "core", "core/"},
		{"Cargo.lock", "shared", "Cargo.lock"},
		{"docs/plan.md", "orchestrator", "docs/plan.md"},
		{"docs/other.md", "shared", "docs/"},
		{"fixtures/a.yaml", "scenarios", "fixtures/*.yaml"},
	}
	for _, c := range cases {
		owner, rule, err := m.Owner(c.path)
		if err != nil || owner != c.owner || rule.Pattern != c.pattern {
			t.Errorf("Owner(%q) = %q by %q, %v; want %q by %q", c.path, owner, rule.Pattern, err, c.owner, c.pattern)
		}
	}
	for _, p := range []string{"README.md", "fixtures/a.json", "fixtures/sub/a.yaml"} {
		if owner, _, err := m.Owner(p); err == nil {
			t.Errorf("Owner(%q) = %q; want no owner", p, owner)
		}
	}
}

func TestOwnerRefusesTwoOwnersOfOneSpecificity(t *testing.T) {
	m := mustMap(t, []string{"a/*.go", "core"}, []string{"a/x.g*", "checks"})
	if _, _, err := m.Owner("a/x.go"); err == nil || !strings.Contains(err.Error(), "two owners") {
		t.Fatalf("Owner = %v; want two owners", err)
	}
	same := mustMap(t, []string{"a/*.go", "core"}, []string{"a/x.g*", "core"})
	if owner, _, err := same.Owner("a/x.go"); err != nil || owner != "core" {
		t.Fatalf("Owner = %q, %v; one owner by two rules is not a conflict", owner, err)
	}
}

func mustMap(t *testing.T, rules ...[]string) Map {
	t.Helper()
	var m Map
	for _, r := range rules {
		rule, err := NewRule(r[0], r[1])
		if err != nil {
			t.Fatal(err)
		}
		m.Rules = append(m.Rules, rule)
	}
	return m
}

func TestParseRefusesWhatItDoesNotKnow(t *testing.T) {
	cases := map[string]string{
		"unknown table":     strings.Replace(testMap, "[lanes.families]", "[lanes.family]", 1),
		"missing table":     strings.Replace(testMap, "[orchestrator]\npaths = [\"Cargo.toml\", \"docs/plan.md\"]", "", 1),
		"twice":             strings.Replace(testMap, `"Cargo.lock"`, `"Cargo.lock", "core/"`, 1),
		"bad pattern":       strings.Replace(testMap, `"Cargo.lock"`, `"../x"`, 1),
		"bracket":           strings.Replace(testMap, `"Cargo.lock"`, `"[ab]"`, 1),
		"unquoted":          strings.Replace(testMap, `"Cargo.lock"`, `Cargo.lock`, 1),
		"other key":         strings.Replace(testMap, "[shared]\n", "[shared]\nowner = \"x\"\n", 1),
		"unclosed":          testMap + "[x]\n",
		"open array at end": strings.TrimSuffix(strings.TrimSpace(testMap), `"docs/plan.md"]`) + "\n",
	}
	for name, text := range cases {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: Parse passed", name)
		}
	}
}

// TestEveryTrackedPathHasOneOwner walks git ls-files of this repository: each path has exactly
// one owner in the embedded map. It prints the count for each owner.
func TestEveryTrackedPathHasOneOwner(t *testing.T) {
	m, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("not in a git checkout: %v", err)
	}
	// ls-files lists paths from the working directory; ask for them from the top.
	cmd := exec.Command("git", "ls-files", "-z")
	cmd.Dir = strings.TrimSpace(string(top))
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	used := map[string]bool{}
	for _, p := range strings.Split(string(out), "\x00") {
		if p == "" {
			continue
		}
		owner, rule, err := m.Owner(p)
		if err != nil {
			t.Error(err)
			continue
		}
		counts[owner]++
		used[rule.Pattern] = true
	}
	var owners []string
	for owner := range counts {
		owners = append(owners, owner)
	}
	sort.Strings(owners)
	var line []string
	for _, owner := range owners {
		line = append(line, owner+" "+strconv.Itoa(counts[owner]))
	}
	t.Logf("paths per owner: %s", strings.Join(line, ", "))
	for _, r := range m.Rules {
		// A pattern that owns no tracked path is a mistake, or a path that has moved.
		if !used[r.Pattern] {
			t.Errorf("pattern %q (%s) owns no tracked path", r.Pattern, r.Owner)
		}
	}
}

func TestEmbeddedMapNamesEveryLane(t *testing.T) {
	m, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append(slices.Clone(Lanes), Shared, Orchestrator) {
		if len(m.Paths(name)) == 0 {
			t.Errorf("%s owns no pattern", name)
		}
	}
}

// gitRepo makes a repository with one commit of the given files and answers its path.
func gitRepo(t *testing.T, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	for _, f := range files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), []byte(f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run("add", "-A")
	run("commit", "-q", "-m", "init")
	return dir
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

func check(t *testing.T, dir, envLane, exception string) Result {
	t.Helper()
	m, err := Parse([]byte(testMap))
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), CheckRequest{
		Dir: dir, EnvLane: envLane, Exception: exception, Map: m, Runner: runner.ExecRunner{},
		Now: time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestCheckJudgesRenamesByBothNamesAndDeletions(t *testing.T) {
	dir := gitRepo(t, "cli/internal/a.go", "core/kernel/k.rs", "cli/mk/x.mk")
	// A rename out of the interfaces lane into core is refused for its new name.
	gitIn(t, dir, "mv", "cli/internal/a.go", "core/kernel/a.go")
	r := check(t, dir, "interfaces", "")
	if want := []Refusal{{"core/kernel/a.go", "core"}}; !slices.Equal(r.Refused, want) {
		t.Fatalf("rename into core: refused %v; want %v", r.Refused, want)
	}
	// The same rename seen from core is refused for its old name.
	r = check(t, dir, "core", "")
	if want := []Refusal{{"cli/internal/a.go", "interfaces"}}; !slices.Equal(r.Refused, want) {
		t.Fatalf("rename out of interfaces: refused %v; want %v", r.Refused, want)
	}
	gitIn(t, dir, "reset", "-q", "--hard")
	// A deletion counts.
	gitIn(t, dir, "rm", "-q", "cli/mk/x.mk")
	r = check(t, dir, "interfaces", "")
	if want := []Refusal{{"cli/mk/x.mk", "checks"}}; !slices.Equal(r.Refused, want) {
		t.Fatalf("deletion: refused %v; want %v", r.Refused, want)
	}
}

func TestCheckLaneSourcesAndExceptions(t *testing.T) {
	dir := gitRepo(t, "core/kernel/k.rs", "cli/internal/a.go", "docs/a.md")
	if err := os.WriteFile(filepath.Join(dir, "core/kernel/k.rs"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs/a.md"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "-A")

	// No lane recorded passes, and so does the orchestrator.
	if r := check(t, dir, "", ""); r.Lane != "" || len(r.Refused) != 0 {
		t.Fatalf("no lane: %+v", r)
	}
	if r := check(t, dir, "orchestrator", ""); len(r.Refused) != 0 {
		t.Fatalf("orchestrator: %+v", r)
	}
	// The lane file is read when SOMEWHERE_AGENT_LANE is unset; the shared doc passes.
	gitDir := filepath.Join(dir, ".git")
	if err := os.WriteFile(filepath.Join(gitDir, LaneFile), []byte("interfaces\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := check(t, dir, "", "")
	if r.Lane != "interfaces" || !slices.Equal(r.Refused, []Refusal{{"core/kernel/k.rs", "core"}}) {
		t.Fatalf("lane file: %+v", r)
	}
	var report bytes.Buffer
	r.Report(&report)
	for _, want := range []string{"core/kernel/k.rs  (owned by the core lane)", "ask the orchestrator", "SOMEWHERE_LANE_EXCEPTION"} {
		if !strings.Contains(report.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, report.String())
		}
	}
	// SOMEWHERE_AGENT_LANE outranks the file, and the claim is recorded.
	if r := check(t, dir, "core", ""); len(r.Refused) != 0 || !r.Claimed || r.Logged == "" {
		t.Fatalf("SOMEWHERE_AGENT_LANE=core: %+v", r)
	}
	// An exception that covers the path lets it through and records the use.
	r = check(t, dir, "", "core/kernel/*.rs other/")
	if len(r.Refused) != 0 || !slices.Equal(r.Excepted, []string{"core/kernel/k.rs"}) {
		t.Fatalf("exception: %+v", r)
	}
	lines := readLog(t, gitDir)
	if len(lines) != 2 || lines[0].Kind != KindClaim || lines[0].Lane != "core" || lines[0].LaneFile != "interfaces" ||
		!slices.Equal(lines[0].Paths, []string{"core/kernel/k.rs", "docs/a.md"}) {
		t.Fatalf("claim record: %+v", lines)
	}
	if e := lines[1]; e.Kind != KindException || e.Lane != "interfaces" || !slices.Equal(e.Globs, []string{"core/kernel/*.rs", "other/"}) ||
		!slices.Equal(e.Paths, []string{"core/kernel/k.rs"}) || e.Branch != "main" {
		t.Fatalf("exception record: %+v", e)
	}
	// SOMEWHERE_AGENT_LANE equal to the file is no claim.
	if r := check(t, dir, "interfaces", "core/kernel/"); r.Claimed {
		t.Fatalf("the file's own lane was taken for a claim: %+v", r)
	}
	// A skip in a checkout with a lane is recorded too.
	m, _ := Parse([]byte(testMap))
	name, logged, err := Skip(context.Background(), CheckRequest{Dir: dir, Map: m, Runner: runner.ExecRunner{}, Now: time.Now()})
	if err != nil || name != "interfaces" || logged == "" {
		t.Fatalf("skip: %q %q %v", name, logged, err)
	}
	if last := readLog(t, gitDir); last[len(last)-1].Kind != KindSkip || last[len(last)-1].Lane != "interfaces" {
		t.Fatalf("skip record: %+v", last[len(last)-1])
	}
	// An exception that covers nothing records nothing.
	gitIn(t, dir, "reset", "-q", "core/kernel/k.rs")
	if r := check(t, dir, "", "core/"); r.Logged != "" {
		t.Fatalf("an unused exception was logged: %+v", r)
	}
}

func readLog(t *testing.T, gitDir string) []Record {
	t.Helper()
	f, err := os.Open(filepath.Join(gitDir, "somewhere", ExceptionLog))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, 1<<20)
	var lines []Record
	for scanner.Scan() {
		var e Record
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, e)
	}
	return lines
}

func TestExceptionGlobsMustBeginWithALiteralElement(t *testing.T) {
	for _, glob := range []string{"*/", "*", "?ore/", "c*/kernel/", "*.rs"} {
		if _, err := ExceptionRules([]string{glob}); err == nil || !strings.Contains(err.Error(), "must begin with a literal") {
			t.Errorf("%q: %v; want a refusal", glob, err)
		}
	}
	if _, err := ExceptionRules([]string{"core/", "core/*/src/*.rs", "Cargo.toml"}); err != nil {
		t.Fatal(err)
	}
	dir := gitRepo(t, "core/kernel/k.rs")
	if err := os.WriteFile(filepath.Join(dir, "core/kernel/k.rs"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "-A")
	m, _ := Parse([]byte(testMap))
	if _, err := Check(context.Background(), CheckRequest{Dir: dir, EnvLane: "interfaces", Exception: "*/", Map: m, Runner: runner.ExecRunner{}}); err == nil {
		t.Fatal("the exception */ was accepted")
	}
}

func TestCheckRangeJudgesEveryCommit(t *testing.T) {
	dir := gitRepo(t, "cli/internal/a.go", "core/kernel/k.rs")
	base := strings.TrimSpace(gitOut(t, dir, "rev-parse", "HEAD"))
	for i, f := range []string{"core/kernel/k.rs", "cli/internal/a.go"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte{byte('a' + i), '\n'}, 0o600); err != nil {
			t.Fatal(err)
		}
		gitIn(t, dir, "commit", "-q", "-am", f)
	}
	// The kernel change is changed back in a third commit: the range still names it.
	gitIn(t, dir, "checkout", "-q", base, "--", "core/kernel/k.rs")
	gitIn(t, dir, "commit", "-q", "-m", "back")
	m, _ := Parse([]byte(testMap))
	req := CheckRequest{Dir: dir, Range: base + "..HEAD", Lane: "interfaces", Map: m, Runner: runner.ExecRunner{}}
	r, err := Check(context.Background(), req)
	if err != nil || !slices.Equal(r.Refused, []Refusal{{"core/kernel/k.rs", "core"}}) || r.Source != "--lane" {
		t.Fatalf("range: %+v, %v", r, err)
	}
	req.Exception = "core/kernel/"
	if r, err := Check(context.Background(), req); err != nil || !r.Passed() || r.Logged != "" {
		t.Fatalf("range with an exception: %+v, %v", r, err)
	}
	req.Lane = ""
	if _, err := Check(context.Background(), req); !errors.Is(err, ErrUsage) {
		t.Fatalf("range without a lane: %v", err)
	}
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return string(out)
}

func TestThresholdsAreARatchet(t *testing.T) {
	const old = `{
  "a@x": {"limit":10,"better":"lower","noise":0,"reason":"r"},
  "b@x": {"limit":90,"better":"higher","noise":0.1,"reason":"r"},
  "c@x": {"limit":5,"better":"lower","noise":0,"reason":"r"}
}`
	dir := gitRepo(t, "README.md")
	write := func(text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(Thresholds)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, Thresholds), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		gitIn(t, dir, "add", Thresholds)
	}
	write(old)
	gitIn(t, dir, "commit", "-q", "-m", "thresholds")
	m, _ := Parse([]byte(testMap + "\n"))
	m.Rules = append(m.Rules, mustMap(t, []string{Thresholds, Shared}).Rules...)
	judge := func(lane string) Result {
		t.Helper()
		r, err := Check(context.Background(), CheckRequest{Dir: dir, EnvLane: lane, Map: m, Runner: runner.ExecRunner{}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	cases := []struct {
		name, text, refusal string
	}{
		{"tighten and add", strings.Replace(strings.Replace(old, `"limit":10`, `"limit":9`, 1), `"limit":90`, `"limit":95`, 1)[:len(old)-2] + `,
  "d@x": {"limit":1,"better":"lower","noise":0,"reason":"new"}
}`, ""},
		{"loosen a lower", strings.Replace(old, `"limit":10`, `"limit":11`, 1), "a@x: limit loosened from 10 to 11"},
		{"loosen a higher", strings.Replace(old, `"limit":90`, `"limit":80`, 1), "b@x: limit loosened from 90 to 80"},
		{"remove", strings.Replace(old, `,
  "c@x": {"limit":5,"better":"lower","noise":0,"reason":"r"}`, "", 1), "c@x: removed"},
		{"flip", strings.Replace(old, `"limit":5,"better":"lower"`, `"limit":5,"better":"higher"`, 1), "c@x: better changed"},
		{"widen noise", strings.Replace(old, `"noise":0.1`, `"noise":0.2`, 1), "b@x: noise widened"},
	}
	for _, c := range cases {
		write(c.text)
		r := judge("interfaces")
		switch {
		case c.refusal == "" && !r.Passed():
			t.Errorf("%s: refused %v", c.name, r.Ratchet)
		case c.refusal != "" && (len(r.Ratchet) != 1 || !strings.HasPrefix(r.Ratchet[0], c.refusal)):
			t.Errorf("%s: ratchet %v, want %q", c.name, r.Ratchet, c.refusal)
		}
		if c.refusal != "" && !judge("orchestrator").Passed() {
			t.Errorf("%s: the orchestrator was refused", c.name)
		}
	}
	gitIn(t, dir, "rm", "-q", "--cached", Thresholds)
	if r := judge("core"); len(r.Ratchet) != 3 {
		t.Errorf("deleting the file: %v", r.Ratchet)
	}
}

// newPathRepo is a repository on a branch k off main, whose map is the primary map, and the
// helpers the new-path tests use: write and stage a file, commit, and judge the index (rng "")
// or a range as a lane with an exception.
type newPathRepo struct {
	t            *testing.T
	dir, primary string
	base         string
	m            Map
}

func newPathFixture(t *testing.T) *newPathRepo {
	t.Helper()
	primary := strings.Replace(testMap, `paths = ["Cargo.toml", "docs/plan.md"]`, `paths = ["Cargo.toml", "docs/plan.md", "`+MapFile+`"]`, 1)
	m, err := Parse([]byte(primary))
	if err != nil {
		t.Fatal(err)
	}
	r := &newPathRepo{t: t, dir: gitRepo(t, "core/kernel/k.rs", "cli/mk/x.mk", "docs/a.md"), primary: primary, m: m}
	r.write(MapFile, primary)
	r.commit("the map")
	r.base = strings.TrimSpace(gitOut(t, r.dir, "rev-parse", "HEAD"))
	gitIn(t, r.dir, "checkout", "-q", "-b", "k")
	return r
}

func (r *newPathRepo) write(name, text string) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Join(r.dir, filepath.Dir(name)), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, name), []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
	gitIn(r.t, r.dir, "add", "-A")
}

// withMap stages the primary map with old replaced by new.
func (r *newPathRepo) withMap(old, replacement string) {
	r.t.Helper()
	if !strings.Contains(r.primary, old) {
		r.t.Fatalf("the map has no %q", old)
	}
	r.write(MapFile, strings.Replace(r.primary, old, replacement, 1))
}

func (r *newPathRepo) commit(msg string) {
	r.t.Helper()
	gitIn(r.t, r.dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", msg)
}

func (r *newPathRepo) judge(laneName, rng, exception string) (Result, error) {
	r.t.Helper()
	req := CheckRequest{Dir: r.dir, Exception: exception, Map: r.m, Runner: runner.ExecRunner{}, Now: time.Now()}
	if rng == "" {
		req.EnvLane = laneName
	} else {
		req.Range, req.Lane = rng, laneName
	}
	return Check(context.Background(), req)
}

const families = `[lanes.families]
paths = []`

// A path the primary map gives no owner, under a new top-level folder, is judged by the
// branch's own map when the branch changes it, and lands only when the exception names the new
// pattern itself beside lanes.toml (development-loop-plan.md, "Waiting for the owner", item 28).
// A later commit reads the grant recorded for the branch, as the queue does; the commit's check
// (the hook) and the range's (the queue) judge alike.
func TestANewLiteralFolderNamedInTheExceptionIsJudgedByTheBranchMap(t *testing.T) {
	r := newPathFixture(t)
	grant := MapFile + " newtop/"
	// With no change to the map, a new top-level path has no owner, as before.
	r.write("newtop/file", "x\n")
	if _, err := r.judge("families", "", ""); !errors.Is(err, ErrNoOwner) || !strings.Contains(err.Error(), "newtop/file: no owner in lanes.toml") {
		t.Fatalf("no map change: %v", err)
	}
	r.withMap(families, `[lanes.families]
paths = ["newtop/"]`)
	// Without an exception the map's change is refused and the new pattern is not granted.
	res, err := r.judge("families", "", "")
	if err != nil || !slices.Equal(res.Refused, []Refusal{{MapFile, Orchestrator}}) || !slices.Equal(res.Needs, []Need{{Path: "newtop/"}}) ||
		!slices.Equal(res.BranchOwned, []string{"newtop/file"}) {
		t.Fatalf("hook, no exception: %+v, %v", res, err)
	}
	// An exception for lanes.toml alone grants no new path.
	if res, err = r.judge("families", "", MapFile); err != nil || res.Passed() || !slices.Equal(res.Needs, []Need{{Path: "newtop/"}}) {
		t.Fatalf("hook, lanes.toml alone: %+v, %v", res, err)
	}
	// Naming the pattern grants it, and the use is recorded with both globs.
	if res, err = r.judge("families", "", grant); err != nil || !res.Passed() || res.Logged == "" {
		t.Fatalf("hook, the grant: %+v, %v", res, err)
	}
	var report bytes.Buffer
	res.Report(&report)
	if !strings.Contains(report.String(), "the primary map gives no owner to newtop/file, so the branch's "+MapFile+" judges them") {
		t.Errorf("report:\n%s", report.String())
	}
	r.commit("newtop")
	// A later commit under the new folder, with no exception, reads the recorded grant.
	r.write("newtop/other", "y\n")
	if res, err := r.judge("families", "", ""); err != nil || !res.Passed() || !slices.Equal(res.BranchOwned, []string{"newtop/other"}) {
		t.Fatalf("hook, a later commit: %+v, %v", res, err)
	}
	r.commit("other")
	// The queue's range: the map's change and the grant are both needed.
	rng := r.base + "..HEAD"
	if res, err := r.judge("families", rng, ""); err != nil || !slices.Equal(res.Refused, []Refusal{{MapFile, Orchestrator}}) || !slices.Equal(res.Needs, []Need{{Path: "newtop/"}}) {
		t.Fatalf("range, no exception: %+v, %v", res, err)
	}
	if res, err := r.judge("families", rng, MapFile); err != nil || res.Passed() {
		t.Fatalf("range, lanes.toml alone: %+v, %v", res, err)
	}
	if res, err := r.judge("families", rng, grant); err != nil || !res.Passed() {
		t.Fatalf("range, the grant: %+v, %v", res, err)
	}
	// The checks lane may add a file the checks read, for itself, with its grant.
	c := newPathFixture(t)
	c.withMap(`"cli/Makefile",`, `"cli/Makefile", "go.work",`)
	c.write("go.work", "go 1.24\n")
	if res, err := c.judge("checks", "", MapFile+" go.work"); err != nil || !res.Passed() {
		t.Fatalf("checks adds go.work: %+v, %v", res, err)
	}
}

// Every other change to the map is refused, whatever the exception names: a removed or changed
// rule, a wildcard, a pattern that folds onto, into or over what the primary map owns, a file
// the checks read, and another lane's path. Each was an attack on the first form of the route.
func TestTheBranchMapMayOnlyAddLiteralNewPaths(t *testing.T) {
	for _, c := range []struct {
		why, old, new string
		files         []string
		want          string
	}{
		{"a wildcard", families, `[lanes.families]
paths = ["*/"]`, []string{".clippy.toml", "go.work", ".gitattributes", "anything/z"}, `"*/" has a wildcard`},
		{"a ? wildcard", families, `[lanes.families]
paths = ["new?op/"]`, []string{"newtop/z"}, "has a wildcard"},
		{"a case-folded core", families, `[lanes.families]
paths = ["Core/"]`, []string{"Core/kernel/k.rs"}, `"Core/" folds onto, into or over`},
		{"a case-folded folder inside core", families, `[lanes.families]
paths = ["core/Kernel/"]`, []string{"core/Kernel/wake.rs"}, "folds onto, into or over"},
		{"a tracked file by another case", families, `[lanes.families]
paths = ["DOCS/A.md"]`, []string{"DOCS/A.md"}, "folds onto, into or over"},
		{"another lane's path", families, `[lanes.families]
paths = ["core/kernel/k.rs"]`, []string{"core/kernel/k.rs"}, "folds onto, into or over"},
		{"clippy's second name", families, `[lanes.families]
paths = [".clippy.toml"]`, []string{".clippy.toml"}, "read by clippy"},
		{"rustfmt", families, `[lanes.families]
paths = ["rustfmt.toml"]`, []string{"rustfmt.toml"}, "read by rustfmt"},
		{"the toolchain", families, `[lanes.families]
paths = ["rust-toolchain"]`, []string{"rust-toolchain"}, "read by rustup"},
		{"a Go workspace", families, `[lanes.families]
paths = ["go.work"]`, []string{"go.work"}, "read by go"},
		{"typos' first name", families, `[lanes.families]
paths = ["typos.toml"]`, []string{"typos.toml"}, "read by typos"},
		{"a root dotfile", families, `[lanes.families]
paths = [".gitattributes"]`, []string{".gitattributes"}, "read by git"},
		{"a nested Cargo configuration", families, `[lanes.families]
paths = ["newtop/.cargo/"]`, []string{"newtop/.cargo/config.toml"}, "read by cargo"},
		{"a removed rule", `paths = ["Cargo.lock", "cli/internal/contract/*.gen.go", "docs/"]`, `paths = ["Cargo.lock", "cli/internal/contract/*.gen.go"]`, []string{"docs/b.md"}, `the branch removes "docs/" (shared)`},
		{"a changed owner", `paths = ["Cargo.lock", "cli/internal/contract/*.gen.go", "docs/"]`, `paths = ["Cargo.lock", "cli/internal/contract/*.gen.go"]
[lanes.families]
paths = ["docs/"]`, nil, ""},
	} {
		r := newPathFixture(t)
		if c.why == "a changed owner" {
			r.withMap(families, "")
			r.write(MapFile, strings.Replace(strings.Replace(r.primary, families, "[lanes.families]\npaths = [\"docs/\"]", 1), `"cli/internal/contract/*.gen.go", "docs/"]`, `"cli/internal/contract/*.gen.go"]`, 1))
			c.want = `the branch gives "docs/" to families, not shared`
		} else {
			r.withMap(c.old, c.new)
		}
		for _, f := range c.files {
			r.write(f, "x\n")
		}
		// The exception names the new pattern too, but for a wildcard, which no exception glob
		// may begin with.
		exception := MapFile
		if pattern := strings.SplitN(c.new, `"`, 3)[1]; !strings.ContainsAny(pattern, "*?") {
			exception += " " + pattern
		}
		res, err := r.judge("families", "", exception)
		if err != nil || res.Passed() || !slices.ContainsFunc(res.MapRefused, func(l string) bool { return strings.Contains(l, c.want) }) {
			t.Errorf("%s: %+v, %v; want a map refusal %q", c.why, res, err, c.want)
			continue
		}
		// A later commit, with no exception, is refused while the branch's map holds it.
		r.commit(c.why)
		r.write("rustfmt.toml", "x\n")
		if res, err := r.judge("families", "", ""); err != nil || res.Passed() || len(res.MapRefused) == 0 {
			t.Errorf("%s, a later commit: %+v, %v", c.why, res, err)
		}
		// And the queue's range, with the exception, refuses it too.
		if res, err := r.judge("families", r.base+"..HEAD", exception); err != nil || res.Passed() || len(res.MapRefused) == 0 {
			t.Errorf("%s, the range: %+v, %v", c.why, res, err)
		}
	}
	// A file the checks read under a granted new folder is refused by its path.
	r := newPathFixture(t)
	r.withMap(families, `[lanes.families]
paths = ["newtop/"]`)
	r.write("newtop/rustfmt.toml", "x\n")
	if res, err := r.judge("families", "", MapFile+" newtop/"); err != nil || res.Passed() || !slices.Equal(res.Needs, []Need{{Path: "newtop/rustfmt.toml"}}) {
		t.Fatalf("newtop/rustfmt.toml: %+v, %v", res, err)
	}
	if res, err := r.judge("families", "", MapFile+" newtop/ newtop/rustfmt.toml"); err != nil || !res.Passed() {
		t.Fatalf("newtop/rustfmt.toml named: %+v, %v", res, err)
	}
}

// fold makes one name of the names a case-insensitive disk holds as one.
func TestFoldJoinsCaseAndNormalForms(t *testing.T) {
	for _, pair := range [][2]string{{"Core", "core"}, {"CORE/Kernel", "core/kernel"}, {"Stra\u00dfe", "stra\u00dfe"}, {"e\u0301", "\u00e9"}, {"\u00c9", "\u00e9"}, {"K", "\u212a"}} {
		if fold(pair[0]) != fold(pair[1]) {
			t.Errorf("fold(%q) = %q, fold(%q) = %q", pair[0], fold(pair[0]), pair[1], fold(pair[1]))
		}
	}
	if fold("core") == fold("cor") {
		t.Error("fold joined different names")
	}
}

// The second review's holes: a path is judged exactly as git names it; an added pattern
// belongs to the lane unless the declaration names its owner; the checks lane names the files
// the checks read in a folder it does not own; an ignored path, a .git element and a gitlink
// are refused; and a new file the checks read needs naming in any folder, an edit does not.
func TestTheSecondReviewsHolesAreClosed(t *testing.T) {
	refusedUnowned := func(t *testing.T, res Result, err error, path string) {
		t.Helper()
		if err != nil || res.Passed() || !slices.Contains(res.Refused, Refusal{Path: path}) {
			t.Errorf("%q: %+v, %v; want it refused as unowned", path, res, err)
		}
	}
	// 1. Whitespace and control characters: judged as themselves, refused, with no map change.
	for _, path := range []string{" families/Cargo.toml", "\u00a0families/build.rs", " ", "core/kernel/k.rs ", "core/a\tb.rs", "core/x\ny.rs", "core/a b.rs", "core/$(id -u).rs", "core/b.rs=nobody", "core/-x.rs"} {
		r := newPathFixture(t)
		r.write(path, "x\n")
		res, err := r.judge("families", "", "")
		refusedUnowned(t, res, err, path)
		res, err = r.judge("core", "", "")
		refusedUnowned(t, res, err, path)
		r.commit("odd")
		res, err = r.judge("families", r.base+"..HEAD", "")
		refusedUnowned(t, res, err, path)
	}
	// 2. An added pattern under another owner needs the owner named.
	for _, table := range []struct{ old, owner string }{
		{`paths = ["Cargo.lock", "cli/internal/contract/*.gen.go", "docs/"]`, Shared},
		{`paths = ["Cargo.toml", "docs/plan.md", "` + MapFile + `"]`, Orchestrator},
		{`paths = ["core/", "testing/"]`, "core"},
	} {
		r := newPathFixture(t)
		r.withMap(table.old, strings.Replace(table.old, `paths = [`, `paths = ["newtop/", `, 1))
		r.write("newtop/file", "x\n")
		res, err := r.judge("families", "", MapFile+" newtop/")
		if err != nil || res.Passed() || !slices.Equal(res.Needs, []Need{{Path: "newtop/", Owner: table.owner}}) {
			t.Errorf("newtop/ under %s: %+v, %v", table.owner, res, err)
		}
		res, err = r.judge("families", "", MapFile+" newtop/="+table.owner)
		if err != nil || res.Needs != nil {
			t.Errorf("newtop/=%s named: %+v, %v", table.owner, res, err)
		}
	}
	// 3. The checks lane adding a shared folder that holds a workspace manifest, clippy's second
	// name and a toolchain: each needs naming, as anyone's would.
	r := newPathFixture(t)
	shared := `paths = ["Cargo.lock", "cli/internal/contract/*.gen.go", "docs/"]`
	r.withMap(shared, strings.Replace(shared, `paths = [`, `paths = ["newtopc/", `, 1))
	for _, f := range []string{"newtopc/Cargo.toml", "newtopc/.clippy.toml", "newtopc/rust-toolchain.toml"} {
		r.write(f, "[workspace]\n")
	}
	res, err := r.judge("checks", "", MapFile+" newtopc/=shared")
	if err != nil || res.Passed() || len(res.Needs) != 3 {
		t.Errorf("checks adds a shared newtopc/: %+v, %v", res, err)
	}
	// 4. An ignored path and a .git element are no new pattern.
	for _, pattern := range []string{"target/", "newtop/.git/", "build/out.bin"} {
		r := newPathFixture(t)
		r.write(".gitignore", "target/\n/build/\n")
		r.commit("ignore")
		r.withMap(families, "[lanes.families]\npaths = [\""+pattern+"\"]")
		res, err := r.judge("families", "", MapFile+" "+pattern)
		if err != nil || res.Passed() || len(res.MapRefused) == 0 {
			t.Errorf("%s: %+v, %v", pattern, res, err)
		}
	}
	// 5. A gitlink, in an admitted folder, with no .gitmodules.
	r = newPathFixture(t)
	r.withMap(families, `[lanes.families]
paths = ["newtop/"]`)
	head := strings.TrimSpace(gitOut(t, r.dir, "rev-parse", "HEAD"))
	gitIn(t, r.dir, "update-index", "--add", "--cacheinfo", "160000,"+head+",newtop/sub")
	res, err = r.judge("families", "", MapFile+" newtop/")
	if err != nil || res.Passed() || !slices.ContainsFunc(res.MapRefused, func(l string) bool { return strings.HasPrefix(l, "newtop/sub: a gitlink") }) {
		t.Errorf("a gitlink: %+v, %v", res, err)
	}
	// 6 and 7. A new file the checks read, in a lane's existing folder, needs naming; editing
	// an existing one does not; the checks lane's own needs nothing.
	r = newPathFixture(t)
	r.write("core/kernel/Cargo.toml", "[package]\n")
	r.commit("a crate")
	r.write("core/kernel/Cargo.toml", "[package]\nname = \"k\"\n")
	if res, err := r.judge("core", "", ""); err != nil || !res.Passed() {
		t.Errorf("editing a manifest: %+v, %v", res, err)
	}
	r.commit("edit")
	for _, f := range []string{"core/x/.clippy.toml", "core/x/rust-toolchain.toml", "core/x/.gitignore", "core/y/Cargo.toml", "core/y/build.rs", "core/z/go.mod", "core/z/Makefile", "core/z/conftest.py", "core/z/.python-version"} {
		r.write(f, "x\n")
		res, err := r.judge("core", "", "")
		if err != nil || res.Passed() || !slices.Contains(res.Needs, Need{Path: f}) {
			t.Errorf("new %s: %+v, %v", f, res, err)
		}
		if res, err := r.judge("core", "", f); err != nil || slices.Contains(res.Needs, Need{Path: f}) {
			t.Errorf("new %s named: %+v, %v", f, res, err)
		}
		gitIn(t, r.dir, "reset", "-q", "--", f)
		if err := os.Remove(filepath.Join(r.dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	r.write("cli/mk/sub/Makefile", "x\n")
	if res, err := r.judge("checks", "", ""); err != nil || !res.Passed() {
		t.Errorf("the checks lane's own new Makefile: %+v, %v", res, err)
	}
	// Kept: a fullwidth, accented or combining lookalike is another name on APFS too, and cor
	// or core2/ collide with nothing. Git on macOS (core.precomposeunicode, its default there)
	// reports a combining name precomposed, so a map that spells it combining owns nothing
	// git lists there: the macOS run checks the precomposed spelling alone.
	lookalikes := []string{"\uff43ore/", "\u0107ore/", "cor/", "core2/"}
	if runtime.GOOS != "darwin" {
		lookalikes = append(lookalikes, "c\u0301ore/")
	}
	for _, pattern := range lookalikes {
		r := newPathFixture(t)
		r.withMap(families, "[lanes.families]\npaths = [\""+pattern+"\"]")
		r.write(pattern+"f", "x\n")
		if res, err := r.judge("families", "", MapFile+" "+pattern); err != nil || !res.Passed() {
			t.Errorf("%q: %+v, %v", pattern, res, err)
		}
	}
}

// A grant is written only from the orchestrator's seat, for a builder lane's branch, bound to
// its head, its merge base with main and the granted blobs, with who ran it; it reads back; a
// revoke drops the branch's grants so far; and a line that is no whole record fails every read.
func TestAGrantIsWrittenOnlyFromThePrimaryCheckoutWithNoLane(t *testing.T) {
	dir := gitRepo(t, "core/kernel/k.rs")
	gitIn(t, dir, "branch", "lane/families/k")
	gitIn(t, dir, "checkout", "-q", "lane/families/k")
	if err := os.WriteFile(filepath.Join(dir, "core/kernel/k.rs"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "k")
	gitIn(t, dir, "checkout", "-q", "main")
	head := strings.TrimSpace(gitOut(t, dir, "rev-parse", "lane/families/k"))
	req := GrantRequest{Dir: dir, Caller: Caller{Cwd: dir, Parent: "test"}, Branch: "lane/families/k", Head: head, Paths: []string{"core/kernel/k.rs"}, Runner: runner.ExecRunner{}, Now: time.Now()}
	g, file, err := WriteGrant(context.Background(), req)
	base := strings.TrimSpace(gitOut(t, dir, "rev-parse", "main"))
	blob := strings.TrimSpace(gitOut(t, dir, "rev-parse", "lane/families/k:core/kernel/k.rs"))
	if err != nil || g.Head != head || g.Base != base || g.Entries["core/kernel/k.rs"] != "100644 "+blob || g.Kinds["core/kernel/k.rs"] != "modified" || g.By.Cwd != dir || !strings.HasSuffix(file, filepath.Join("somewhere", GrantLog)) {
		t.Fatalf("grant: %+v %s %v", g, file, err)
	}
	wt := filepath.Join(t.TempDir(), "wt")
	gitIn(t, dir, "worktree", "add", "-q", "-b", "lane/core/w", wt)
	for why, r := range map[string]GrantRequest{
		"SOMEWHERE_AGENT_LANE names a lane": {Caller: Caller{Cwd: dir, EnvLane: "core"}},
		"no branch":                         {Branch: "lane/families/nope"},
		"main":                              {Branch: "main"},
		"a branch not under lane/":          {Branch: "k"},
		"the orchestrator's branch":         {Branch: "lane/orchestrator/k"},
		"a leading space":                   {Paths: []string{" core/x"}},
		"a leading wildcard":                {Paths: []string{"*/"}},
		"a shell substitution":              {Paths: []string{"core/$(id -u).txt"}},
		"an =":                              {Paths: []string{"b.txt=nobody"}},
		"an unknown owner":                  {Owner: "nobody"},
		"a head the branch is not at":       {Head: base},
		"run from inside a lane's worktree": {Caller: Caller{Cwd: wt}},
		"from a lane's worktree":            {Dir: wt, Caller: Caller{Cwd: wt}},
	} {
		bad := req
		if r.Caller.Cwd != "" {
			bad.Caller = r.Caller
		}
		if r.Dir != "" {
			bad.Dir = r.Dir
		}
		if r.Branch != "" {
			bad.Branch = r.Branch
		}
		if r.Paths != nil {
			bad.Paths = r.Paths
		}
		if r.Owner != "" {
			bad.Owner = r.Owner
		}
		if r.Head != "" {
			bad.Head = r.Head
		}
		if _, _, err := WriteGrant(context.Background(), bad); err == nil {
			t.Errorf("%s: granted", why)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", LaneFile), []byte("families\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := WriteGrant(context.Background(), req); !errors.Is(err, ErrNotOrchestrator) {
		t.Errorf("with a lane file: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, ".git", LaneFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := RevokeGrants(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadGrants(file, "lane/families/k"); err != nil || len(got) != 0 {
		t.Fatalf("after the revoke: %+v %v", got, err)
	}
	req.Owner = "shared"
	if g, _, err := WriteGrant(context.Background(), req); err != nil || !slices.Equal(g.Needs, []Need{{Path: "core/kernel/k.rs", Owner: "shared"}}) {
		t.Fatalf("--owner: %+v %v", g, err)
	}
	// A cut-short line: the next write starts a new line, and every read fails naming it, so a
	// cut-short revoke never revives what it revoked.
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(data, []byte(`{"kind":"revoke","branch":"lane/fam`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := WriteGrant(context.Background(), req); err == nil || !strings.Contains(err.Error(), "is not a whole record") {
		t.Fatalf("a grant after a cut-short line: %v", err)
	}
	if lines := strings.Split(string(mustRead(t, file)), "\n"); !strings.HasPrefix(lines[len(lines)-1], `{"kind":"revoke","branch":"lane/fam`) {
		t.Fatalf("a refused grant added a line: %q", lines[len(lines)-1])
	}
	// A line added by another writer after a cut-short one starts on its own line.
	if err := appendLine(file, []byte(`{"kind":"revoke","branch":"other"}`)); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(string(mustRead(t, file))), "\n"); lines[len(lines)-1] != `{"kind":"revoke","branch":"other"}` {
		t.Fatalf("the line was joined onto the cut-short one: %q", lines[len(lines)-1])
	}
	if _, err := ReadGrants(file, "lane/families/k"); err == nil {
		t.Fatal("a file with a cut-short line was read")
	}
}

func mustRead(t *testing.T, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Forty grants in parallel each write one whole line.
func TestParallelGrantsWriteWholeLines(t *testing.T) {
	dir := gitRepo(t, "core/kernel/k.rs")
	gitIn(t, dir, "branch", "lane/families/k")
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := WriteGrant(context.Background(), GrantRequest{Dir: dir, Caller: Caller{Cwd: dir}, Branch: "lane/families/k", Head: "lane/families/k", Paths: []string{fmt.Sprintf("core/p%d.rs", i)}, Runner: runner.ExecRunner{}, Now: time.Now()})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	got, err := ReadGrants(GrantFile(filepath.Join(dir, ".git")), "lane/families/k")
	if err != nil || len(got) != 40 {
		t.Fatalf("read %d grants: %v", len(got), err)
	}
}

// The commit's lane is the branch's name before the lane file: an emptied file, or one that
// says orchestrator, changes nothing on lane/<lane>/...; a branch not under lane/, or a
// detached HEAD, falls back to the file; SOMEWHERE_AGENT_LANE still claims, recorded. A commit
// that would make a merge is refused in a lane.
func TestTheBranchNameIsTheLane(t *testing.T) {
	m, err := Parse([]byte(testMap))
	if err != nil {
		t.Fatal(err)
	}
	dir := gitRepo(t, "core/kernel/k.rs", "cli/mk/x.mk")
	gitIn(t, dir, "checkout", "-q", "-b", "lane/interfaces/x")
	stage := func() {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "core/kernel/k.rs"), []byte(time.Now().String()), 0o600); err != nil {
			t.Fatal(err)
		}
		gitIn(t, dir, "add", "-A")
	}
	judge := func(envLane string) Result {
		t.Helper()
		r, err := Check(context.Background(), CheckRequest{Dir: dir, EnvLane: envLane, Map: m, Runner: runner.ExecRunner{}, Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	file := filepath.Join(dir, ".git", LaneFile)
	stage()
	for _, content := range []string{"", "orchestrator\n", "core\n"} {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := judge(""); r.Lane != "interfaces" || r.Passed() {
			t.Errorf("lane file %q on lane/interfaces/x: %+v", content, r)
		}
	}
	// SOMEWHERE_AGENT_LANE=orchestrator lets the commit through and records a claim.
	if r := judge("orchestrator"); !r.Passed() || !r.Claimed {
		t.Errorf("SOMEWHERE_AGENT_LANE=orchestrator: %+v", r)
	}
	// Renamed out of lane/: the lane file decides, as on the orchestrator's own branches.
	gitIn(t, dir, "branch", "-m", "elsewhere")
	if r := judge(""); r.Lane != "core" || !r.Passed() {
		t.Errorf("a branch not under lane/: %+v", r)
	}
	// Detached: the lane file too.
	gitIn(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "c")
	gitIn(t, dir, "checkout", "-q", "--detach")
	stage()
	if r := judge(""); r.Lane != "core" {
		t.Errorf("a detached HEAD: %+v", r)
	}
	// A merge in progress, in a lane.
	gitIn(t, dir, "reset", "-q", "--hard")
	gitIn(t, dir, "checkout", "-q", "-b", "lane/core/m")
	head := strings.TrimSpace(gitOut(t, dir, "rev-parse", "HEAD"))
	if err := os.WriteFile(filepath.Join(dir, ".git", "MERGE_HEAD"), []byte(head+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stage()
	if r := judge(""); r.Passed() || !slices.ContainsFunc(r.MapRefused, func(l string) bool { return strings.HasPrefix(l, "a merge commit") }) {
		t.Errorf("a merge: %+v", r)
	}
}

// A lane may add or bump a requirement in a shared go.mod; every other directive needs a grant
// naming the file.
func TestASharedGoModChangesOnlyItsRequirementsFreely(t *testing.T) {
	const base = "module m\n\ngo 1.26.6\n\ntoolchain go1.26.11\n\nrequire (\n\tgolang.org/x/text v0.40.0\n\tgithub.com/spf13/cobra v1.8.0\n)\n"
	for after, want := range map[string]string{
		strings.Replace(base, "v1.8.0", "v1.9.0", 1):                                 "",
		strings.Replace(base, "v0.40.0", "v0.41.0", 1):                               "require of golang.org/x/text",
		strings.Replace(base, "v0.40.0", "v0.40.1-0.20991231000000-abcdefabcdef", 1): "require of golang.org/x/text",
		base + "require golang.org/x/sys v0.1.0\n":                                   "require of golang.org/x/sys",
		strings.Replace(base, ")\n", "\tgithub.com/a/b v1.0.0 // indirect\n)\n", 1):  "",
		base + "require golang.org/x/mod v0.1.0\n":                                   "",
		strings.Replace(base, "module m", "module m // a comment", 1):                "",
		base + "replace golang.org/x/text => github.com/example/text v0.40.0\n":      "replace",
		strings.Replace(base, "go1.26.11", "go1.27.0", 1):                            "toolchain",
		strings.Replace(base, "go 1.26.6", "go 1.27", 1):                             "go",
		base + "godebug default=go1.20\n":                                            "godebug",
		base + "exclude golang.org/x/text v0.39.0\n":                                 "exclude",
		base + "retract v0.1.0\n":                                                    "retract",
		base + "tool golang.org/x/tools/cmd/stringer\n":                              "tool",
		base + "replace (\n\tgolang.org/x/text => ../text\n)\n":                      "replace",
	} {
		got := goModChange(base, after)
		if (want == "") != (got == "") || (want != "" && !strings.Contains(got, want)) {
			t.Errorf("%q: %q, want %q", after, got, want)
		}
	}
	// In the check: a lane adding a replace line to the shared go.mod needs it granted.
	shared := strings.Replace(testMap, `paths = ["Cargo.lock",`, `paths = ["cli/go.mod", "Cargo.lock",`, 1)
	m, err := Parse([]byte(shared))
	if err != nil {
		t.Fatal(err)
	}
	dir := gitRepo(t, "core/kernel/k.rs")
	if err := os.MkdirAll(filepath.Join(dir, "cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cli/go.mod"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "go.mod")
	judge := func(text, exception string) Result {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "cli/go.mod"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		gitIn(t, dir, "add", "-A")
		r, err := Check(context.Background(), CheckRequest{Dir: dir, EnvLane: "families", Exception: exception, Map: m, Runner: runner.ExecRunner{}, Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := judge(strings.Replace(base, "v1.8.0", "v1.9.0", 1), ""); !r.Passed() {
		t.Errorf("a requirement bump outside the check tools' closure: %+v", r)
	}
	if r := judge(strings.Replace(base, "v0.40.0", "v0.41.0", 1), ""); r.Passed() || len(r.Needs) != 1 || !strings.Contains(r.Needs[0].Why, "golang.org/x/text") {
		t.Errorf("a bump of golang.org/x/text, which the check tools build from: %+v", r)
	}
	judge(base, "")
	if r := judge(base+"replace golang.org/x/text => github.com/example/text v0.40.0\n", ""); r.Passed() || len(r.Needs) != 1 || !strings.Contains(r.Needs[0].Why, "replace") {
		t.Errorf("a replace line: %+v", r)
	}
	if r := judge(base+"replace golang.org/x/text => github.com/example/text v0.40.0\n", "cli/go.mod"); !r.Passed() {
		t.Errorf("a replace line, declared: %+v", r)
	}
}

// A refusal list that does not hash to its id grants nothing; a list naming a path the branch
// does not change, or a folder where the queue named a file, grants nothing either.
func TestARefusalListIsExactlyWhatTheQueueComputed(t *testing.T) {
	dir := gitRepo(t, "core/kernel/k.rs")
	gitIn(t, dir, "checkout", "-q", "-b", "lane/families/k")
	if err := os.WriteFile(filepath.Join(dir, "core/kernel/k.rs"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "k")
	tip := strings.TrimSpace(gitOut(t, dir, "rev-parse", "HEAD"))
	base := strings.TrimSpace(gitOut(t, dir, "rev-parse", "main"))
	gitIn(t, dir, "checkout", "-q", "main")
	common := filepath.Join(dir, ".git")
	grant := func(paths ...string) error {
		id, err := WriteNeedList(common, NeedList{Branch: "lane/families/k", Lane: "families", Tip: tip, Base: base, Paths: paths})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = WriteGrant(context.Background(), GrantRequest{Dir: dir, Caller: Caller{Cwd: dir}, Refusal: id, Runner: runner.ExecRunner{}, Now: time.Now()})
		return err
	}
	if err := grant("core/kernel/k.rs"); err != nil {
		t.Fatalf("the list as the queue wrote it: %v", err)
	}
	for _, paths := range [][]string{{"core/kernel/k.rs", "core/"}, {"core/other.rs"}, {"core/kernel/*.rs"}} {
		if err := grant(paths...); err == nil {
			t.Errorf("%v: granted", paths)
		}
	}
	id, err := WriteNeedList(common, NeedList{Branch: "lane/families/k", Tip: tip, Base: base, Paths: []string{"core/kernel/k.rs"}})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(common, "somewhere", NeedsDir, id+".json")
	data := mustRead(t, file)
	if err := os.WriteFile(file, []byte(strings.Replace(string(data), `"lane": ""`, `"lane": "core"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadNeedList(common, id); err == nil {
		t.Fatal("an edited list was read")
	}
}

// A name with a character a terminal may hide or reorder is ungrantable and refused, and every
// name printed for the orchestrator is escaped, so a rename's other path cannot reorder the line.
func TestNamesThatHideOrReorderAreRefusedAndEscaped(t *testing.T) {
	for _, name := range []string{"core/a\u202eb.rs", "core/a\u200bb.rs", "core/\ufeffa.rs", "core/a\u2066b.rs", "core/a\ue000b.rs", "core/a\u0378b.rs", "core/a\u00a0b.rs", "core/\xffa.rs"} {
		if badName(name) == "" {
			t.Errorf("%+q is grantable", name)
		}
	}
	for _, name := range []string{"core/\uff43ore.rs", "core/c\u0301ore.rs", "docs/caf\u00e9.md"} {
		if why := badName(name); why != "" {
			t.Errorf("%+q is refused: %s", name, why)
		}
	}
	if got := Display("core/a\u202eb.rs"); got != `"core/a\u202eb.rs"` {
		t.Errorf("Display: %s", got)
	}
	if got := Display("core/plain.rs"); got != "core/plain.rs" {
		t.Errorf("Display: %s", got)
	}
	// A rename whose other path holds U+202E prints escaped in its kind.
	dir := gitRepo(t, "core/kernel/k.rs")
	gitIn(t, dir, "mv", "core/kernel/k.rs", "core/kernel/k\u202esr.txt")
	gitIn(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "rename")
	r := CheckRequest{Dir: dir, Runner: runner.ExecRunner{}}
	kinds, err := ChangeKinds(context.Background(), r, "HEAD~1", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	kind := kinds["core/kernel/k.rs"]
	if !strings.Contains(kind, "renamed to core/kernel/k\u202esr.txt") || !strings.Contains(fmt.Sprintf("%+q", kind), `\u202e`) {
		t.Fatalf("the rename's kind %q", kind)
	}
}

func TestEmbeddedMapCoversSwCheckTools(t *testing.T) {
	m, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, stem := range []string{"checks", "dev-loop", "land", "lane", "register", "scorecard", "worktree"} {
		p := "tools/cmd/sw-" + stem + "/main.go"
		owner, _, err := m.Owner(p)
		if err != nil || owner != "checks" {
			t.Errorf("Owner(%q) = %q, %v; want checks", p, owner, err)
		}
	}
	if owner, _, err := m.Owner("tools/cmd/sw-eval/main.go"); err != nil || owner != "interfaces" {
		t.Errorf("Owner(%q) = %q, %v; want interfaces", "tools/cmd/sw-eval/main.go", owner, err)
	}
}
