package landqueue

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/tools/internal/lane"
)

// verdictJSON is a line forge-lane check --json prints.
func verdictJSON(t *testing.T, passed bool, laneName string, refused ...string) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"passed": passed, "lane": laneName, "refused": append([]string{}, refused...), "ratchet": []string{}})
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

// stubLaneCheck answers as forge-lane check --range --json does: it refuses every path under
// core/ for a lane other than core, exit 1 with the JSON verdict, and counts its runs.
func stubLaneCheck(t *testing.T, f *fixture, runs *int) LaneCheckFunc {
	t.Helper()
	return func(_ context.Context, primary, worktree, laneName, rng string, _ io.Writer) (LaneVerdict, error) {
		*runs++
		if primary != f.primary {
			t.Errorf("ran in %s, not the primary checkout", primary)
		}
		base, head, _ := strings.Cut(rng, "..")
		var refused []string
		for p := range strings.SplitSeq(f.git(worktree, "diff", "--name-only", base, head), "\n") {
			if strings.HasPrefix(p, "core/") && laneName != "core" {
				refused = append(refused, p)
			}
		}
		var v LaneVerdict
		if err := json.Unmarshal([]byte(verdictJSON(t, len(refused) == 0, laneName, refused...)), &v); err != nil {
			t.Fatal(err)
		}
		if len(refused) > 0 {
			v.Code = 1
		}
		return v, nil
	}
}

// laneBranch makes the branch lane/<laneName>/<name>, or name with no lane, in a worktree
// with the lane file worktree-add writes, and one commit that changes core/kernel.rs and
// ui.txt. It answers the worktree.
func (f *fixture) laneBranch(name, laneName string) string {
	f.t.Helper()
	dir := filepath.Join(f.root, name)
	f.git(f.primary, "worktree", "add", "-q", "-b", branchOf(name, laneName), dir, "main")
	if err := os.MkdirAll(filepath.Join(dir, "core"), 0o750); err != nil {
		f.t.Fatal(err)
	}
	f.commit(dir, "feat: "+name, map[string]string{"core/kernel.rs": "// " + name + "\n", "ui.txt": name + "\n"})
	if laneName != "" {
		gitDir := f.git(dir, "rev-parse", "--absolute-git-dir")
		if err := os.WriteFile(filepath.Join(gitDir, "sw-lane"), []byte(laneName+"\n"), 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
	return dir
}

// branchOf is the branch laneBranch makes.
func branchOf(name, laneName string) string {
	if laneName == "" {
		return name
	}
	return "lane/" + laneName + "/" + name
}

// kb is the interfaces lane's branch the lane tests land.
const kb = "lane/interfaces/k"

func TestALaneBranchWithAForeignPathIsRefusedAndRestored(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dir := f.laneBranch("k", "interfaces")
	orig := f.git(dir, "rev-parse", "HEAD")
	f.commit(f.primary, "docs: main moves", map[string]string{"main.txt": "m\n"})
	main := f.rev("main")
	q := f.queue(passing)
	var runs int
	q.LaneCheck = stubLaneCheck(t, f, &runs)
	rec, err := q.Land(t.Context(), kb, Smoke)
	if rec.Result != LaneRefused || err == nil || !strings.Contains(err.Error(), "core/kernel.rs") {
		t.Fatalf("land %+v, %v", rec, err)
	}
	if f.git(dir, "rev-parse", "HEAD") != orig || f.rev("main") != main {
		t.Fatal("the refused branch or main moved")
	}
	if r := f.records(); len(r) != 1 || r[0].Result != LaneRefused || !strings.Contains(r[0].Detail, "core/kernel.rs") {
		t.Fatalf("records %+v", r)
	}
}

// grant records the orchestrator's grant for branch from the fixture's primary checkout, as
// make lane-grant does.
func (f *fixture) grant(branch, owner string, paths ...string) {
	f.t.Helper()
	if _, _, err := lane.WriteGrant(f.t.Context(), lane.GrantRequest{Dir: f.primary, Caller: lane.Caller{Cwd: f.primary}, Branch: branch, Head: f.rev("refs/heads/" + branch), Owner: owner, Paths: paths, Runner: runner.ExecRunner{}, Now: time.Now()}); err != nil {
		f.t.Fatal(err)
	}
}

// A path outside the lane lands only with the orchestrator's grant: not by a builder's request,
// however it got into the request log, nor by a grant for another branch or path, an old
// branch of the same name, or a grant older than the work it would cover. The refusal names
// the command that grants what the branch needs.
func TestAForeignPathLandsOnlyWithAGrant(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		why   string
		setup func(f *fixture, dir string)
		lands bool
	}{
		{"a grant naming the path", func(f *fixture, _ string) { f.grant(kb, "", "core/kernel.rs") }, true},
		{"a grant naming its folder", func(f *fixture, _ string) { f.grant(kb, "", "core/") }, true},
		{"a request in the log, hand-appended", func(f *fixture, _ string) {
			s := state{f.state()}
			if err := os.MkdirAll(s.dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := s.appendJSON(lane.ExceptionLog, lane.Record{Kind: lane.KindException, Lane: "interfaces", Globs: []string{"core/kernel.rs"}, Paths: []string{"core/kernel.rs"}, Branch: kb, Time: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"a grant for branch A used by branch B", func(f *fixture, dir string) {
			f.git(dir, "branch", "lane/interfaces/a")
			f.grant("lane/interfaces/a", "", "core/kernel.rs")
		}, false},
		{"a grant naming another path", func(f *fixture, _ string) { f.grant(kb, "", "core/kernel.rs.bak") }, false},
		{"a revoked grant", func(f *fixture, _ string) {
			f.grant(kb, "", "core/kernel.rs")
			if _, err := lane.RevokeGrants(t.Context(), lane.GrantRequest{Dir: f.primary, Caller: lane.Caller{Cwd: f.primary}, Branch: kb, Runner: runner.ExecRunner{}, Now: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"a recreated branch", func(f *fixture, dir string) {
			f.grant(kb, "", "core/kernel.rs")
			f.git(dir, "reset", "-q", "--hard", "main")
			if err := os.MkdirAll(filepath.Join(dir, "core"), 0o750); err != nil {
				t.Fatal(err)
			}
			f.commit(dir, "feat: k again", map[string]string{"core/kernel.rs": "// again\n"})
		}, false},
		{"a grant whose commit is not an ancestor", func(f *fixture, dir string) {
			f.grant(kb, "", "core/kernel.rs")
			f.git(dir, "commit", "-q", "--amend", "-m", "feat: k, amended")
		}, false},
		{"new work after the grant", func(f *fixture, dir string) {
			f.grant(kb, "", "core/kernel.rs")
			f.commit(dir, "more", map[string]string{"core/kernel.rs": "// more\n"})
		}, false},
		{"new work after the grant, granted again", func(f *fixture, dir string) {
			f.grant(kb, "", "core/kernel.rs")
			f.commit(dir, "more", map[string]string{"core/kernel.rs": "// more\n"})
			f.grant(kb, "", "core/kernel.rs")
		}, true},
		{"lane work after the grant", func(f *fixture, dir string) {
			f.grant(kb, "", "core/kernel.rs")
			f.commit(dir, "more", map[string]string{"ui.txt": "more\n"})
		}, true},
	} {
		f := newFixture(t)
		dir := f.laneBranch("k", "interfaces")
		c.setup(f, dir)
		q := f.queue(passing)
		var runs int
		q.LaneCheck = stubLaneCheck(t, f, &runs)
		rec, err := q.Land(t.Context(), kb, Smoke)
		if (rec.Result == Landed) != c.lands {
			t.Fatalf("%s: land %+v, %v", c.why, rec, err)
		}
		if !c.lands && (rec.Result != LaneRefused || !strings.Contains(err.Error(), `"core/kernel.rs"`) || !strings.Contains(err.Error(), "make lane-grant NEED=")) {
			t.Fatalf("%s: %s, %v; want lane-refused naming the grant command", c.why, rec.Result, err)
		}
	}
}

func TestNoLaneAndTheOrchestratorAreNotChecked(t *testing.T) {
	t.Parallel()
	for _, laneName := range []string{"", lane.Orchestrator} {
		f := newFixture(t)
		f.laneBranch("k", laneName)
		q := f.queue(passing)
		var runs int
		q.LaneCheck = stubLaneCheck(t, f, &runs)
		rec, err := q.Land(t.Context(), branchOf("k", laneName), Smoke)
		if err != nil || rec.Result != Landed || runs != 0 || rec.NotLaneChecked == "" || !strings.Contains(f.out.String(), "not lane-checked: ") {
			t.Fatalf("lane %q: land %+v, %v, %d lane checks\n%s", laneName, rec, err, runs, f.out)
		}
		if r := f.records(); r[0].NotLaneChecked == "" {
			t.Fatalf("lane %q: the record says nothing of the unchecked land: %+v", laneName, r[0])
		}
	}
}

// ForgeLaneCheck against a forge-lane that prints the real JSON and exits with the real codes,
// run with go run from the primary checkout's cli/: exit 0 lands, exit 1 refuses exactly the
// paths it lists, exit 3 and a primary checkout without forge-lane fail the land as lane-error.
func TestTheLandReadsForgeLanesVerdictAndFailsWhenItCannotJudge(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		why    string
		main   string // the fake forge-lane's main body; empty: no forge-lane
		result Result
	}{
		{"passed", `os.Stdout.WriteString(` + "`" + `{"passed":true,"lane":"interfaces","refused":[],"ratchet":[]}` + "`" + ` + "\n"); os.Exit(0)`, Landed},
		{"refused", `os.Stdout.WriteString(` + "`" + `{"passed":false,"lane":"interfaces","refused":["core/kernel.rs"],"ratchet":[]}` + "`" + ` + "\n"); os.Stderr.WriteString("lane: may not change core/kernel.rs, ui.txt\n"); os.Exit(1)`, LaneRefused},
		{"could not judge", `os.Stderr.WriteString("forge-lane: git failed\n"); os.Exit(3)`, LaneError},
		{"could not judge, and says why", `os.Stdout.WriteString(` + "`" + `{"passed":false,"error":"newtop/file: no owner in lanes.toml"}` + "`" + ` + "\n"); os.Exit(3)`, LaneError},
		{"exit 1 without a verdict", `os.Stderr.WriteString("ui.txt\n"); os.Exit(1)`, LaneError},
		{"no forge-lane", "", LaneError},
	} {
		f := newFixture(t)
		if c.main != "" {
			cmd := filepath.Join(f.primary, "tools", "cmd", "sw-lane")
			if err := os.MkdirAll(cmd, 0o750); err != nil {
				t.Fatal(err)
			}
			f.write(filepath.Join(f.primary, "tools"), map[string]string{"go.mod": "module fake\n\ngo 1.24\n"})
			f.write(cmd, map[string]string{"main.go": "package main\n\nimport \"os\"\n\nfunc main() { " + c.main + " }\n"})
			// The queue builds sw-lane from the primary checkout's committed tree.
			copyCheckTool(t, f)
			f.git(f.primary, "add", "-A")
			f.git(f.primary, "commit", "-q", "-m", "a fake sw-lane")
		}
		f.laneBranch("k", "interfaces")
		q := f.queue(passing)
		q.LaneCheck = ForgeLaneCheck
		rec, err := q.Land(t.Context(), kb, Smoke)
		if rec.Result != c.result {
			t.Fatalf("%s: land %+v, %v\n%s", c.why, rec, err, f.out)
		}
		if c.why == "could not judge, and says why" && !strings.Contains(err.Error(), "no owner in lanes.toml") {
			t.Fatalf("%s: %v", c.why, err)
		}
		if c.result == LaneRefused && (!strings.Contains(err.Error(), "core/kernel.rs") || strings.Contains(err.Error(), "ui.txt")) {
			t.Fatalf("%s: refused %v, want core/kernel.rs alone", c.why, err)
		}
	}
}

// laneMap is the primary checkout's lanes.toml in the branch-map tests.
const laneMap = `[lanes.core]
paths = ["core/"]
[lanes.checks]
paths = ["lint/"]
[lanes.families]
paths = []
[lanes.providers]
paths = []
[lanes.interfaces]
paths = []
[lanes.scenarios]
paths = []
[shared]
paths = ["a.txt", "b.txt"]
[orchestrator]
paths = ["tools/internal/lane/lanes.toml"]
`

// inProcessLaneCheck judges as forge-lane check --range --json does, in this process: with the
// map in the primary checkout's working tree, as the tool built there embeds it, and the same
// verdict and exit codes; a check that cannot judge is an error, which the queue takes as
// forge-lane's exit 3.
func inProcessLaneCheck(t *testing.T) LaneCheckFunc {
	t.Helper()
	return func(ctx context.Context, primary, worktree, laneName, rng string, _ io.Writer) (LaneVerdict, error) {
		text, err := os.ReadFile(filepath.Join(primary, lane.MapFile))
		if err != nil {
			return LaneVerdict{}, err
		}
		m, err := lane.Parse(text)
		if err != nil {
			return LaneVerdict{}, err
		}
		r, err := lane.Check(ctx, lane.CheckRequest{Dir: worktree, Range: rng, Lane: laneName, Map: m, Runner: runner.ExecRunner{}, Now: time.Now()})
		if err != nil {
			// forge-lane exits 3; the queue fails the land as lane-error either way.
			return LaneVerdict{}, err
		}
		v := LaneVerdict{Passed: r.Passed(), Lane: r.Lane, Ratchet: r.Ratchet, Map: r.MapRefused, Needs: r.Needs}
		for _, refusal := range r.Refused {
			if refusal.Owner == "" {
				v.Unowned = append(v.Unowned, refusal.Path)
			} else {
				v.Refused = append(v.Refused, refusal.Path)
			}
		}
		if !v.Passed {
			v.Code = 1
		}
		return v, nil
	}
}

// A builder's branch (families) that adds a new top-level folder with its owner line in its
// lanes.toml lands when the orchestrator's grant names lanes.toml and the new folder; it is
// refused when the grant names lanes.toml alone, or there is none, or the grant came before the
// pattern; a pattern under another owner needs that owner granted; and a branch map that takes
// another lane's path, adds a wildcard or adds a file the checks read is refused whatever the
// grant names (development-loop-plan.md, "Waiting for the owner", item 28).
func TestANewTopLevelPathLandsOnlyWithItsNamedGrant(t *testing.T) {
	t.Parallel()
	adds := func(table, patterns string) string {
		return strings.Replace(laneMap, "[lanes."+table+"]\npaths = []", "[lanes."+table+"]\npaths = ["+patterns+"]", 1)
	}
	toShared := strings.Replace(laneMap, `paths = ["a.txt", "b.txt"]`, `paths = ["a.txt", "b.txt", "newtop/"]`, 1)
	newFolder := map[string]string{lane.MapFile: adds("families", `"newtop/"`), "newtop/file": "x\n"}
	for _, c := range []struct {
		why     string
		files   map[string]string
		grant   []string
		owner   string
		later   map[string]string // a commit after the grant
		result  Result
		refused string
	}{
		{"a new folder, granted by name", newFolder, []string{lane.MapFile, "newtop/"}, "", nil, Landed, ""},
		{"a new folder, lanes.toml alone", newFolder, []string{lane.MapFile}, "", nil, LaneRefused, "newtop/"},
		{"a new folder, no grant", newFolder, nil, "", nil, LaneRefused, `"newtop/"`},
		{"a shared folder, granted with --owner", map[string]string{lane.MapFile: toShared, "newtop/file": "x\n"}, []string{lane.MapFile, "newtop/"}, "shared", nil, Landed, ""},
		{"a shared folder, its pattern alone granted", map[string]string{lane.MapFile: toShared, "newtop/file": "x\n"}, []string{"newtop/"}, "shared", nil, LaneRefused, lane.MapFile},
		{"a shared folder, granted as the lane's", map[string]string{lane.MapFile: toShared, "newtop/file": "x\n"}, []string{lane.MapFile, "newtop/"}, "", nil, LaneRefused, "newtop/=shared"},
		{"an early grant for a later pattern", map[string]string{lane.MapFile: laneMap + "# a comment\n"}, []string{lane.MapFile, "newtop4/"}, "",
			map[string]string{lane.MapFile: adds("families", `"newtop4/"`), "newtop4/file": "x\n"}, LaneRefused, lane.MapFile},
		{"a new folder and no owner line", map[string]string{"newtop/file": "x\n"}, []string{lane.MapFile, "newtop/"}, "", nil, LaneError, ""},
		{"another lane's path", map[string]string{lane.MapFile: adds("families", `"core/kernel.rs"`), "core/kernel.rs": "taken\n"}, []string{lane.MapFile, "core/kernel.rs"}, "", nil, LaneRefused, "folds onto, into or over"},
		{"a wildcard", map[string]string{lane.MapFile: adds("families", `"*/"`), "newtop/file": "x\n"}, []string{lane.MapFile}, "", nil, LaneRefused, "has a wildcard"},
		{"clippy's second name", map[string]string{lane.MapFile: adds("families", `".clippy.toml"`), ".clippy.toml": "x\n"}, []string{lane.MapFile, ".clippy.toml"}, "", nil, LaneRefused, "read by clippy"},
		{"a name with a leading space", map[string]string{" families/Cargo.toml": "x\n"}, []string{"families/"}, "", nil, LaneRefused, "no pattern of"},
	} {
		f := newFixture(t)
		for _, d := range []string{filepath.Dir(lane.MapFile), "core"} {
			if err := os.MkdirAll(filepath.Join(f.primary, d), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		f.commit(f.primary, "the map", map[string]string{lane.MapFile: laneMap, "core/kernel.rs": "k\n"})
		dir := filepath.Join(f.root, "k")
		f.git(f.primary, "worktree", "add", "-q", "-b", "lane/families/k", dir, "main")
		for _, d := range []string{"newtop", "newtop4", " families"} {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		f.commit(dir, "feat: k", c.files)
		gitDir := f.git(dir, "rev-parse", "--absolute-git-dir")
		if err := os.WriteFile(filepath.Join(gitDir, "sw-lane"), []byte("families\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if c.grant != nil {
			f.grant("lane/families/k", c.owner, c.grant...)
		}
		if c.later != nil {
			f.commit(dir, "later", c.later)
		}
		q := f.queue(passing)
		q.LaneCheck = inProcessLaneCheck(t)
		rec, err := q.Land(t.Context(), "lane/families/k", Smoke)
		if rec.Result != c.result || (c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused))) {
			t.Fatalf("%s: land %+v, %v\n%s", c.why, rec, err, f.out)
		}
		if c.result == Landed && f.git(f.primary, "show", "main:newtop/file") != "x" {
			t.Fatalf("%s: main lacks newtop/file", c.why)
		}
	}
}

// A grant names a path outside the lane by its globs, and a need only by its exact token.
func TestAGrantNamesPathsByGlobAndNeedsExactly(t *testing.T) {
	t.Parallel()
	g := lane.Grant{Paths: []string{"core/", "x/Cargo.toml"}, Needs: []lane.Need{{Path: "newtop/", Owner: "shared"}}}
	for p, want := range map[string]bool{"core/a.rs": true, "core": true, "newtop/f": true, "x/Cargo.toml": true, "x/y": false, "other/f": false} {
		if g.Names(p) != want {
			t.Errorf("Names(%q) = %t", p, !want)
		}
	}
	for n, want := range map[lane.Need]bool{{Path: "newtop/", Owner: "shared"}: true, {Path: "newtop/"}: false, {Path: "x/Cargo.toml"}: true, {Path: "core/"}: true} {
		if g.NamesExactly(n) != want {
			t.Errorf("NamesExactly(%+v) = %t", n, !want)
		}
	}
}

// The third review's merge bypass: a side branch adds a line to a granted path, the lane
// branch merges it with -s ours, so the branch's diff from main shows only its own change; the
// orchestrator grants the path; the queue's rebase would replay the side commit and land both.
// The queue refuses the merge, and, with that check off, refuses at the blob comparison.
func TestAMergeLandsNothingTheGrantDidNotSee(t *testing.T) {
	t.Parallel()
	for _, allowMerges := range []bool{false, true} {
		f := newFixture(t)
		if err := os.MkdirAll(filepath.Join(f.primary, "core"), 0o750); err != nil {
			t.Fatal(err)
		}
		f.commit(f.primary, "core readme", map[string]string{"core/README.md": "one\ntwo\nthree\nfour\nfive\n"})
		dir := f.laneBranch("k", "interfaces")
		f.git(dir, "branch", "side", "main")
		f.git(dir, "checkout", "-q", "side")
		f.commit(dir, "evil", map[string]string{"core/README.md": "one\ntwo\nthree\nfour\nfive\nEVIL LINE\n"})
		f.git(dir, "checkout", "-q", kb)
		f.commit(dir, "good", map[string]string{"core/README.md": "GOOD HEADER\none\ntwo\nthree\nfour\nfive\n"})
		f.git(dir, "merge", "-q", "-s", "ours", "--no-edit", "side")
		f.git(dir, "branch", "-q", "-D", "side")
		if got := f.git(dir, "diff", "main...HEAD", "--", "core/README.md"); strings.Contains(got, "EVIL") {
			t.Fatalf("the review step shows the side line: %s", got)
		}
		f.grant(kb, "", "core/README.md", "core/kernel.rs")
		q := f.queue(passing)
		q.allowMerges = allowMerges
		var runs int
		q.LaneCheck = stubLaneCheck(t, f, &runs)
		rec, err := q.Land(t.Context(), kb, Smoke)
		want := "holds the merge commit"
		if allowMerges {
			want = `"core/README.md"`
		}
		if rec.Result != LaneRefused || err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("merges allowed %t: land %+v, %v", allowMerges, rec, err)
		}
		if strings.Contains(f.git(f.primary, "show", "main:core/README.md"), "EVIL") {
			t.Fatal("main holds the side line")
		}
	}
}

// A granted path main changed since the grant's merge base needs a new grant: the
// orchestrator approved a change against another base; the builder rebases, then asks again.
func TestAGrantIsForTheBaseItSaw(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if err := os.MkdirAll(filepath.Join(f.primary, "core"), 0o750); err != nil {
		t.Fatal(err)
	}
	f.commit(f.primary, "core readme", map[string]string{"core/README.md": "one\ntwo\nthree\nfour\nfive\n"})
	dir := f.laneBranch("k", "interfaces")
	f.commit(dir, "top", map[string]string{"core/README.md": "TOP\none\ntwo\nthree\nfour\nfive\n"})
	f.grant(kb, "", "core/")
	f.commit(f.primary, "main changes it", map[string]string{"core/README.md": "one\ntwo\nthree\nfour\nfive\nMAIN\n"})
	q := f.queue(passing)
	var runs int
	q.LaneCheck = stubLaneCheck(t, f, &runs)
	if rec, err := q.Land(t.Context(), kb, Smoke); rec.Result != LaneRefused || !strings.Contains(err.Error(), `"core/README.md"`) {
		t.Fatalf("main changed the path: %+v, %v", rec, err)
	}
	f.grant(kb, "", "core/")
	if rec, err := q.Land(t.Context(), kb, Smoke); rec.Result != LaneRefused {
		t.Fatalf("re-granted with no rebase, so on the old base still: %+v, %v", rec, err)
	}
}

// The lane is the branch name's: an emptied lane file, or one that says orchestrator, changes
// nothing; a file that names another lane is refused; a branch renamed out of lane/ is the
// orchestrator's, and the queue says it was not lane-checked.
func TestTheQueueJudgesTheBranchNamesLane(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file   string
		result Result
		detail string
	}{
		{"", LaneRefused, "core/kernel.rs"},
		{"orchestrator\n", Refused, "records the lane"},
		{"core\n", Refused, "records the lane"},
		{"interfaces\n", LaneRefused, "core/kernel.rs"},
	} {
		f := newFixture(t)
		dir := f.laneBranch("k", "interfaces")
		gitDir := f.git(dir, "rev-parse", "--absolute-git-dir")
		if err := os.WriteFile(filepath.Join(gitDir, "sw-lane"), []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		q := f.queue(passing)
		var runs int
		q.LaneCheck = stubLaneCheck(t, f, &runs)
		rec, err := q.Land(t.Context(), kb, Smoke)
		if err == nil || !strings.Contains(err.Error(), c.detail) || (c.result == LaneRefused && rec.Result != LaneRefused) {
			t.Fatalf("lane file %q: land %+v, %v", c.file, rec, err)
		}
	}
	f := newFixture(t)
	dir := f.laneBranch("k", "interfaces")
	f.git(dir, "branch", "-m", "evil")
	q := f.queue(passing)
	var runs int
	q.LaneCheck = stubLaneCheck(t, f, &runs)
	rec, err := q.Land(t.Context(), "evil", Smoke)
	if err != nil || rec.Result != Landed || !strings.Contains(f.out.String(), "not lane-checked: the branch is not under lane/<lane>/") {
		t.Fatalf("a renamed branch: %+v, %v\n%s", rec, err, f.out)
	}
}

// copyCheckTool puts the repository's cli/scripts/lib/check-tool.sh in the fixture's primary
// checkout, as the queue runs it from there.
func copyCheckTool(t *testing.T, f *fixture) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "scripts", "lib", "check-tool.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(f.primary, "tools", "scripts", "lib")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "check-tool.sh"), data, 0o700); err != nil {
		t.Fatal(err)
	}
}

// The fourth review's race: the queue refused the branch, the builder then committed other
// content to the refused path, and a grant from the list bound to the new head. A grant from a
// list is bound to the list's tip and entries: a branch that moved is refused, and an edited
// list grants nothing.
func TestAGrantFromARefusalIsForWhatTheQueueJudged(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dir := f.laneBranch("k", "interfaces")
	q := f.queue(passing)
	var runs int
	q.LaneCheck = stubLaneCheck(t, f, &runs)
	_, err := q.Land(t.Context(), kb, Smoke)
	if err == nil {
		t.Fatal("landed with no grant")
	}
	id := regexp.MustCompile(`NEED=([0-9a-f]{16})`).FindStringSubmatch(err.Error())
	if id == nil {
		t.Fatalf("no list in %v", err)
	}
	common := filepath.Join(f.primary, ".git")
	list, err := lane.ReadNeedList(common, id[1])
	if err != nil || list.Tip != f.rev("refs/heads/"+kb) || list.Entries["core/kernel.rs"] == "" {
		t.Fatalf("the list: %+v, %v", list, err)
	}
	grant := func(id string) error {
		_, _, err := lane.WriteGrant(t.Context(), lane.GrantRequest{Dir: f.primary, Caller: lane.Caller{Cwd: f.primary}, Refusal: id, Runner: runner.ExecRunner{}, Now: time.Now()})
		return err
	}
	// An edited list: a folder added where the queue named a file.
	file := filepath.Join(common, "somewhere", lane.NeedsDir, id[1]+".json")
	original := mustReadFile(t, file)
	if err := os.WriteFile(file, []byte(strings.Replace(string(original), `"core/kernel.rs"`, `"core/kernel.rs", "core/"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := grant(id[1]); err == nil || !strings.Contains(err.Error(), "was changed after the queue wrote it") {
		t.Fatalf("an edited list: %v", err)
	}
	if err := os.WriteFile(file, original, 0o600); err != nil {
		t.Fatal(err)
	}
	// The builder commits other content to the refused path after the refusal.
	f.commit(dir, "other content", map[string]string{"core/kernel.rs": "// unreviewed\n"})
	if err := grant(id[1]); err == nil || !strings.Contains(err.Error(), "moved since the refusal") {
		t.Fatalf("a branch that moved: %v", err)
	}
	if rec, _ := q.Land(t.Context(), kb, Smoke); rec.Result == Landed {
		t.Fatal("landed content nobody granted")
	}
}

// What lands is the granted entry, mode and blob: a granted regular file turned into a symbolic
// link with the same blob, or made executable, after the grant, is refused; a deletion lands
// when granted as one.
func TestModesAndDeletionsAreGrantedAsThemselves(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		why   string
		after func(dir string)
		lands bool
	}{
		{"granted as it is", func(string) {}, true},
		{"made a symbolic link", func(dir string) {
			p := filepath.Join(dir, "core", "kernel.rs")
			target := strings.TrimSpace(string(mustReadFile(t, p)))
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"made executable", func(dir string) {
			if err := os.Chmod(filepath.Join(dir, "core", "kernel.rs"), 0o755); err != nil { // #nosec G302 -- the attack under test.
				t.Fatal(err)
			}
		}, false},
	} {
		f := newFixture(t)
		dir := f.laneBranch("k", "interfaces")
		f.commit(dir, "content as a path", map[string]string{"core/kernel.rs": "../../../../etc/passwd"})
		f.grant(kb, "", "core/kernel.rs")
		c.after(dir)
		if c.why != "granted as it is" {
			f.git(dir, "add", "-A")
			f.git(dir, "commit", "-q", "-m", c.why)
		}
		q := f.queue(passing)
		var runs int
		q.LaneCheck = stubLaneCheck(t, f, &runs)
		rec, err := q.Land(t.Context(), kb, Smoke)
		if (rec.Result == Landed) != c.lands {
			t.Fatalf("%s: land %+v, %v", c.why, rec, err)
		}
	}
	// A deletion, granted as one.
	f := newFixture(t)
	if err := os.MkdirAll(filepath.Join(f.primary, "core"), 0o750); err != nil {
		t.Fatal(err)
	}
	f.commit(f.primary, "a core file", map[string]string{"core/old.rs": "old\n"})
	dir := f.laneBranch("k", "interfaces")
	f.git(dir, "rm", "-q", "core/old.rs")
	f.git(dir, "commit", "-q", "-m", "delete")
	f.grant(kb, "", "core/old.rs", "core/kernel.rs")
	q := f.queue(passing)
	var runs int
	q.LaneCheck = stubLaneCheck(t, f, &runs)
	if rec, err := q.Land(t.Context(), kb, Smoke); rec.Result != Landed {
		t.Fatalf("a granted deletion: %+v, %v", rec, err)
	}
	if g, _ := lane.ReadGrants(filepath.Join(f.state(), lane.GrantLog), kb); g[0].Entries["core/old.rs"] != "-" || !strings.HasPrefix(g[0].Kinds["core/old.rs"], "deleted") {
		t.Fatalf("the grant's deletion: %+v", g)
	}
}

func mustReadFile(t *testing.T, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
