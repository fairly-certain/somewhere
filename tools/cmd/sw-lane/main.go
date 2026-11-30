// Command forge-lane checks path ownership for the development loop's lanes
// (development-loop-plan.md, "Orchestration"; phase 4 item 5) and records the orchestrator's
// grants. The map is cli/internal/lane/lanes.toml, built into the binary.
//
//	forge-lane check [-C DIR]
//	forge-lane check [-C DIR] --range BASE..HEAD --lane LANE [--exception "GLOB ..."] [--json]
//	forge-lane skip [-C DIR]
//	forge-lane show PATH [PATH]
//	forge-lane grant [-C DIR] --branch BRANCH --head SHA [--owner OWNER] PATH...
//	forge-lane grant [-C DIR] --from-refusal ID
//	forge-lane grants [-C DIR] --branch BRANCH
//	forge-lane revoke [-C DIR] --branch BRANCH
//
// check judges the staged paths of the checkout at DIR, or the working directory, against the
// lane in SOMEWHERE_AGENT_LANE, else in the forge-lane file of the checkout's own git directory. No
// lane recorded, as in the primary checkout, and the lane orchestrator pass. Otherwise each
// staged path, deletions and both names of a rename included, judged exactly as git names it,
// must be in the lane or shared, or match a glob of SOMEWHERE_LANE_EXCEPTION, which the builder
// declares and the hook records as a request in forge/lane-exceptions.jsonl of the common git
// directory; and the scorecard's thresholds may gain lines and tighten, never lose or loosen
// one. A path the built-in map gives no owner is judged by the checkout's own lanes.toml when
// the branch changes it, only by a literal pattern of the lane's own that the declaration
// names (PATTERN=OWNER for another owner); any other change to the map is refused, and so is a
// new file with a name the checks read unless the declaration names it, and a gitlink
// (cli/internal/lane/newpath.go). The pre-commit hook runs it as its check named lane.
//
// With --range it judges every path any commit in BASE..HEAD changes, as LANE, and records
// nothing: the merge queue runs it at land time, where no hook can be skipped, and lands only
// what the orchestrator's grants cover. --json prints the judgement on standard output as one
// JSON object, the report going to standard error alone: {"passed": bool, "lane": LANE,
// "refused": [PATH...], "unowned": [PATH...], "ratchet": [LINE...], "map": [LINE...],
// "needs": [{"path": P, "owner": O}...]}; when it cannot judge, exit 3 with {"passed": false,
// "error": WHY}. A program reads it, never the report.
//
// grant records the orchestrator's grant for a builder lane's branch, lane/<lane>/<name>, in
// forge/lane-grants.jsonl: the commit read, which must be the branch's head now (--head, or the
// tip of the refusal), main's merge base with it, the mode and blob of each granted path there,
// who ran it from where, and each PATH: a glob for a path outside the lane, a pattern the
// branch's map adds (--owner for another owner), or the exact path of a new file the checks
// read. --from-refusal ID grants the list the merge queue wrote when it refused the branch, if
// the list is unchanged and the branch has not moved. Before it writes, it prints the commit and
// each path's kind of change and entry. It runs only on the primary checkout with no lane
// recorded, and not from inside a lane's worktree. The queue honours a grant while its commit
// is in the branch, only for what lands with the blob granted on the same base.
// The same OS user can still write that file by hand: the grant is a line an agent must
// deliberately cross, visible in review, not a security boundary. grants lists a branch's
// grants; revoke drops them.
//
// skip records that the hook's lane check was skipped in a checkout with a lane. show prints
// the owner of each path.
//
// Exit codes: 0 passed, 1 refused, 2 usage, 3 could not judge (git failed, unknown lane, a bad
// exception glob, a grant from a lane's checkout).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/tools/internal/lane"
)

const usage = "usage: forge-lane check [-C DIR] [--range BASE..HEAD --lane LANE [--exception GLOBS]] [--json] | skip [-C DIR] | show PATH [PATH] | grant [-C DIR] (--branch BRANCH --head SHA [--owner OWNER] PATH... | --from-refusal ID) | grants [-C DIR] --branch BRANCH | revoke [-C DIR] --branch BRANCH"

// The exit codes.
const (
	passed   = 0
	refused  = 1
	misuse   = 2
	unjudged = 3
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	m, err := lane.Embedded()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sw-lane:", err)
		return unjudged
	}
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return misuse
	}
	switch args[0] {
	case "show":
		if len(args) == 1 {
			_, _ = fmt.Fprintln(stderr, usage)
			return misuse
		}
		table := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		status := passed
		for _, p := range args[1:] {
			owner, rule, err := m.Owner(p)
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "sw-lane:", err)
				status = unjudged
				continue
			}
			_, _ = fmt.Fprintf(table, "%s\t%s\t(%s)\n", p, owner, rule.Pattern)
		}
		_ = table.Flush()
		return status
	case "grant", "grants", "revoke":
		return grantCommand(ctx, args, getenv, stdout, stderr)
	case "check", "skip":
		flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
		flags.SetOutput(stderr)
		dir := flags.String("C", ".", "the checkout to judge")
		span := flags.String("range", "", "judge the commits of BASE..HEAD instead of the index")
		name := flags.String("lane", "", "with --range, the lane to judge as")
		exception := flags.String("exception", "", "with --range, the exception globs the orchestrator granted")
		asJSON := flags.Bool("json", false, "print the judgement as JSON on standard output")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 ||
			(args[0] == "skip" && (*span != "" || *name != "" || *exception != "" || *asJSON)) ||
			(*span == "") != (*name == "") || (*exception != "" && *span == "") {
			_, _ = fmt.Fprintln(stderr, errors.Join(err, errors.New(usage)))
			return misuse
		}
		req := lane.CheckRequest{
			Dir: *dir, EnvLane: getenv("SOMEWHERE_AGENT_LANE"), Exception: getenv("SOMEWHERE_LANE_EXCEPTION"),
			Range: *span, Lane: *name, Map: m, Runner: runner.ExecRunner{}, Now: time.Now(),
		}
		if *span != "" {
			req.EnvLane, req.Exception = "", *exception
		}
		if args[0] == "skip" {
			name, logged, err := lane.Skip(ctx, req)
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "sw-lane:", err)
				return unjudged
			}
			if name != "" {
				_, _ = fmt.Fprintf(stderr, "lane: skipped by SOMEWHERE_HOOK_SKIP in the %s lane; the skip is recorded in %s\n", name, logged)
			}
			return passed
		}
		result, err := lane.Check(ctx, req)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "sw-lane:", err)
			// The verdict says why it could not judge, for a program that reads only the JSON.
			if *asJSON {
				_ = json.NewEncoder(stdout).Encode(map[string]any{"passed": false, "error": err.Error()})
			}
			if errors.Is(err, lane.ErrUsage) {
				return misuse
			}
			return unjudged
		}
		result.Report(stderr)
		if *asJSON {
			if err := writeJSON(stdout, result); err != nil {
				_, _ = fmt.Fprintln(stderr, "sw-lane:", err)
				return unjudged
			}
		}
		if !result.Passed() {
			return refused
		}
		return passed
	}
	_, _ = fmt.Fprintln(stderr, usage)
	return misuse
}

// judgement is check's --json output.
type judgement struct {
	Passed bool   `json:"passed"`
	Lane   string `json:"lane"`
	// Refused are the paths outside the lane, which a grant may cover; Unowned the paths no
	// pattern may own as written, which nothing covers.
	Refused []string `json:"refused"`
	Unowned []string `json:"unowned"`
	Ratchet []string `json:"ratchet"`
	// Map are the changes no grant lets through; Needs what only a grant naming it exactly
	// admits.
	Map   []string    `json:"map"`
	Needs []lane.Need `json:"needs"`
}

func writeJSON(w io.Writer, r lane.Result) error {
	j := judgement{Passed: r.Passed(), Lane: r.Lane, Refused: []string{}, Unowned: []string{}, Ratchet: []string{}, Map: []string{}, Needs: []lane.Need{}}
	for _, refusal := range r.Refused {
		if refusal.Owner == "" {
			j.Unowned = append(j.Unowned, refusal.Path)
		} else {
			j.Refused = append(j.Refused, refusal.Path)
		}
	}
	j.Ratchet = append(j.Ratchet, r.Ratchet...)
	j.Map = append(j.Map, r.MapRefused...)
	j.Needs = append(j.Needs, r.Needs...)
	return json.NewEncoder(w).Encode(j)
}

// grantCommand runs grant, grants and revoke. Make's lane-grant passes the branch, the paths
// and the owner in SOMEWHERE_LANE_GRANT_BRANCH, SOMEWHERE_LANE_GRANT_PATHS (separated by white space)
// and SOMEWHERE_LANE_GRANT_OWNER, and a refusal's id in SOMEWHERE_LANE_GRANT_REFUSAL, so no name the
// orchestrator types is parsed by a shell.
func grantCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("C", ".", "the primary checkout")
	branch := flags.String("branch", getenv("SOMEWHERE_LANE_GRANT_BRANCH"), "the branch")
	owner := flags.String("owner", getenv("SOMEWHERE_LANE_GRANT_OWNER"), "with grant, the owner of every pattern named")
	refusal := flags.String("from-refusal", getenv("SOMEWHERE_LANE_GRANT_REFUSAL"), "with grant, the id of the merge queue's refusal whose list to grant")
	head := flags.String("head", getenv("SOMEWHERE_LANE_GRANT_HEAD"), "with grant --branch, the commit you read, at which the branch must be")
	if err := flags.Parse(args[1:]); err != nil {
		_, _ = fmt.Fprintln(stderr, errors.Join(err, errors.New(usage)))
		return misuse
	}
	paths := flags.Args()
	if len(paths) == 0 {
		paths = strings.Fields(getenv("SOMEWHERE_LANE_GRANT_PATHS"))
	}
	if (args[0] == "grant" && *refusal == "" && (*branch == "" || *head == "" || len(paths) == 0)) ||
		(args[0] != "grant" && (*branch == "" || len(paths) != 0 || *owner != "" || *refusal != "" || *head != "")) {
		_, _ = fmt.Fprintln(stderr, usage)
		return misuse
	}
	req := lane.GrantRequest{Dir: *dir, Caller: caller(getenv), Branch: *branch, Owner: *owner, Paths: paths, Refusal: *refusal, Head: *head, Runner: runner.ExecRunner{}, Now: time.Now()}
	req.Show = func(g lane.Grant, changes []lane.Change) {
		// Every name is printed with its non-ASCII and control characters escaped, so none can
		// hide or reorder the line on the orchestrator's terminal.
		_, _ = fmt.Fprintf(stdout, "granting %+q at %s (merge base with main %.12s):\n", g.Branch, g.Head, g.Base)
		for _, c := range changes {
			_, _ = fmt.Fprintf(stdout, "  %+q: %+q, %s\n", c.Path, c.Kind, c.Entry)
		}
		for _, n := range g.Needs {
			_, _ = fmt.Fprintf(stdout, "  the pattern %+q for the owner %+q\n", n.Path, n.Owner)
		}
	}
	if *refusal != "" {
		req.Branch = ""
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintln(stderr, "sw-lane:", err)
		if errors.Is(err, lane.ErrUsage) {
			return misuse
		}
		return unjudged
	}
	switch args[0] {
	case "grant":
		g, file, err := lane.WriteGrant(ctx, req)
		if err != nil {
			return fail(err)
		}
		_, _ = fmt.Fprintf(stdout, "granted %+q at %.12s, recorded in %s\n", g.Branch, g.Head, file)
	case "revoke":
		file, err := lane.RevokeGrants(ctx, req)
		if err != nil {
			return fail(err)
		}
		_, _ = fmt.Fprintf(stdout, "revoked the grants of %q; recorded in %s\n", *branch, file)
	default:
		common, err := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: "git", Args: []string{"rev-parse", "--path-format=absolute", "--git-common-dir"}, Dir: *dir})
		if err != nil {
			return fail(err)
		}
		grants, err := lane.ReadGrants(lane.GrantFile(strings.TrimRight(string(common.Stdout), "\n")), *branch)
		if err != nil {
			return fail(err)
		}
		for _, g := range grants {
			_, _ = fmt.Fprintf(stdout, "%s at %.12s, from %+q:\n", g.Time.Format(time.RFC3339), g.Head, g.By.Cwd)
			printGrant(stdout, g)
		}
	}
	return passed
}

// printGrant lists what a grant names, each name quoted so that no character of it is hidden
// or acted on by the terminal.
func printGrant(w io.Writer, g lane.Grant) {
	for _, p := range g.Paths {
		_, _ = fmt.Fprintf(w, "  %+q\n", p)
	}
	for _, n := range g.Needs {
		_, _ = fmt.Fprintf(w, "  %+q for the owner %+q\n", n.Path, n.Owner)
	}
}

// caller is who runs the command: its working folder, SOMEWHERE_AGENT_LANE, whether standard input
// is a terminal, and its parent process's command name.
func caller(getenv func(string) string) lane.Caller {
	c := lane.Caller{EnvLane: getenv("SOMEWHERE_AGENT_LANE")}
	c.Cwd, _ = os.Getwd()
	if info, err := os.Stdin.Stat(); err == nil {
		c.Terminal = info.Mode()&os.ModeCharDevice != 0
	}
	ppid := strconv.Itoa(os.Getppid())
	if data, err := os.ReadFile("/proc/" + ppid + "/comm"); err == nil { // #nosec G304 -- the parent's own name on Linux.
		c.Parent = strings.TrimSpace(string(data))
	} else if res, err := (runner.ExecRunner{}).Run(context.Background(), runner.Command{Name: "ps", Args: []string{"-o", "comm=", "-p", ppid}}); err == nil {
		c.Parent = strings.TrimSpace(string(res.Stdout))
	}
	return c
}
