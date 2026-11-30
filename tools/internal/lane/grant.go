package lane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// The orchestrator's grants (docs/contributing/README.md, "Requests and grants"). A builder
// declares the paths outside its lane that a commit changes with SOMEWHERE_LANE_EXCEPTION, and the
// hook records the declaration as a request in ExceptionLog. Only a grant lets such a path
// land: the orchestrator writes it with forge-lane grant, from the primary checkout with no
// lane, into GrantLog, bound to the branch's head commit at that moment, to main's merge base
// with it, and to the blob each granted path has there, so what lands is what was read.
//
// This is a line an agent must deliberately cross, visible in review: the same OS user can
// still write GrantLog by hand. It is not a security boundary.

// GrantLog is the file, under forge/ of the common git directory, that holds one JSON line for
// each grant and each revoke.
const GrantLog = "lane-grants.jsonl"

// NeedsDir is the folder, under forge/ of the common git directory, where the merge queue
// writes what a refused branch needs granted, one JSON file a refusal, named by its id.
const NeedsDir = "lane-needs"

// The kinds of grant record.
const (
	KindGrant  = "grant"
	KindRevoke = "revoke"
)

// absent is a granted path's blob where the granted tip has no such path.
const absent = "-"

// Grant is one line of GrantLog. Paths are globs of SOMEWHERE_LANE_EXCEPTION's form for paths
// outside the lane, and the exact paths of new files the checks read; Needs the patterns the
// branch's map adds that the grant names with their owners. Base is main's merge base with
// Head when granted, Entries the mode and blob of each changed path the grant names, at Head
// ("-" for a deletion), and Kinds what kind of change each is. The rest says who granted it, from where. A revoke drops the branch's earlier
// grants.
type Grant struct {
	Kind    string            `json:"kind"`
	Time    time.Time         `json:"time"`
	Branch  string            `json:"branch"`
	Head    string            `json:"head,omitempty"`
	Base    string            `json:"base,omitempty"`
	Paths   []string          `json:"paths,omitempty"`
	Needs   []Need            `json:"needs,omitempty"`
	Entries map[string]string `json:"entries,omitempty"`
	Kinds   map[string]string `json:"kinds,omitempty"`
	By      Caller            `json:"by"`
}

// Caller is who ran a grant or a revoke, as far as the process can tell: its working folder,
// SOMEWHERE_AGENT_LANE, whether standard input is a terminal, and its parent's command name.
type Caller struct {
	Cwd      string `json:"cwd"`
	EnvLane  string `json:"forge_agent_lane,omitempty"`
	Terminal bool   `json:"terminal"`
	Parent   string `json:"parent,omitempty"`
}

// ErrNotOrchestrator refuses a grant from anywhere but the orchestrator's seat.
var ErrNotOrchestrator = errors.New("a grant is written only from the primary checkout, with no lane recorded")

// GrantRequest is what WriteGrant and RevokeGrants read.
type GrantRequest struct {
	// Dir is the checkout the command acts on.
	Dir    string
	Caller Caller
	Branch string
	// Owner, when set, gives each pattern named to that owner.
	Owner string
	Paths []string
	// Refusal, when set, is the id of a refusal the queue wrote: its branch, tip and list are
	// granted, and Branch, Head, Owner and Paths must be empty.
	Refusal string
	// Head is the commit an explicit grant is for; the branch must be there.
	Head string
	// Show, when set, is called with the grant and its changes before it is written.
	Show   func(Grant, []Change)
	Runner runner.Runner
	Now    time.Time
}

// seat refuses unless req runs on the primary checkout, whose git directory is the common
// one, with no lane file and no SOMEWHERE_AGENT_LANE but orchestrator, from a working folder that
// is not inside a lane's worktree. It answers the common directory.
func seat(ctx context.Context, req GrantRequest) (string, error) {
	r := CheckRequest{Dir: req.Dir, Runner: req.Runner}
	gitDir, err := git(ctx, r, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", err
	}
	common, err := git(ctx, r, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", err
	}
	file, err := readLaneFile(gitDir)
	if err != nil {
		return "", err
	}
	switch {
	case filepath.Clean(gitDir) != filepath.Clean(common):
		return "", fmt.Errorf("%w: %s is a linked worktree", ErrNotOrchestrator, req.Dir)
	case file != "" && file != Orchestrator:
		return "", fmt.Errorf("%w: the checkout's lane file names %s", ErrNotOrchestrator, file)
	case req.Caller.EnvLane != "" && req.Caller.EnvLane != Orchestrator:
		return "", fmt.Errorf("%w: SOMEWHERE_AGENT_LANE names %s", ErrNotOrchestrator, req.Caller.EnvLane)
	}
	list, err := git(ctx, r, "worktree", "list", "--porcelain")
	if err != nil {
		return "", err
	}
	cwd := resolved(req.Caller.Cwd)
	for i, line := range strings.Split(list, "\n") {
		path, ok := strings.CutPrefix(line, "worktree ")
		if !ok || i == 0 {
			continue // the first is the primary checkout
		}
		if p := resolved(path); cwd == p || strings.HasPrefix(cwd, p+string(filepath.Separator)) {
			return "", fmt.Errorf("%w: the command runs from %s, inside the worktree %s", ErrNotOrchestrator, req.Caller.Cwd, path)
		}
	}
	return common, nil
}

// resolved is path with its symbolic links resolved, or as given when that fails.
func resolved(path string) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	return filepath.Clean(path)
}

// GrantFile is the grants file of the common git directory.
func GrantFile(common string) string { return filepath.Join(common, "somewhere", GrantLog) }

// NeedList is what the queue writes when it refuses a branch for want of a grant: the branch,
// its lane, the tip the queue judged (the branch's tip before the rebase) and main's merge base
// with it, the paths outside the lane and the needs no grant covers, and for each path the
// entry (mode and blob) at the tip and the kind of change. A grant from the list binds to that
// tip and those entries, never to the branch's head when the orchestrator runs it.
type NeedList struct {
	Branch  string            `json:"branch"`
	Lane    string            `json:"lane"`
	Time    time.Time         `json:"time"`
	Tip     string            `json:"tip"`
	Base    string            `json:"base"`
	Paths   []string          `json:"paths,omitempty"`
	Needs   []Need            `json:"needs,omitempty"`
	Entries map[string]string `json:"entries,omitempty"`
	Kinds   map[string]string `json:"kinds,omitempty"`
}

// WriteNeedList writes a refusal's list under forge/lane-needs and answers its id, a digest of
// its content: the queue suggests a command that names this id and no path, so nothing a
// builder named reaches a shell, and ReadNeedList refuses a list whose content no longer has
// that digest.
func WriteNeedList(common string, r NeedList) (string, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	id := needID(data)
	return id, atomicfile.Write(filepath.Join(common, "somewhere", NeedsDir, id+".json"), append(data, '\n'), 0o644, 0o755)
}

func needID(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}

// ReadNeedList reads the refusal with the id, and refuses one whose content does not hash to
// it: an edited list grants nothing.
func ReadNeedList(common, id string) (NeedList, error) {
	if len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
		return NeedList{}, fmt.Errorf("%w: %q is no refusal id", ErrUsage, id)
	}
	data, err := os.ReadFile(filepath.Join(common, "somewhere", NeedsDir, id+".json")) // #nosec G304 -- a hex id under the common git directory.
	if err != nil {
		return NeedList{}, err
	}
	if needID(bytes.TrimSuffix(data, []byte("\n"))) != id {
		return NeedList{}, fmt.Errorf("the refusal list %s was changed after the queue wrote it: it grants nothing; land the branch again for a new list", id)
	}
	var r NeedList
	if err := json.Unmarshal(data, &r); err != nil {
		return NeedList{}, fmt.Errorf("%s: %w", id, err)
	}
	return r, nil
}

// Change is one path of a grant as the orchestrator reads it: the entry it grants (mode and
// blob at the tip, or "-" for a deletion) and the kind of change from the merge base.
type Change struct {
	Path, Entry, Kind string
}

// WriteGrant records a grant for a branch at a tip the orchestrator names: the tip of a refusal
// list (Refusal), or Head with Branch and Paths. The branch must be at that tip now. Before it
// writes, it calls Show with the tip and each path's change, so the orchestrator reads what it
// grants; it then writes the grant, reads it back, and answers it.
func WriteGrant(ctx context.Context, req GrantRequest) (Grant, string, error) {
	common, err := seat(ctx, req)
	if err != nil {
		return Grant{}, "", err
	}
	r := CheckRequest{Dir: req.Dir, Runner: req.Runner}
	g := Grant{Kind: KindGrant, Time: req.Now.UTC(), Branch: req.Branch, By: req.Caller}
	var list *NeedList
	if req.Refusal != "" {
		if req.Branch != "" || req.Owner != "" || req.Head != "" || len(req.Paths) > 0 {
			return Grant{}, "", fmt.Errorf("%w: --from-refusal takes no branch, head, owner or path", ErrUsage)
		}
		l, err := ReadNeedList(common, req.Refusal)
		if err != nil {
			return Grant{}, "", err
		}
		list = &l
		g.Branch, g.Head, g.Base, g.Paths = l.Branch, l.Tip, l.Base, slices.Clone(l.Paths)
		for _, n := range l.Needs {
			if n.Owner == "" {
				g.Paths = append(g.Paths, n.Path)
			} else {
				g.Needs = append(g.Needs, n)
			}
		}
	} else {
		if req.Owner != "" && !KnownOwner(req.Owner) {
			return Grant{}, "", fmt.Errorf("%w: --owner %q is not a lane, shared or orchestrator", ErrUsage, req.Owner)
		}
		if req.Head == "" {
			return Grant{}, "", fmt.Errorf("%w: --head names the commit the grant is for, the one you read", ErrUsage)
		}
		if g.Head, err = git(ctx, r, "rev-parse", "--verify", "--quiet", req.Head+"^{commit}"); err != nil {
			return Grant{}, "", fmt.Errorf("%w: no commit %s: %w", ErrUsage, req.Head, err)
		}
		for _, p := range req.Paths {
			g.Paths = append(g.Paths, p)
			if req.Owner != "" {
				g.Needs = append(g.Needs, Need{Path: p, Owner: req.Owner})
			}
		}
	}
	if laneName, under := BranchLane(g.Branch); !under || !slices.Contains(Lanes, laneName) {
		return Grant{}, "", fmt.Errorf("%w: %q is not a builder lane's branch, lane/<lane>/<name>: only those are lane-checked", ErrUsage, g.Branch)
	}
	if len(g.Paths) == 0 && len(g.Needs) == 0 {
		return Grant{}, "", fmt.Errorf("%w: a grant names at least one path", ErrUsage)
	}
	for _, p := range append(slices.Clone(g.Paths), needPaths(g.Needs)...) {
		if why := unsafeName(p, list == nil); why != "" {
			return Grant{}, "", fmt.Errorf("%w: %q is not grantable: %s", ErrUsage, p, why)
		}
		if _, err := ExceptionRules([]string{p}); err != nil {
			return Grant{}, "", fmt.Errorf("%w: %w", ErrUsage, err)
		}
	}
	head, err := git(ctx, r, "rev-parse", "--verify", "--quiet", "refs/heads/"+g.Branch+"^{commit}")
	if err != nil {
		return Grant{}, "", fmt.Errorf("no branch %s: %w", g.Branch, err)
	}
	if head != g.Head {
		if list != nil {
			return Grant{}, "", fmt.Errorf("the branch %s moved since the refusal, from %.12s to %.12s: land it again to get a new list", g.Branch, g.Head, head)
		}
		return Grant{}, "", fmt.Errorf("the branch %s is at %.12s, not at --head %.12s: read the branch as it is, then grant that commit", g.Branch, head, g.Head)
	}
	if g.Base == "" {
		if g.Base, err = git(ctx, r, "merge-base", "refs/heads/main", g.Head); err != nil {
			return Grant{}, "", fmt.Errorf("no merge base of main and %s: %w", g.Branch, err)
		}
	}
	changes, err := grantedChanges(ctx, r, g, list)
	if err != nil {
		return Grant{}, "", err
	}
	g.Entries, g.Kinds = map[string]string{}, map[string]string{}
	for _, c := range changes {
		g.Entries[c.Path], g.Kinds[c.Path] = c.Entry, c.Kind
	}
	if req.Show != nil {
		req.Show(g, changes)
	}
	file := GrantFile(common)
	// A file with a broken line is refused before anything is added to it, so a failed grant
	// leaves nothing behind that a repair would turn into a grant.
	if _, err := ReadGrants(file, g.Branch); err != nil {
		return Grant{}, "", err
	}
	line, err := json.Marshal(g)
	if err != nil {
		return Grant{}, "", err
	}
	if err := appendLine(file, line); err != nil {
		return Grant{}, "", err
	}
	// Read it back: a grant the readers would not see is no grant.
	back, err := ReadGrants(file, g.Branch)
	if err != nil {
		return Grant{}, "", err
	}
	if !slices.ContainsFunc(back, func(b Grant) bool { return b.Time.Equal(g.Time) && b.Head == g.Head && slices.Equal(b.Paths, g.Paths) }) {
		return Grant{}, "", fmt.Errorf("the grant was written to %s but does not read back", file)
	}
	return g, file, nil
}

func needPaths(needs []Need) []string {
	var out []string
	for _, n := range needs {
		out = append(out, n.Path)
	}
	return out
}

// grantedChanges are the changes a grant covers: each path the branch changes since its merge
// base, in any commit, that the grant names, with its entry at the tip and its kind. From a
// refusal list each named path must be one the branch changes, exactly, with the entry the
// list recorded; a pattern need must be in the branch's map at the tip.
func grantedChanges(ctx context.Context, r CheckRequest, g Grant, list *NeedList) ([]Change, error) {
	log, err := git(ctx, r, "log", "--format=", "--name-only", "--no-renames", "-z", g.Base+".."+g.Head)
	if err != nil {
		return nil, err
	}
	changed := splitZ(log)
	kinds, err := ChangeKinds(ctx, r, g.Base, g.Head)
	if err != nil {
		return nil, err
	}
	if list != nil {
		for _, p := range g.Paths {
			if !slices.Contains(changed, p) {
				return nil, fmt.Errorf("the refusal list names %q, which the branch does not change between %.12s and %.12s: it grants nothing", p, g.Base, g.Head)
			}
		}
		for _, n := range g.Needs {
			if !slices.Contains(changed, MapFile) {
				return nil, fmt.Errorf("the refusal list names the pattern %q, but the branch does not change %s", n.Path, MapFile)
			}
			text, err := git(ctx, r, "show", g.Head+":"+MapFile)
			if err != nil {
				return nil, err
			}
			m, err := Parse([]byte(text))
			if err != nil || !slices.ContainsFunc(m.Rules, func(rule Rule) bool { return rule.Pattern == n.Path && rule.Owner == n.Owner }) {
				return nil, fmt.Errorf("the refusal list names the pattern %q for %s, which the branch's %s at %.12s does not hold", n.Path, n.Owner, MapFile, g.Head)
			}
		}
	}
	var out []Change
	for _, p := range changed {
		if !slices.Contains(changed, p) || !g.Names(p) || slices.ContainsFunc(out, func(c Change) bool { return c.Path == p }) {
			continue
		}
		entry, err := EntryAt(ctx, r, g.Head, p)
		if err != nil {
			return nil, err
		}
		if list != nil {
			if want, ok := list.Entries[p]; ok && want != entry {
				return nil, fmt.Errorf("%q at %.12s is %s, not the %s the refusal recorded", p, g.Head, entry, want)
			}
		}
		kind := kinds[p]
		if kind == "" {
			kind = "changed and changed back"
		}
		out = append(out, Change{Path: p, Entry: entry, Kind: kind})
	}
	return out, nil
}

// EntryAt is path p at the commit rev as "MODE BLOB", so that a mode change or a file turned
// into a symbolic link is a different entry, or "-" when rev has no such path.
func EntryAt(ctx context.Context, r CheckRequest, rev, p string) (string, error) {
	out, err := git(ctx, r, "ls-tree", "-z", "--full-tree", rev, "--", p)
	if err != nil {
		return "", err
	}
	for entry := range strings.SplitSeq(out, "\x00") {
		meta, name, ok := strings.Cut(entry, "\t")
		if ok && name == p {
			fields := strings.Fields(meta)
			if len(fields) == 3 {
				return fields[0] + " " + fields[2], nil
			}
		}
	}
	return absent, nil
}

// ChangeKinds says, for each path changed between base and head, what kind of change it is:
// added, deleted, modified, a mode change, a type change (a file turned into a symbolic link,
// say), and, read with rename detection for the reader alone, renamed from or to another path.
// Every rename is still judged as the deletion and the addition it is.
func ChangeKinds(ctx context.Context, r CheckRequest, base, head string) (map[string]string, error) {
	out := map[string]string{}
	raw, err := git(ctx, r, "diff-tree", "-r", "--no-renames", "--no-ext-diff", "--ignore-submodules=none", "-z", base, head)
	if err != nil {
		return nil, err
	}
	for _, c := range parseRaw(raw) {
		switch c.status {
		case "A":
			out[c.path] = "added, mode " + c.newMode
		case "D":
			out[c.path] = "deleted"
		case "T":
			out[c.path] = "type change, mode " + c.oldMode + " to " + c.newMode
		default:
			switch {
			case c.oldMode != c.newMode && c.oldBlob == c.newBlob:
				out[c.path] = "mode change, " + c.oldMode + " to " + c.newMode
			case c.oldMode != c.newMode:
				out[c.path] = "modified, mode " + c.oldMode + " to " + c.newMode
			default:
				out[c.path] = "modified"
			}
		}
	}
	renames, err := git(ctx, r, "diff-tree", "-r", "-M", "--name-status", "--no-ext-diff", "-z", base, head)
	if err != nil {
		return nil, err
	}
	fields := strings.Split(renames, "\x00")
	for i := 0; i < len(fields); {
		status := fields[i]
		switch {
		case strings.HasPrefix(status, "R") && i+2 < len(fields):
			from, to := fields[i+1], fields[i+2]
			out[to] += " (renamed from " + from + ")"
			out[from] += " (renamed to " + to + ")"
			i += 3
		case status == "":
			i++
		default:
			i += 2
		}
	}
	return out, nil
}

// RevokeGrants records that the branch's grants so far no longer apply.
func RevokeGrants(ctx context.Context, req GrantRequest) (string, error) {
	common, err := seat(ctx, req)
	if err != nil {
		return "", err
	}
	if req.Branch == "" {
		return "", fmt.Errorf("%w: revoke names a branch", ErrUsage)
	}
	line, err := json.Marshal(Grant{Kind: KindRevoke, Time: req.Now.UTC(), Branch: req.Branch, By: req.Caller})
	if err != nil {
		return "", err
	}
	file := GrantFile(common)
	return file, appendLine(file, line)
}

// ReadGrants are the grants of the file for the branch that no later revoke dropped, oldest
// first. A line that is not a whole record fails the read, naming it: a cut-short revoke must
// not revive what it revoked. An absent file holds none.
func ReadGrants(file, branch string) ([]Grant, error) {
	all, err := readLines[Grant](file)
	if err != nil {
		return nil, err
	}
	var out []Grant
	for _, g := range all {
		if g.Branch != branch {
			continue
		}
		switch g.Kind {
		case KindGrant:
			out = append(out, g)
		case KindRevoke:
			out = nil
		default:
			return nil, fmt.Errorf("%s: a record of the unknown kind %q", file, g.Kind)
		}
	}
	return out, nil
}

// Names answers whether the grant names the path p outside the lane, by one of its globs or
// as a pattern it grants with an owner.
func (g Grant) Names(p string) bool {
	for _, entry := range append(slices.Clone(g.Paths), needPaths(g.Needs)...) {
		rules, err := ExceptionRules([]string{entry})
		if err == nil && rules[0].Matches(p) {
			return true
		}
	}
	return false
}

// NamesExactly answers whether the grant names the need exactly: a pattern with its owner, or a
// path.
func (g Grant) NamesExactly(n Need) bool {
	if n.Owner == "" {
		return slices.Contains(g.Paths, n.Path)
	}
	return slices.Contains(g.Needs, n)
}
