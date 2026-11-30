// Package landqueue is the local merge queue of the development loop plan
// (docs/contributing/gates.md, "Phase 4", item 2). A land takes the queue's
// lock, rebases a branch on the local main in the branch's own worktree, runs the smoke or
// targeted checks and fast-forwards main. It never pushes. Its state lives in the forge folder
// of the repository's common git directory, which every worktree sees.
package landqueue

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/lane"
)

// Tier is the check tier a land runs.
type Tier string

// The tiers, smoke for every change and targeted for a finished feature.
const (
	Smoke    Tier = "smoke"
	Targeted Tier = "targeted"
)

// ParseTier reads a tier's name.
func ParseTier(name string) (Tier, error) {
	switch Tier(name) {
	case Smoke, Targeted:
		return Tier(name), nil
	}
	return "", fmt.Errorf("the tier %q is neither smoke nor targeted", name)
}

// covers says whether a pass at tier t also stands for a pass at want: targeted covers smoke.
func (t Tier) covers(want Tier) bool {
	return t == want || (t == Targeted && want == Smoke)
}

// Result is how a land ended.
type Result string

// The results a record carries. ChangedDuringCheck is a branch whose tip or worktree changed
// under the queue, which it then leaves as it is. Failed is an unexpected error, such as a git
// command that failed for a reason the queue does not know.
const (
	Landed             Result = "landed"
	Conflict           Result = "conflict"
	CheckFailed        Result = "check-failed"
	PrimaryDirty       Result = "primary-dirty"
	Interrupted        Result = "interrupted"
	Refused            Result = "refused"
	Recovered          Result = "recovered"
	ChangedDuringCheck Result = "changed-during-check"
	Failed             Result = "error"
)

// Checks says whether a land ran its checks or found a pass for its head.
const (
	ChecksRan    = "ran"
	ChecksCached = "cached"
)

// Record is one line of lands.jsonl.
type Record struct {
	At         time.Time `json:"at"`
	Branch     string    `json:"branch"`
	Lane       string    `json:"lane"`
	Worktree   string    `json:"worktree"`
	Orig       string    `json:"orig"`
	Base       string    `json:"base"`
	Head       string    `json:"head"`
	Commits    []string  `json:"commits"`
	TierAsked  Tier      `json:"tier_asked"`
	TierRun    Tier      `json:"tier_run"`
	Checks     string    `json:"checks"`
	LockWaitMS int64     `json:"lock_wait_ms"`
	CheckMS    int64     `json:"check_ms"`
	DurationMS int64     `json:"duration_ms"`
	Result     Result    `json:"result"`
	Detail     string    `json:"detail"`
	// Unrestored marks a recovered record whose branch the queue could not put back at its
	// original tip, because it had changed since the killed land or another check held it.
	Unrestored bool `json:"unrestored,omitempty"`
	// Harness is the build of the new main's prebuilt harness after a land; a failed one leaves
	// the land landed and says why in Detail.
	Harness *HarnessOutcome `json:"harness,omitempty"`
	// LaneExceptions are the recorded lane exceptions for the branch when the land checked its
	// lane's paths.
	LaneExceptions []lane.Record `json:"lane_exceptions,omitempty"`
	// NotLaneChecked says why the land judged no lane, for a branch the orchestrator owns.
	NotLaneChecked string `json:"not_lane_checked,omitempty"`
	// Grants are the orchestrator's grants the land used, with what each covered.
	Grants []GrantUse `json:"grants,omitempty"`
}

// GrantUse is one grant a land used: when it was written, the tip it was bound to, and the
// paths and needs it covered there.
type GrantUse struct {
	Time    time.Time `json:"time"`
	Head    string    `json:"head"`
	Covered []string  `json:"covered"`
}

// pass is one line of passes.jsonl: the checks passed at head at tier.
type pass struct {
	At       time.Time `json:"at"`
	Branch   string    `json:"branch"`
	Worktree string    `json:"worktree"`
	Head     string    `json:"head"`
	Tier     Tier      `json:"tier"`
}

// inProgress is land-in-progress.json: the land that holds the lock, and the tip it last
// gave the branch, so that a later land can restore the branch if this one was killed.
type inProgress struct {
	Branch   string `json:"branch"`
	Worktree string `json:"worktree"`
	Orig     string `json:"orig"`
	Head     string `json:"head"`
	PID      int    `json:"pid"`
	// Group is the process group of the check or generator the land runs, or 0.
	Group   int       `json:"group,omitempty"`
	Started time.Time `json:"started"`
}

// state is the queue's folder.
type state struct{ dir string }

func (s state) path(name string) string { return filepath.Join(s.dir, name) }

// The files of the queue's folder.
const (
	lockFile       = "land.lock"
	branchLocks    = "branch-locks"
	inProgressFile = "land-in-progress.json"
	landsFile      = "lands.jsonl"
	passesFile     = "passes.jsonl"
)

// appendJSON appends v as one line to the file name, in one write, so that it does not
// interleave with another process's line. A file whose last line a killed writer cut short
// gets a newline first, so the new line stays whole.
func (s state) appendJSON(name string, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.path(name), os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o644) // #nosec G302 G304 -- the queue's own file, read by every worktree.
	if err != nil {
		return err
	}
	var out []byte
	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, info.Size()-1); err == nil && last[0] != '\n' {
			out = append(out, '\n')
		}
	}
	out = append(append(out, line...), '\n')
	_, werr := f.Write(out)
	return errors.Join(werr, f.Close())
}

// ReadRecords reads a lands.jsonl file. A missing file has no records. A line that does not
// parse, such as one a killed writer cut short, is skipped with a warning to warn.
func ReadRecords(path string, warn io.Writer) ([]Record, error) {
	return readJSONLines[Record](path, warn)
}

func readJSONLines[T any](path string, warn io.Writer) ([]T, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the queue's own file.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []T
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(nil, 1<<20)
	for n := 1; scanner.Scan(); n++ {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var v T
		if err := json.Unmarshal(line, &v); err != nil {
			_, _ = fmt.Fprintf(warn, "land: skipping line %d of %s, which does not parse: %v\n", n, path, err)
			continue
		}
		out = append(out, v)
	}
	return out, scanner.Err()
}

func (s state) writeInProgress(p inProgress) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path(inProgressFile + ".tmp")
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil { //nolint:forbidigo // debt(files): hand-rolled staging of the land queue's in-progress record
		return err
	}
	return os.Rename(tmp, s.path(inProgressFile)) //nolint:forbidigo // debt(files): hand-rolled rename of the land queue's in-progress record
}

// readInProgress reads land-in-progress.json; ok is false when there is none.
func (s state) readInProgress() (p inProgress, ok bool, err error) {
	data, err := os.ReadFile(s.path(inProgressFile))
	if errors.Is(err, fs.ErrNotExist) {
		return p, false, nil
	}
	if err != nil {
		return p, false, err
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return p, false, fmt.Errorf("%s: %w", s.path(inProgressFile), err)
	}
	return p, true, nil
}

func (s state) clearInProgress() error {
	err := os.Remove(s.path(inProgressFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
