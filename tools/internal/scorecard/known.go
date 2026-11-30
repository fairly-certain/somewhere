package scorecard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Known failures (development-loop-plan.md, phase 7 item 5): a failure that an open finding
// explains, recorded and reported by every run without failing it, so one known miss does not
// stop a run from measuring the rest. The list is KnownFailuresFile beside the thresholds file.
// Four rules keep it honest. An entry whose finding file is gone fails, since a closed finding
// leaves no excuse. A listed metric that meets its limit fails, so the entry goes with the fix.
// A listed metric needs a threshold, and a run checked as complete for its run kind needs its
// line (Missing). Ids are unique. The count of entries is the dev-loop line
// quality.known_failures, whose ceiling only the orchestrator loosens.

// MetricKnownFailures is the dev-loop line that counts the entries.
const MetricKnownFailures = "quality.known_failures"

// KnownFailuresFile is the list's name, in the thresholds file's folder.
const KnownFailuresFile = "known-failures.json"

// FindingsDir is the folder of the open findings, one file F<n>.md each, from the
// repository's root. Closing a finding deletes its file.
const FindingsDir = "docs/proposals/forge/core-platform/findings"

// KnownKind is what a known failure names. Only metric is built: a go-test or rust-test kind
// would need its runner to read the list and report a listed test's failure as known.
type KnownKind string

// KnownMetric is a scorecard line that misses its threshold; its id is the line's key,
// metric@run.
const KnownMetric KnownKind = "metric"

// KnownFailure is one entry: its id, what kind of thing the id names, the finding that keeps
// it open, as F and a number, why it is held, and AtMost, the worst value it holds, in the
// metric's unit: a line past it fails as an unlisted miss would, since it is worse than the
// known failure.
type KnownFailure struct {
	ID      string    `json:"id"`
	Kind    KnownKind `json:"kind"`
	Finding string    `json:"finding"`
	Reason  string    `json:"reason"`
	AtMost  *float64  `json:"at_most"`
}

// KnownFailures is the list of known failures.
type KnownFailures []KnownFailure

// KnownFailuresBeside is the known-failures file in the folder of the thresholds file at
// thresholds.
func KnownFailuresBeside(thresholds string) string {
	return filepath.Join(filepath.Dir(thresholds), KnownFailuresFile)
}

// FindingsFor is the findings folder of the repository whose known-failures file is at known:
// the file lives in cli/testdata/scorecard, three folders below the repository's root.
func FindingsFor(known string) string {
	return filepath.Join(filepath.Dir(known), "..", "..", "..", filepath.FromSlash(FindingsDir))
}

// LoadKnownFailures reads the list at path, a JSON array of entries, and checks each against
// the findings folder findings. A missing file is an empty list. An entry with an unknown kind,
// a metric id that is not metric@run, no reason, a finding not named F and a number, a finding
// whose file is absent, or an id used before, is an error.
func LoadKnownFailures(path, findings string) (KnownFailures, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the repository's known-failures file.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	known, err := decodeKnown(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	seen := map[string]bool{}
	for _, k := range known {
		if err := k.validate(findings); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if seen[k.ID] {
			return nil, fmt.Errorf("%s: the id %s is listed twice", path, k.ID)
		}
		seen[k.ID] = true
	}
	return known, nil
}

// knownKeys are the members of an entry, spelt exactly: encoding/json matches a key such as
// "ID" to its field without regard to case, which DisallowUnknownFields does not refuse.
var knownKeys = []string{"id", "kind", "finding", "reason", "at_most"}

// CountKnownFailures decodes the known-failures JSON document in data and returns its entry
// count without inspecting the findings directory on disk, so a historical commit's blob can
// be counted from git.
func CountKnownFailures(data []byte) (int, error) {
	known, err := decodeKnown(data)
	if err != nil {
		return 0, err
	}
	return len(known), nil
}

// decodeKnown decodes the list strictly: one JSON array and nothing after it, which
// json.Unmarshal refuses as it reads the raw entries, and each entry's members spelt exactly.
func decodeKnown(data []byte) (KnownFailures, error) {
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	for i, entry := range raw {
		for key := range entry {
			if !slices.Contains(knownKeys, key) {
				return nil, fmt.Errorf("entry %d: the member %q is none of %s, spelt exactly", i+1, key, strings.Join(knownKeys, ", "))
			}
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var known KnownFailures
	if err := decoder.Decode(&known); err != nil {
		return nil, err
	}
	return known, nil
}

func (k KnownFailure) validate(findings string) error {
	switch {
	case k.ID == "":
		return errors.New("an entry has no id")
	case k.Kind != KnownMetric:
		return fmt.Errorf("%s: the kind %q is not %q, the only kind built", k.ID, k.Kind, KnownMetric)
	case strings.Count(k.ID, "@") != 1 || strings.HasPrefix(k.ID, "@") || strings.HasSuffix(k.ID, "@"):
		return fmt.Errorf("%s: a metric's id is its line's key, metric@run", k.ID)
	case strings.TrimSpace(k.Reason) == "":
		return fmt.Errorf("%s: an entry needs a reason", k.ID)
	case k.AtMost == nil:
		return fmt.Errorf("%s: an entry needs at_most, the worst value it holds", k.ID)
	case !findingName.MatchString(k.Finding):
		return fmt.Errorf("%s: an entry names its finding as F and a number, not %q", k.ID, k.Finding)
	}
	file := filepath.Join(findings, k.Finding+".md")
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %s is closed, its file %s is gone, so it excuses nothing: remove the entry", k.ID, k.Finding, file)
	} else if err != nil {
		return err
	}
	return nil
}

// Metric is the entry that holds the line key, metric@run, as a known failure.
func (k KnownFailures) Metric(key string) (KnownFailure, bool) {
	for _, e := range k {
		if e.Kind == KnownMetric && e.ID == key {
			return e, true
		}
	}
	return KnownFailure{}, false
}

// Validate refuses an entry whose metric has no threshold in th, since nothing could fail it
// and nothing would ever show the entry is stale, and one whose at_most is not past the limit,
// since it would hold nothing.
func (k KnownFailures) Validate(th Thresholds) error {
	for _, e := range k {
		t, ok := th[e.ID]
		if e.Kind != KnownMetric {
			continue
		}
		if !ok {
			return fmt.Errorf("%s: the known failure %s names a metric with no threshold", e.ID, e.Finding)
		}
		if worseBy(t, *e.AtMost) <= 0 {
			return fmt.Errorf("%s: at_most %g is not past the limit %g, so the entry holds nothing", e.ID, *e.AtMost, t.Limit)
		}
	}
	return nil
}

// Judge is the one rule every consumer of the list applies to a line it holds: key's line of
// value against limit, in the direction better. The entry is met, so the fix has come and the
// entry must go, only when value meets the bare limit with no noise band, since only then would
// every consumer pass without it: the check judges with the band, p7Report by its target with
// none. Otherwise the line is held as known, unless Worse says it is past the entry's at_most.
// ok is false when the list holds no entry for key.
func (k KnownFailures) Judge(key string, value, limit float64, better Better) (e KnownFailure, ok, held bool) {
	e, ok = k.Metric(key)
	if !ok {
		return e, false, false
	}
	met := value < limit
	if better == Higher {
		met = value > limit
	}
	return e, true, !met && !e.worse(value, better)
}

// Worse says whether key's line of value is past its entry's at_most, worse than the known
// failure, so it fails as an unlisted miss would.
func (k KnownFailures) Worse(key string, value float64, better Better) (KnownFailure, bool) {
	e, ok := k.Metric(key)
	return e, ok && e.worse(value, better)
}

func (e KnownFailure) worse(value float64, better Better) bool {
	if e.AtMost == nil {
		return false
	}
	if better == Higher {
		return value < *e.AtMost
	}
	return value > *e.AtMost
}

// Apply marks the verdicts of the listed metrics by Judge against the threshold's limit. A held
// line is Known: recorded, reported, and not failed, whether the check's noise band would pass it
// or not. A met line fails with MeetsLimit, so the entry is removed with the fix. A line that
// failed for another cause, such as a RAM disk, still fails. verdicts is not changed.
func (k KnownFailures) Apply(verdicts []Verdict) []Verdict {
	out := make([]Verdict, len(verdicts))
	for i, v := range verdicts {
		out[i] = v
		if v.Status == Untracked || v.Status == Fail && v.Cause != PastLimit {
			continue
		}
		e, ok, held := k.Judge(v.Line.Key(), v.Line.Value, v.Threshold.Limit, v.Threshold.Better)
		switch {
		case !ok:
		case e.worse(v.Line.Value, v.Threshold.Better):
			out[i].Status, out[i].Cause, out[i].Known = Fail, WorseThanKnown, e
		case held:
			out[i].Status, out[i].Cause, out[i].Known = Known, "", e
		default:
			out[i].Status, out[i].Cause, out[i].Known = Fail, MeetsLimit, e
		}
	}
	return out
}
