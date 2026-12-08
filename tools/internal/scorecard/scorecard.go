// Package scorecard records measurements as JSON lines and checks them against thresholds
// that only tighten (docs/contributing/gates.md, "Q4: The scorecard
// and its ratchets"). A measurement run appends one Line per metric; Check compares the
// newest line of each metric and run kind with its Threshold, or with the limit the
// threshold keeps for the line's host. A quick run's latency is judged on its best line
// instead, because the quick gate measures up to three times (F170). Ratchet moves that
// limit to a better measured value, never to a worse one.
package scorecard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// Line is one measurement of one metric in one run.
type Line struct {
	// Metric is a stable identifier, such as p7.transport.intent_acceptance.
	Metric string  `json:"metric"`
	Value  float64 `json:"value"`
	// Unit names Value's unit: ms, MiB, percent, ratio or count.
	Unit string `json:"unit"`
	// Stat names the statistic: p50, p95, max, mean or value.
	Stat string `json:"stat"`
	// N is the number of samples behind Value.
	N int `json:"n"`
	// Run is the run kind: full, quick or eval. Thresholds are kept per kind, because a
	// quick run measures smaller datasets than a full one.
	Run    string `json:"run"`
	Commit string `json:"commit,omitempty"`
	// Host is the machine's host name, a record only: no limit is chosen by it.
	Host string `json:"host,omitempty"`
	// OS is the operating system the measurement ran on, as runtime.GOOS names it: the host
	// a threshold's own limit for one host is chosen by. The lines the Rust measurements
	// write carry none, and the checker names the host for those.
	OS string `json:"os,omitempty"`
	// Stores is the type of the filesystem the measured daemons' stores were on, such as
	// ext4, apfs or tmpfs, empty for a line that measured no store. A latency measured on a
	// RAM disk pays nothing for a commit's sync and fails the check (F173).
	Stores string `json:"stores,omitempty"`
	// Attempt numbers the run of the quick gate that measured the line, from 1. It is zero
	// for a measurement that runs once.
	Attempt int `json:"attempt,omitempty"`
	// Runner is the runner the run declared itself to be, such as throttled, empty for none.
	// CPUQuota is the CPU quota, in CPUs, the measuring process's cgroup had, zero for none.
	// A line that declares a runner and ran under a quota is held to that runner's own limit
	// where one exists (F174).
	Runner   string    `json:"runner,omitempty"`
	CPUQuota float64   `json:"cpu_quota,omitempty"`
	At       time.Time `json:"at"`
}

// BestOfRuns says whether l is judged on the best of its key's lines rather than the newest:
// a quick run's latency, or a smoke time of the development loop's measures. The quick gate
// measures again when one misses its limit, up to three runs, and every run's line stays in
// the file (F170); forge-dev-loop times smoke three times over the same way.
func (l Line) BestOfRuns() bool { return (l.Run == RunQuick || l.Run == RunDevLoop) && l.Unit == "ms" }

// ramDisks are the filesystems that keep their files in memory, where a sync costs nothing.
var ramDisks = []string{"tmpfs", "ramfs"}

// OnRAMDisk says whether l is a latency whose stores were on a RAM disk.
func (l Line) OnRAMDisk() bool { return l.Unit == "ms" && slices.Contains(ramDisks, l.Stores) }

// Throttle is how a line's declared runner and its CPU quota agree.
type Throttle string

// The throttles.
const (
	// Unthrottled is a line with neither a declared runner nor a CPU quota.
	Unthrottled Throttle = "unthrottled"
	// Throttled is a line that declares its runner and ran under a CPU quota: the one kind
	// held to a runner's own limit.
	Throttled Throttle = "throttled"
	// QuotaUndeclared is a line that ran under a CPU quota without declaring a runner. It is
	// held to its host's unthrottled limit, and the check says so.
	QuotaUndeclared Throttle = "quota undeclared"
	// RunnerWithoutQuota is a line that declares a runner but ran under no CPU quota. It is
	// held to its host's unthrottled limit, and the check says so.
	RunnerWithoutQuota Throttle = "runner without quota"
)

// Throttle says how l's declared runner and its CPU quota agree.
func (l Line) Throttle() Throttle {
	switch {
	case l.Runner != "" && l.CPUQuota > 0:
		return Throttled
	case l.CPUQuota > 0:
		return QuotaUndeclared
	case l.Runner != "":
		return RunnerWithoutQuota
	}
	return Unthrottled
}

// HostOf is the host l is held to: its own OS, or fallback when it records none, followed by
// its runner, as linux/throttled, when it declares one and ran under a CPU quota.
func (l Line) HostOf(fallback string) string {
	host := fallback
	if l.OS != "" {
		host = l.OS
	}
	if l.Throttle() == Throttled {
		return host + "/" + l.Runner
	}
	return host
}

// Key is the metric and run kind a threshold applies to.
func (l Line) Key() string { return l.Metric + "@" + l.Run }

// Better says which direction improves a metric.
type Better string

// The directions.
const (
	Lower  Better = "lower"
	Higher Better = "higher"
)

// Threshold is a metric's limit. Noise is the fraction a value may pass the limit by and
// still pass, because repeated runs on one host differ by about that much. Floor is the
// tightest limit a ratchet may set, zero for none: a measurement far below what a shared
// runner can repeat would otherwise ratchet a limit into its jitter. Reason records why the
// limit last loosened, required whenever a limit moves the wrong way.
//
// Target is the design target the plan sets for the metric, zero where none is recorded. The
// measurement itself fails a value past it. A host's own limit may never pass a value past
// it, noise band included. Hosts holds the own limits of the hosts whose cost differs from
// the shared limit's for a recorded reason, by the OS a Line records. Every other host is
// held to the shared limit.
type Threshold struct {
	Limit  float64              `json:"limit"`
	Unit   string               `json:"unit"`
	Better Better               `json:"better"`
	Noise  float64              `json:"noise"`
	Floor  float64              `json:"floor,omitempty"`
	Reason string               `json:"reason,omitempty"`
	Target float64              `json:"target,omitempty"`
	Hosts  map[string]HostLimit `json:"hosts,omitempty"`
}

// HostLimit is a metric's limit on one host. It keeps the shared limit's unit and direction,
// and the shared floor when it names none. Reason says why the host differs and Finding names
// the finding that records it. A ratchet keeps both, because tightening does not change why.
type HostLimit struct {
	Limit   float64 `json:"limit"`
	Noise   float64 `json:"noise"`
	Floor   float64 `json:"floor,omitempty"`
	Reason  string  `json:"reason"`
	Finding string  `json:"finding"`
}

// knownHosts are the hosts a HostLimit may name, as runtime.GOOS names their operating
// systems, and the throttled runner on Linux (F174). A limit under another name would never
// apply, so it is refused rather than kept.
var knownHosts = []string{"darwin", "linux", "linux/" + RunnerThrottled}

// For is the threshold a line on host is held to, and the name of the host whose own limit it
// is, empty for the shared one. A runner's host, such as linux/throttled, without a limit of
// its own is held to its operating system's own limit where one exists. The result holds no
// Hosts.
func (t Threshold) For(host string) (Threshold, string) {
	name := host
	own, ok := t.Hosts[name]
	if os, _, runner := strings.Cut(host, "/"); runner && !ok {
		name = os
		own, ok = t.Hosts[name]
	}
	t.Hosts = nil
	if !ok {
		return t, ""
	}
	t.Limit, t.Noise, t.Reason = own.Limit, own.Noise, own.Reason
	if own.Floor != 0 {
		t.Floor = own.Floor
	}
	return t, name
}

// Thresholds are the limits by Line.Key.
type Thresholds map[string]Threshold

// Status is a verdict's outcome.
type Status string

// The statuses.
const (
	Pass      Status = "pass"
	Fail      Status = "fail"
	Untracked Status = "untracked"
	// Known is a line past its limit that a known failure holds: recorded, reported and not
	// failed (KnownFailures.Apply).
	Known Status = "known"
)

// Cause is why a line failed.
type Cause string

// The causes.
const (
	// PastLimit is a value past its limit by more than its noise band.
	PastLimit Cause = "past its limit"
	// OnRAMDisk is a latency whose stores were on a RAM disk, whatever its value (F173).
	OnRAMDisk Cause = "measured on a RAM disk"
	// MeetsLimit is a line a known failure holds that now meets its limit, so the entry must
	// go.
	MeetsLimit Cause = "meets its limit, so its known-failure entry must go"
	// WorseThanKnown is a line a known failure holds that is past the entry's at_most.
	WorseThanKnown Cause = "worse than its known failure"
)

// Verdict is the line of one key a check judged against the threshold it was held to: the
// newest, or the best of a quick run's latencies. Host names the host whose own limit that
// was, empty for the shared limit. Runs holds every value the key's lines measured, in file
// order, when the line is the best of more than one. Cause says why a failed line failed.
// Known is the known failure that holds the line, after KnownFailures.Apply, empty for none.
type Verdict struct {
	Line      Line
	Threshold Threshold
	Host      string
	Status    Status
	Cause     Cause
	Runs      []float64
	Known     KnownFailure
}

// Append writes lines to path, one JSON document each, creating the file when it does not
// exist. An empty path writes nothing, so a measurement can record unconditionally.
func Append(path string, lines ...Line) error {
	if path == "" || len(lines) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, l := range lines {
		if err := l.validate(); err != nil {
			return err
		}
		data, err := json.Marshal(l)
		if err != nil {
			return err
		}
		buf.Write(data)
		buf.WriteByte('\n')
	}
	// The file is opened inside its own directory, so the name cannot reach elsewhere.
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	f, err := root.OpenFile(filepath.Base(path), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.Join(err, root.Close())
	}
	_, err = f.Write(buf.Bytes())
	return errors.Join(err, f.Close(), root.Close())
}

func (l Line) validate() error {
	switch {
	case l.Metric == "" || strings.ContainsAny(l.Metric, "@ \t\n"):
		return fmt.Errorf("scorecard: metric %q must be a non-empty identifier without @ or spaces", l.Metric)
	case l.Run == "":
		return fmt.Errorf("scorecard: %s has no run kind", l.Metric)
	case math.IsNaN(l.Value) || math.IsInf(l.Value, 0):
		return fmt.Errorf("scorecard: %s has no finite value", l.Metric)
	case l.Runner != "" && !slices.Contains(runners, l.Runner):
		return fmt.Errorf("scorecard: %s declares the runner %q, none of %s (%s)", l.Metric, l.Runner, strings.Join(runners, ", "), EnvRunner)
	}
	return nil
}

// ThrottleNotes say which lines were measured under a CPU quota they did not declare, and
// which declared a runner but ran under no quota, one note each with its count. Both are held
// to their host's unthrottled limit, so neither fails a check, but neither may pass unseen
// (F174).
func ThrottleNotes(lines []Line) []string {
	var undeclared, unquoted []Line
	for _, l := range lines {
		switch l.Throttle() {
		case QuotaUndeclared:
			undeclared = append(undeclared, l)
		case RunnerWithoutQuota:
			unquoted = append(unquoted, l)
		case Unthrottled, Throttled:
		}
	}
	var notes []string
	if len(undeclared) > 0 {
		notes = append(notes, fmt.Sprintf("%d line(s) ran under a CPU quota of %g CPUs and declare no runner (%s); they are held to the unthrottled limits",
			len(undeclared), undeclared[0].CPUQuota, EnvRunner))
	}
	if len(unquoted) > 0 {
		notes = append(notes, fmt.Sprintf("%d line(s) declare the %s runner but ran under no CPU quota; they are held to the unthrottled limits",
			len(unquoted), unquoted[0].Runner))
	}
	return notes
}

// Read returns every line of the scorecard at path, in file order.
func Read(path string) ([]Line, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the caller's own scorecard file.
	if err != nil {
		return nil, err
	}
	var out []Line
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for n := 1; scanner.Scan(); n++ {
		text := bytes.TrimSpace(scanner.Bytes())
		if len(text) == 0 {
			continue
		}
		var l Line
		if err := json.Unmarshal(text, &l); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		if err := l.validate(); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		out = append(out, l)
	}
	return out, scanner.Err()
}

// LoadThresholds reads the thresholds file at path. Every threshold needs a direction and a
// non-negative noise band. Every host's own limit needs a known host, a reason and a finding,
// and, where the threshold records a design target, a noise band's edge no looser than it.
func LoadThresholds(path string) (Thresholds, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the repository's thresholds file.
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var th Thresholds
	if err := decoder.Decode(&th); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for key, t := range th {
		if t.Better != Lower && t.Better != Higher {
			return nil, fmt.Errorf("%s: %s: better must be %q or %q", path, key, Lower, Higher)
		}
		if t.Noise < 0 || t.Noise >= 1 {
			return nil, fmt.Errorf("%s: %s: noise must be a fraction from 0 to below 1", path, key)
		}
		if !strings.Contains(key, "@") {
			return nil, fmt.Errorf("%s: %s: a key is metric@run", path, key)
		}
		if err := t.validateHosts(); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, key, err)
		}
	}
	return th, nil
}

// findingName is how findings.md names a finding.
var findingName = regexp.MustCompile(`^F[0-9]+$`)

// validateHosts refuses a host's own limit that could never apply, that says neither why nor
// where it is recorded, or that would pass a value past the design target.
func (t Threshold) validateHosts() error {
	for host, own := range t.Hosts {
		switch {
		case !slices.Contains(knownHosts, host):
			return fmt.Errorf("host %q is none of %s", host, strings.Join(knownHosts, ", "))
		case own.Noise < 0 || own.Noise >= 1:
			return fmt.Errorf("%s: noise must be a fraction from 0 to below 1", host)
		case math.IsNaN(own.Limit) || math.IsInf(own.Limit, 0):
			return fmt.Errorf("%s: the limit is not finite", host)
		case strings.TrimSpace(own.Reason) == "":
			return fmt.Errorf("%s: a host's own limit needs a reason", host)
		case !findingName.MatchString(own.Finding):
			return fmt.Errorf("%s: a host's own limit names its finding as F and a number, not %q", host, own.Finding)
		}
		if t.Target == 0 {
			continue
		}
		edge := own.Limit * (1 + own.Noise)
		looser := edge > t.Target
		if t.Better == Higher {
			edge = own.Limit * (1 - own.Noise)
			looser = edge < t.Target
		}
		if looser {
			return fmt.Errorf("%s: the limit %g within %g%% passes %g, looser than the design target %g",
				host, own.Limit, own.Noise*100, edge, t.Target)
		}
	}
	return nil
}

// WriteThresholds writes th to path in a stable order, so a ratchet's diff shows only the
// limits it moved.
func WriteThresholds(path string, th Thresholds) error {
	keys := make([]string, 0, len(th))
	for k := range th {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var buf bytes.Buffer
	buf.WriteString("{\n")
	for i, k := range keys {
		key, _ := json.Marshal(k)
		value, err := json.Marshal(th[k])
		if err != nil {
			return err
		}
		fmt.Fprintf(&buf, "  %s: %s", key, value)
		if i < len(keys)-1 {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteString("}\n")
	return atomicfile.Write(path, buf.Bytes(), 0o644, 0o755)
}

// judged is the line of one key that a check holds to its limit, with every value the key's
// lines measured when that is the best of more than one run.
type judged struct {
	line Line
	runs []float64
}

// judge picks the line of each key a check holds to its limit, in key order: the newest, or
// for a quick run's latency the best by the threshold's direction, lower where it has none.
func judge(th Thresholds, lines []Line) []judged {
	byKey := map[string][]Line{}
	for _, l := range lines {
		byKey[l.Key()] = append(byKey[l.Key()], l)
	}
	out := make([]judged, 0, len(byKey))
	for _, key := range slices.Sorted(maps.Keys(byKey)) {
		all := byKey[key]
		pick := all[len(all)-1]
		if !pick.BestOfRuns() || len(all) == 1 {
			out = append(out, judged{line: pick})
			continue
		}
		higher := th[key].Better == Higher
		runs := make([]float64, 0, len(all))
		for _, l := range all {
			runs = append(runs, l.Value)
			if higher && l.Value > pick.Value || !higher && l.Value < pick.Value {
				pick = l
			}
		}
		out = append(out, judged{line: pick, runs: runs})
	}
	return out
}

// worseBy is how far value is past limit in the bad direction, as a fraction of the limit.
// A value on the good side gives a negative number.
func worseBy(t Threshold, value float64) float64 {
	if t.Limit == 0 {
		switch {
		case t.Better == Lower && value > 0, t.Better == Higher && value < 0:
			return math.Inf(1)
		default:
			return -1
		}
	}
	diff := value - t.Limit
	if t.Better == Higher {
		diff = -diff
	}
	return diff / math.Abs(t.Limit)
}

// Stale are the lines of a scorecard file that commit did not measure: lines without a
// commit, or with another one, such as an old local file's lines that a run on commit
// added to and that would otherwise be checked as its own. Short hashes of different
// lengths name the same commit when one starts the other. An empty commit makes none stale.
func Stale(lines []Line, commit string) []Line {
	var out []Line
	for _, l := range lines {
		if commit != "" && (l.Commit == "" || !strings.HasPrefix(l.Commit, commit) && !strings.HasPrefix(commit, l.Commit)) {
			out = append(out, l)
		}
	}
	return out
}

// Check gives a verdict for the newest line of every key in lines, or for the best of a quick
// run's latencies, with every run's value. A line whose key has no threshold is Untracked. A
// line is held to its host's own limit when the threshold keeps one, and to the shared limit
// otherwise. host names the host of a line that records no OS. A line passes when it is no
// further past that limit than its noise band. A latency measured on a RAM disk fails
// whatever its value, because its limit was taken with the stores on a disk (F173).
func Check(th Thresholds, lines []Line, host string) []Verdict {
	var out []Verdict
	for _, j := range judge(th, lines) {
		l := j.line
		shared, ok := th[l.Key()]
		if !ok {
			out = append(out, Verdict{Line: l, Status: Untracked, Runs: j.runs})
			continue
		}
		t, own := shared.For(l.HostOf(host))
		v := Verdict{Line: l, Threshold: t, Host: own, Status: Pass, Runs: j.runs}
		switch {
		case l.OnRAMDisk():
			v.Status, v.Cause = Fail, OnRAMDisk
		case worseBy(t, l.Value) > t.Noise:
			v.Status, v.Cause = Fail, PastLimit
		}
		out = append(out, v)
	}
	return out
}

// Retry are the verdicts another run of the quick gate could change: a quick run's latency
// past its limit on its best line so far (F170). A line on a RAM disk is not one.
func Retry(verdicts []Verdict) []Verdict {
	var out []Verdict
	for _, v := range verdicts {
		if v.Status == Fail && v.Cause == PastLimit && v.Line.BestOfRuns() {
			out = append(out, v)
		}
	}
	return out
}

// Missing are the keys of the thresholds of run kind that no line in lines measured, in key
// order. Check walks lines, not thresholds, so without this a measurement that stopped
// writing its line would pass in silence (rust-r2.md, "What runs").
func Missing(th Thresholds, lines []Line, run string) []string {
	measured := map[string]bool{}
	for _, l := range lines {
		measured[l.Key()] = true
	}
	var out []string
	for key := range th {
		if strings.HasSuffix(key, "@"+run) && !measured[key] {
			out = append(out, key)
		}
	}
	slices.Sort(out)
	return out
}

// Change is one limit a ratchet moved. Host names the host whose own limit it was, empty for
// the shared limit.
type Change struct {
	Key      string
	Host     string
	From, To float64
}

// Ratchet tightens each limit whose judged measurement, the line Check holds to it, beats it
// by more than its noise band: the new limit is the measurement with the noise band's margin
// added, so the next ordinary run still passes, and never tighter than the threshold's
// floor. The limit it moves is the one Check holds the line to: the host's own limit when the
// threshold keeps one, which keeps its reason and finding, and the shared limit otherwise.
// host names the host of a line that records no OS. A latency measured on a RAM disk moves
// no limit. A limit never loosens here; that takes an edit with a Reason. It returns the new
// thresholds and what moved.
func Ratchet(th Thresholds, lines []Line, host string) (Thresholds, []Change) {
	out := Thresholds{}
	for k, t := range th {
		out[k] = t
	}
	var changes []Change
	for _, j := range judge(th, lines) {
		l := j.line
		shared, ok := th[l.Key()]
		if !ok || l.OnRAMDisk() {
			continue
		}
		t, own := shared.For(l.HostOf(host))
		if worseBy(t, l.Value) >= -t.Noise {
			continue
		}
		limit := l.Value * (1 + t.Noise)
		if t.Better == Higher {
			limit = l.Value * (1 - t.Noise)
		}
		limit = roundSignificant(limit, 3)
		if t.Floor != 0 && worseBy(t, t.Floor) > worseBy(t, limit) {
			limit = t.Floor
		}
		if worseBy(t, limit) >= 0 {
			continue
		}
		if own == "" {
			changes = append(changes, Change{Key: l.Key(), From: t.Limit, To: limit})
			shared.Limit = limit
			shared.Reason = ""
			out[l.Key()] = shared
			continue
		}
		changes = append(changes, Change{Key: l.Key(), Host: own, From: t.Limit, To: limit})
		hosts := maps.Clone(shared.Hosts)
		moved := hosts[own]
		moved.Limit = limit
		hosts[own] = moved
		shared.Hosts = hosts
		out[l.Key()] = shared
	}
	return out, changes
}

// roundSignificant keeps digits significant figures of v, so a ratcheted limit reads as a
// number a person would write.
func roundSignificant(v float64, digits int) float64 {
	if v == 0 {
		return 0
	}
	scale := math.Pow(10, float64(digits)-math.Ceil(math.Log10(math.Abs(v))))
	return math.Round(v*scale) / scale
}
