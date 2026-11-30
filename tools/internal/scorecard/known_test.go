package scorecard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// knownFixture writes a known-failures file with text and a findings folder holding the files
// of open, and returns both paths.
func knownFixture(t *testing.T, text string, open ...string) (path, findings string) {
	t.Helper()
	dir := t.TempDir()
	findings = filepath.Join(dir, "findings")
	if err := os.Mkdir(findings, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range open {
		if err := os.WriteFile(filepath.Join(findings, f+".md"), []byte("# "+f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path = filepath.Join(dir, KnownFailuresFile)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, findings
}

const f36 = `[{"id": "p7.core.view.machines_every_row@full", "kind": "metric", "finding": "F36", "at_most": 2200, "reason": "read whole"}]`

// An entry whose finding is open loads; once its finding file is deleted, the finding is
// closed and the same list fails, naming the entry and the missing file.
func TestAKnownFailureWhoseFindingIsClosedFails(t *testing.T) {
	t.Parallel()
	path, findings := knownFixture(t, f36, "F36")
	known, err := LoadKnownFailures(path, findings)
	if err != nil || len(known) != 1 || known[0].Finding != "F36" {
		t.Fatalf("an open finding: %v %+v", err, known)
	}
	path, findings = knownFixture(t, f36, "F37")
	if _, err := LoadKnownFailures(path, findings); err == nil || !strings.Contains(err.Error(), "F36 is closed") ||
		!strings.Contains(err.Error(), "remove the entry") {
		t.Fatalf("a closed finding: %v", err)
	}
}

// A listed metric past its limit is known, not failed; one that meets its limit fails so the
// entry goes; a listed line that failed on a RAM disk still fails; an unlisted line is as
// before.
func TestApplyHoldsAListedMissAndFailsAListedPass(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"p7.core.view.machines_every_row@full": {Limit: 100, Better: Lower, Noise: 0.5},
		"p7.other@full":                        {Limit: 100, Better: Lower, Noise: 0.5},
	}
	known := KnownFailures{{ID: "p7.core.view.machines_every_row@full", Kind: KnownMetric, Finding: "F36", Reason: "r", AtMost: ptr(2200)}}
	missed := []Line{line("p7.core.view.machines_every_row", "full", 1095), line("p7.other", "full", 200)}
	verdicts := known.Apply(Check(th, missed, "linux"))
	if v := verdicts[0]; v.Status != Known || v.Known.Finding != "F36" || v.Line.Value != 1095 {
		t.Errorf("a listed miss: %+v", v)
	}
	if v := verdicts[1]; v.Status != Fail || v.Cause != PastLimit || v.Known.ID != "" {
		t.Errorf("an unlisted miss: %+v", v)
	}
	met := known.Apply(Check(th, []Line{line("p7.core.view.machines_every_row", "full", 90)}, "linux"))
	if v := met[0]; v.Status != Fail || v.Cause != MeetsLimit || v.Known.ID != "p7.core.view.machines_every_row@full" {
		t.Errorf("a listed line that meets its limit: %+v", v)
	}
	onRAM := line("p7.core.view.machines_every_row", "full", 1095)
	onRAM.Stores = "tmpfs"
	if v := known.Apply(Check(th, []Line{onRAM}, "linux"))[0]; v.Status != Fail || v.Cause != OnRAMDisk {
		t.Errorf("a listed line on a RAM disk: %+v", v)
	}
	quick := Thresholds{"p7.q@quick": {Limit: 100, Better: Lower, Noise: 0.5}}
	listed := KnownFailures{{ID: "p7.q@quick", Kind: KnownMetric, Finding: "F36", Reason: "r", AtMost: ptr(2200)}}
	slow := []Line{line("p7.q", "quick", 1095)}
	if retry := Retry(listed.Apply(Check(quick, slow, "linux"))); len(retry) != 0 {
		t.Errorf("a known quick miss was measured again: %+v", retry)
	}
	if retry := Retry(Check(quick, slow, "linux")); len(retry) != 1 {
		t.Errorf("an unlisted quick miss: %+v", retry)
	}
}

// An entry whose metric has no threshold could never be shown stale, so it fails.
func TestAKnownFailureWithNoThresholdFails(t *testing.T) {
	t.Parallel()
	known := KnownFailures{{ID: "p7.core.view.machines_every_row@full", Kind: KnownMetric, Finding: "F36", Reason: "r", AtMost: ptr(2200)}}
	if err := known.Validate(Thresholds{"p7.core.view.machines_every_row@quick": {Limit: 1, Better: Lower}}); err == nil ||
		!strings.Contains(err.Error(), "no threshold") {
		t.Errorf("no threshold: %v", err)
	}
	if err := known.Validate(Thresholds{"p7.core.view.machines_every_row@full": {Limit: 1, Better: Lower}}); err != nil {
		t.Errorf("with its threshold: %v", err)
	}
}

// An id listed twice fails, and so does each malformed entry; a missing file is an empty list.
func TestKnownFailuresRefuseADuplicateAndAMalformedEntry(t *testing.T) {
	t.Parallel()
	entry := func(id, kind, finding, reason string) string {
		return `{"id": "` + id + `", "kind": "` + kind + `", "finding": "` + finding + `", "at_most": 2200, "reason": "` + reason + `"}`
	}
	good := entry("a.b@full", "metric", "F36", "r")
	for _, c := range []struct{ text, want string }{
		{"[" + good + ", " + good + "]", "listed twice"},
		{"[" + entry("a.b@full", "go-test", "F36", "r") + "]", `kind "go-test"`},
		{"[" + entry("a.b", "metric", "F36", "r") + "]", "metric@run"},
		{"[" + entry("a.b@", "metric", "F36", "r") + "]", "metric@run"},
		{"[" + entry("a.b@full", "metric", "36", "r") + "]", "F and a number"},
		{"[" + entry("a.b@full", "metric", "F36", " ") + "]", "needs a reason"},
		{"[" + entry("", "metric", "F36", "r") + "]", "no id"},
		{`[{"id": "a.b@full", "kind": "metric", "finding": "F36", "at_most": 2200, "reason": "r", "test": "x"}]`, `the member "test"`},
		{`[{"id": "a.b@full", "kind": "metric", "finding": "F36", "reason": "r"}]`, "needs at_most"},
		{"[" + good + "] {not json", "invalid character"},
		{"[" + good + `] [{"id":""}]`, "after top-level value"},
		{"[" + good + "] []", "after top-level value"},
		{`[{"ID": "a.b@full", "kind": "metric", "finding": "F36", "at_most": 2200, "reason": "r"}]`, `the member "ID"`},
		{`[{"id": "a.b@full", "Kind": "metric", "finding": "F36", "at_most": 2200, "reason": "r"}]`, `the member "Kind"`},
	} {
		path, findings := knownFixture(t, c.text, "F36")
		if _, err := LoadKnownFailures(path, findings); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.text, err, c.want)
		}
	}
	known, err := LoadKnownFailures(filepath.Join(t.TempDir(), KnownFailuresFile), t.TempDir())
	if err != nil || len(known) != 0 {
		t.Errorf("a missing file: %v %+v", err, known)
	}
}

// The repository's list holds: each finding is open, each metric has a threshold, and the
// count is within the ceiling of quality.known_failures, so the list cannot grow unless the
// orchestrator loosens it.
func TestTheRepositoryKnownFailuresHold(t *testing.T) {
	t.Parallel()
	th, err := LoadThresholds("../../testdata/scorecard/thresholds.json")
	if err != nil {
		t.Fatal(err)
	}
	path := KnownFailuresBeside("../../testdata/scorecard/thresholds.json")
	if want := filepath.Join("..", "..", "..", FindingsDir); FindingsFor(path) != want {
		t.Errorf("the findings for %s are %s, want %s", path, FindingsFor(path), want)
	}
	known, err := LoadKnownFailures(path, FindingsFor(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := known.Validate(th); err != nil {
		t.Fatal(err)
	}
	ceiling, ok := th[MetricKnownFailures+"@"+RunDevLoop]
	if !ok {
		t.Fatalf("no threshold %s@%s", MetricKnownFailures, RunDevLoop)
	}
	if float64(len(known)) > ceiling.Limit {
		t.Errorf("%d known failures against the ceiling %g", len(known), ceiling.Limit)
	}
}

// The check and p7Report agree on a listed metric at every value, because both ask Judge: the
// check against the threshold's limit with its 50% band, p7Report against its target with none.
// An entry is met, "remove the entry", only where both would pass without it; between the
// limit and the band it stays and the line is known, though the check alone would pass it.
func TestTheCheckAndP7ReportAgreeOnAListedMetric(t *testing.T) {
	t.Parallel()
	const key, limit = "p7.core.view.machines_every_row@full", 100.0
	th := Thresholds{key: {Limit: limit, Better: Lower, Noise: 0.5}}
	listed := KnownFailures{{ID: key, Kind: KnownMetric, Finding: "F36", Reason: "r", AtMost: ptr(2200)}}
	// p7Report's rule: a value at or past its target fails unless Judge holds it as known.
	p7Fails := func(known KnownFailures, value float64) bool {
		if value < limit {
			return false
		}
		_, ok, held := known.Judge(key, value, limit, Lower)
		return !ok || !held
	}
	for _, c := range []struct {
		value  float64
		status Status
		cause  Cause
	}{
		{99, Fail, MeetsLimit},
		{100.38, Known, ""},
		{120, Known, ""},
		{149, Known, ""},
		{151, Known, ""},
		{1095, Known, ""},
	} {
		lines := []Line{line("p7.core.view.machines_every_row", "full", c.value)}
		v := listed.Apply(Check(th, lines, "linux"))[0]
		if v.Status != c.status || v.Cause != c.cause {
			t.Errorf("%g ms listed: the check says %s %q, want %s %q", c.value, v.Status, v.Cause, c.status, c.cause)
		}
		met := v.Cause == MeetsLimit
		if p7Fails(listed, c.value) {
			t.Errorf("%g ms listed: p7Report fails", c.value)
		}
		// Met means every consumer passes without the entry; held means one of them would not.
		unlisted := Check(th, lines, "linux")[0]
		bothPass := unlisted.Status == Pass && !p7Fails(nil, c.value)
		if met != bothPass {
			t.Errorf("%g ms: met %v, but without the entry the check says %s and p7Report fails %v", c.value, met, unlisted.Status, p7Fails(nil, c.value))
		}
	}
}

func ptr(v float64) *float64 { return &v }

// A listed miss past the entry's at_most fails as an unlisted miss would, in the check and in
// p7Report's rule; an at_most that is not past the limit holds nothing and is refused.
func TestAListedMissPastAtMostFails(t *testing.T) {
	t.Parallel()
	const key = "p7.core.view.machines_every_row@full"
	th := Thresholds{key: {Limit: 100, Better: Lower, Noise: 0.5}}
	listed := KnownFailures{{ID: key, Kind: KnownMetric, Finding: "F36", Reason: "r", AtMost: ptr(2200)}}
	for value, want := range map[float64]Status{2200: Known, 2201: Fail, 60_000_000: Fail} {
		v := listed.Apply(Check(th, []Line{line("p7.core.view.machines_every_row", "full", value)}, "linux"))[0]
		_, _, held := listed.Judge(key, value, 100, Lower)
		_, worse := listed.Worse(key, value, Lower)
		if v.Status != want || (want == Fail) != (v.Cause == WorseThanKnown) || held == worse || worse != (want == Fail) {
			t.Errorf("%g ms: %s %q, held %v, worse %v; want %s", value, v.Status, v.Cause, held, worse, want)
		}
	}
	for _, atMost := range []float64{100, 50} {
		bad := KnownFailures{{ID: key, Kind: KnownMetric, Finding: "F36", Reason: "r", AtMost: ptr(atMost)}}
		if err := bad.Validate(th); err == nil || !strings.Contains(err.Error(), "not past the limit") {
			t.Errorf("at_most %g: %v", atMost, err)
		}
	}
}
