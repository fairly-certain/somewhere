package scorecard

import (
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func line(metric, run string, value float64) Line {
	return Line{Metric: metric, Run: run, Value: value, Unit: "ms", Stat: "p95", N: 10, At: time.Unix(0, 0).UTC()}
}

func TestAppendAndReadRoundTrip(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "scorecard.jsonl")
	if err := Append(path, line("p7.a", "quick", 1)); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, line("p7.b", "quick", 2), line("p7.a", "quick", 3)); err != nil {
		t.Fatal(err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[2].Value != 3 || got[1].Metric != "p7.b" {
		t.Fatalf("read back %+v", got)
	}
}

func TestAppendWithNoPathWritesNothing(t *testing.T) {
	t.Parallel()
	if err := Append("", line("p7.a", "quick", 1)); err != nil {
		t.Fatal(err)
	}
}

func TestAppendRefusesAnInvalidLine(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "s.jsonl")
	for _, l := range []Line{line("", "quick", 1), line("a b", "quick", 1), line("a@b", "quick", 1), line("p7.a", "", 1)} {
		if err := Append(path, l); err == nil {
			t.Errorf("%+v was accepted", l)
		}
	}
}

func TestCheckUsesTheNewestLineAndTheNoiseBand(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"p7.lat@quick":  {Limit: 100, Better: Lower, Noise: 0.1},
		"eval.ok@eval":  {Limit: 0.8, Better: Higher, Noise: 0.05},
		"p7.over@quick": {Limit: 100, Better: Lower, Noise: 0.1},
	}
	lines := []Line{
		line("p7.lat", "quick", 500), // an older line the newer one replaces
		line("p7.lat", "quick", 109), // within the 10% band
		line("eval.ok", "eval", 0.75),
		line("p7.over", "quick", 111),
		line("p7.new", "quick", 1),
	}
	got := map[string]Status{}
	for _, v := range Check(th, lines, "linux") {
		got[v.Line.Key()] = v.Status
	}
	want := map[string]Status{"p7.lat@quick": Pass, "eval.ok@eval": Fail, "p7.over@quick": Fail, "p7.new@quick": Untracked}
	for k, s := range want {
		if got[k] != s {
			t.Errorf("%s: %s, want %s", k, got[k], s)
		}
	}
}

func TestRatchetOnlyTightens(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"p7.fast@full":  {Limit: 100, Better: Lower, Noise: 0.2},
		"p7.close@full": {Limit: 100, Better: Lower, Noise: 0.2},
		"p7.worse@full": {Limit: 100, Better: Lower, Noise: 0.2},
		"eval.ok@eval":  {Limit: 0.5, Better: Higher, Noise: 0.1},
	}
	lines := []Line{
		line("p7.fast", "full", 10),
		line("p7.close", "full", 90),
		line("p7.worse", "full", 150),
		line("eval.ok", "eval", 0.9),
	}
	out, changes := Ratchet(th, lines, "linux")
	if out["p7.fast@full"].Limit != 12 {
		t.Errorf("fast: %v, want 12", out["p7.fast@full"].Limit)
	}
	if out["p7.close@full"].Limit != 100 || out["p7.worse@full"].Limit != 100 {
		t.Errorf("a limit within the band or behind it moved: %+v", out)
	}
	if out["eval.ok@eval"].Limit != 0.81 {
		t.Errorf("higher-is-better: %v, want 0.81", out["eval.ok@eval"].Limit)
	}
	if len(changes) != 2 {
		t.Errorf("changes %+v", changes)
	}
	if th["p7.fast@full"].Limit != 100 {
		t.Error("Ratchet changed its input")
	}
}

func TestRatchetStopsAtTheFloor(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"p7.a@quick":  {Limit: 100, Better: Lower, Noise: 0.5, Floor: 10},
		"eval.b@eval": {Limit: 0.5, Better: Higher, Noise: 0.1, Floor: 0.8},
	}
	out, _ := Ratchet(th, []Line{line("p7.a", "quick", 1), line("eval.b", "eval", 0.99)}, "linux")
	if out["p7.a@quick"].Limit != 10 || out["eval.b@eval"].Limit != 0.8 {
		t.Fatalf("%+v", out)
	}
	again, changes := Ratchet(out, []Line{line("p7.a", "quick", 1)}, "linux")
	if len(changes) != 0 || again["p7.a@quick"].Limit != 10 {
		t.Fatalf("a limit at its floor moved again: %+v", changes)
	}
}

// Missing names every threshold of the run kind with no line, so a measurement that stopped
// writing fails the check rather than passing in silence; another kind's thresholds and the
// lines without one are not its business.
func TestMissingNamesTheThresholdsOfAKindWithNoLine(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"p7.a@quick": {Limit: 10, Better: Lower},
		"p7.b@quick": {Limit: 10, Better: Lower},
		"p7.a@full":  {Limit: 100, Better: Lower},
	}
	lines := []Line{line("p7.a", "quick", 1), line("p7.c", "quick", 1)}
	if got := Missing(th, lines, "quick"); len(got) != 1 || got[0] != "p7.b@quick" {
		t.Errorf("quick: %v", got)
	}
	if got := Missing(th, lines, "full"); len(got) != 1 || got[0] != "p7.a@full" {
		t.Errorf("full: %v", got)
	}
	if got := Missing(th, nil, "eval"); len(got) != 0 {
		t.Errorf("eval: %v", got)
	}
}

func TestThresholdsRoundTripAndValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "thresholds.json")
	th := Thresholds{"p7.a@full": {Limit: 100, Unit: "ms", Better: Lower, Noise: 0.1}}
	if err := WriteThresholds(path, th); err != nil {
		t.Fatal(err)
	}
	got, err := LoadThresholds(path)
	if err != nil || !reflect.DeepEqual(got["p7.a@full"], th["p7.a@full"]) {
		t.Fatalf("%v %+v", err, got)
	}
	bad := filepath.Join(dir, "bad.json")
	for _, th := range []Thresholds{
		{"p7.a@full": {Limit: 1, Better: "sideways"}},
		{"p7.a@full": {Limit: 1, Better: Lower, Noise: 1}},
		{"p7.a": {Limit: 1, Better: Lower}},
	} {
		if err := WriteThresholds(bad, th); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadThresholds(bad); err == nil {
			t.Errorf("%+v loaded", th)
		}
	}
}

// onHost is l as measured on host.
func onHost(l Line, host string) Line {
	l.OS = host
	return l
}

// darwinOwn is a quick latency threshold with a limit of its own on the Mac, as F165 records.
func darwinOwn() Threshold {
	return Threshold{Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5, Floor: 10, Target: 250,
		Hosts: map[string]HostLimit{"darwin": {Limit: 20, Noise: 0.5, Reason: "fullfsync", Finding: "F165"}}}
}

// A line is held to its host's own limit where the threshold keeps one, and to the shared
// limit everywhere else: a metric without one behaves on every host as before, and a host
// limit never applies to the other host. The host is the line's own OS, or the checker's
// host for a line that records none, as the Rust measurements' lines do.
func TestCheckHoldsALineToItsHostsOwnLimit(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"p7.shared@quick": {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"p7.own@quick":    darwinOwn(),
	}
	type verdict struct {
		status Status
		host   string
		limit  float64
	}
	cases := []struct {
		name     string
		line     Line
		fallback string
		want     verdict
	}{
		{"no host limit, on Linux", onHost(line("p7.shared", "quick", 20), "linux"), "linux", verdict{Fail, "", 10}},
		{"no host limit, on the Mac", onHost(line("p7.shared", "quick", 20), "darwin"), "darwin", verdict{Fail, "", 10}},
		{"no host limit, within the band on the Mac", onHost(line("p7.shared", "quick", 14), "darwin"), "darwin", verdict{Pass, "", 10}},
		{"a host limit on its host", onHost(line("p7.own", "quick", 25), "darwin"), "linux", verdict{Pass, "darwin", 20}},
		{"a host limit on its host, past its band", onHost(line("p7.own", "quick", 31), "darwin"), "darwin", verdict{Fail, "darwin", 20}},
		{"a host limit on the other host", onHost(line("p7.own", "quick", 25), "linux"), "darwin", verdict{Fail, "", 10}},
		{"a line with no OS on the checker's host", line("p7.own", "quick", 25), "darwin", verdict{Pass, "darwin", 20}},
		{"a line with no OS elsewhere", line("p7.own", "quick", 25), "linux", verdict{Fail, "", 10}},
	}
	for _, c := range cases {
		got := Check(th, []Line{c.line}, c.fallback)
		if len(got) != 1 {
			t.Fatalf("%s: %+v", c.name, got)
		}
		v := got[0]
		if (verdict{v.Status, v.Host, v.Threshold.Limit}) != c.want {
			t.Errorf("%s: %s against %g (host %q), want %+v", c.name, v.Status, v.Threshold.Limit, v.Host, c.want)
		}
		if v.Threshold.Hosts != nil {
			t.Errorf("%s: the applied threshold kept the host limits", c.name)
		}
	}
}

// A host's own limit names a known host, its reason and its finding, and its noise band's
// edge may never be looser than the design target the threshold records; one exactly at the
// target, or on a metric with no target, loads.
func TestLoadThresholdsRefusesABadHostLimit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	with := func(mutate func(*Threshold)) Thresholds {
		th := darwinOwn()
		th.Hosts = map[string]HostLimit{"darwin": th.Hosts["darwin"]}
		mutate(&th)
		return Thresholds{"p7.own@quick": th}
	}
	setDarwin := func(change func(*HostLimit)) func(*Threshold) {
		return func(th *Threshold) {
			own := th.Hosts["darwin"]
			change(&own)
			th.Hosts["darwin"] = own
		}
	}
	refused := map[string]Thresholds{
		"above the target":         with(setDarwin(func(h *HostLimit) { h.Limit = 200 })),
		"its band past the target": with(setDarwin(func(h *HostLimit) { h.Limit = 170 })),
		"an unknown host": with(func(th *Threshold) {
			th.Hosts["mac"] = th.Hosts["darwin"]
		}),
		"no reason":           with(setDarwin(func(h *HostLimit) { h.Reason = " " })),
		"no finding":          with(setDarwin(func(h *HostLimit) { h.Finding = "" })),
		"a finding misnamed":  with(setDarwin(func(h *HostLimit) { h.Finding = "165" })),
		"a noise band of one": with(setDarwin(func(h *HostLimit) { h.Noise = 1 })),
		"higher, below the target": {"eval.ok@eval": {Limit: 0.9, Better: Higher, Noise: 0.1, Target: 0.8,
			Hosts: map[string]HostLimit{"linux": {Limit: 0.85, Noise: 0.1, Reason: "r", Finding: "F1"}}}},
	}
	for name, th := range refused {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		if err := WriteThresholds(path, th); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadThresholds(path); err == nil {
			t.Errorf("%s: loaded", name)
		} else if name == "above the target" && !strings.Contains(err.Error(), "looser than the design target 250") {
			t.Errorf("%s: %v", name, err)
		}
	}
	accepted := map[string]Thresholds{
		"at the target": with(setDarwin(func(h *HostLimit) { h.Limit = 250.0 / 1.5 })),
		"no target": with(func(th *Threshold) {
			th.Target = 0
			th.Hosts["darwin"] = HostLimit{Limit: 1e6, Reason: "r", Finding: "F2"}
		}),
	}
	for name, th := range accepted {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		if err := WriteThresholds(path, th); err != nil {
			t.Fatal(err)
		}
		got, err := LoadThresholds(path)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if !reflect.DeepEqual(got, th) {
			t.Errorf("%s: read back %+v", name, got)
		}
	}
}

// A ratchet moves the limit of the host its line ran on: the Mac's own limit, keeping its
// reason and finding, or the shared limit for a host without its own, as before.
func TestRatchetMovesTheLimitOfTheHostItRanOn(t *testing.T) {
	t.Parallel()
	th := Thresholds{"p7.own@quick": darwinOwn()}
	th["p7.own@quick"] = func() Threshold { t := th["p7.own@quick"]; t.Limit = 40; return t }()

	mac, changes := Ratchet(th, []Line{onHost(line("p7.own", "quick", 8), "darwin")}, "linux")
	got := mac["p7.own@quick"]
	if len(changes) != 1 || changes[0].Host != "darwin" || changes[0].From != 20 || changes[0].To != 12 {
		t.Errorf("the Mac's run: %+v", changes)
	}
	if got.Limit != 40 || got.Hosts["darwin"].Limit != 12 || got.Hosts["darwin"].Reason != "fullfsync" || got.Hosts["darwin"].Finding != "F165" {
		t.Errorf("the Mac's run moved %+v", got)
	}
	if th["p7.own@quick"].Hosts["darwin"].Limit != 20 {
		t.Error("Ratchet changed its input's host limits")
	}

	linux, changes := Ratchet(th, []Line{line("p7.own", "quick", 8)}, "linux")
	got = linux["p7.own@quick"]
	if len(changes) != 1 || changes[0].Host != "" || changes[0].To != 12 || got.Limit != 12 || got.Hosts["darwin"].Limit != 20 {
		t.Errorf("Linux's run: %+v, %+v", changes, got)
	}
	// The Mac's own floor is the shared one when it names none.
	floored, _ := Ratchet(th, []Line{onHost(line("p7.own", "quick", 1), "darwin")}, "darwin")
	if floored["p7.own@quick"].Hosts["darwin"].Limit != 10 {
		t.Errorf("past the floor: %+v", floored["p7.own@quick"])
	}
}

// The repository's thresholds load, and each limit a host keeps of its own sits on a metric
// whose design target is recorded, so the target holds it. Every P7 transport and View
// latency records its target, as internal/gates passes it to p7Report.
func TestTheRepositoryThresholdsHoldEveryHostLimitToItsTarget(t *testing.T) {
	t.Parallel()
	th, err := LoadThresholds("../../testdata/scorecard/thresholds.json")
	if err != nil {
		t.Fatal(err)
	}
	for key, threshold := range th {
		if len(threshold.Hosts) > 0 && threshold.Target == 0 {
			t.Errorf("%s keeps a host's own limit with no design target", key)
		}
		metric, run, _ := strings.Cut(key, "@")
		if (strings.HasPrefix(metric, "p7.transport.") || strings.HasPrefix(metric, "p7.core.view.")) &&
			(run == RunQuick || run == RunFull) && threshold.Target == 0 {
			t.Errorf("%s records no design target", key)
		}
	}
}

func TestRepositoryThresholdsHoldComputeBriefByteBudgets(t *testing.T) {
	t.Parallel()
	th, err := LoadThresholds("../../testdata/scorecard/thresholds.json")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		metric   string
		maxLimit float64
	}{
		{MetricComputeBriefBytes150Providers, 2048},
		{MetricComputeBriefBytesDefault, 1536},
	}
	for _, c := range cases {
		key := c.metric + "@" + RunRust
		limit, ok := th[key]
		if !ok {
			t.Fatalf("missing threshold %s", key)
		}
		if limit.Unit != "bytes" || limit.Better != Lower || limit.Noise != 0 {
			t.Errorf("%s: got unit=%q better=%q noise=%g, want bytes/lower/0", key, limit.Unit, limit.Better, limit.Noise)
		}
		if limit.Limit <= 0 || limit.Limit > c.maxLimit {
			t.Errorf("%s: limit=%g, want in (0, %g]", key, limit.Limit, c.maxLimit)
		}
		atLimit := Line{Metric: c.metric, Run: RunRust, Value: limit.Limit, Unit: "bytes", Stat: "value", N: 1}
		overLimit := Line{Metric: c.metric, Run: RunRust, Value: limit.Limit + 1, Unit: "bytes", Stat: "value", N: 1}
		underLimit := Line{Metric: c.metric, Run: RunRust, Value: limit.Limit - 100, Unit: "bytes", Stat: "value", N: 1}
		verdicts := Check(th, []Line{atLimit}, "linux")
		if len(verdicts) != 1 || verdicts[0].Status != Pass {
			t.Errorf("%s at limit %g: got %+v, want Pass", key, limit.Limit, verdicts)
		}
		verdicts = Check(th, []Line{overLimit}, "linux")
		if len(verdicts) != 1 || verdicts[0].Status != Fail || verdicts[0].Cause != PastLimit {
			t.Errorf("%s over limit %g: got %+v, want Fail (%s)", key, limit.Limit+1, verdicts, PastLimit)
		}
		// Ratchet tightens strictly downward and never loosens.
		next, changes := Ratchet(th, []Line{underLimit}, "linux")
		if len(changes) != 1 || next[key].Limit >= limit.Limit {
			t.Errorf("%s ratchet tighten: changes=%+v newLimit=%g", key, changes, next[key].Limit)
		}
		_, loosenChanges := Ratchet(th, []Line{overLimit}, "linux")
		if len(loosenChanges) != 0 {
			t.Errorf("%s ratchet loosened on over-limit line: %+v", key, loosenChanges)
		}
	}
}

// run is l as the quick gate's attempt-th run measured it.
func run(l Line, attempt int) Line {
	l.Attempt = attempt
	return l
}

// A quick run's latency is judged on its best run, and the verdict keeps every run's value in
// file order. A full run's latency and a quick run's count are judged on their newest line,
// as before, with no runs shown (F170).
func TestBestOfThreeJudgesAQuickLatencyOnItsBestRunAndShowsEveryRun(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"p7.lat@quick":    {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"p7.lat@full":     {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"quality.n@quick": {Limit: 5, Unit: "count", Better: Lower},
	}
	count := func(value float64, attempt int) Line {
		l := run(line("quality.n", "quick", value), attempt)
		l.Unit = "count"
		return l
	}
	lines := []Line{
		run(line("p7.lat", "quick", 30), 1), count(4, 1), line("p7.lat", "full", 9),
		run(line("p7.lat", "quick", 9), 2), count(6, 2), line("p7.lat", "full", 31),
		run(line("p7.lat", "quick", 14), 3),
	}
	got := map[string]Verdict{}
	for _, v := range Check(th, lines, "linux") {
		got[v.Line.Key()] = v
	}
	if v := got["p7.lat@quick"]; v.Status != Pass || v.Line.Value != 9 || v.Line.Attempt != 2 || !reflect.DeepEqual(v.Runs, []float64{30, 9, 14}) {
		t.Errorf("the quick latency: %+v", v)
	}
	if v := got["p7.lat@full"]; v.Status != Fail || v.Line.Value != 31 || v.Runs != nil {
		t.Errorf("the full latency: %+v", v)
	}
	if v := got["quality.n@quick"]; v.Status != Fail || v.Line.Value != 6 || v.Runs != nil {
		t.Errorf("the count: %+v", v)
	}
	// A single run shows no runs.
	if v := Check(th, lines[:1], "linux")[0]; v.Status != Fail || v.Runs != nil {
		t.Errorf("one run: %+v", v)
	}
	// The ratchet moves the limit from the line the check judged, the best run.
	next, changes := Ratchet(Thresholds{"p7.lat@quick": {Limit: 40, Unit: "ms", Better: Lower, Noise: 0.5}}, lines, "linux")
	if len(changes) != 1 || next["p7.lat@quick"].Limit != 13.5 {
		t.Errorf("the ratchet: %+v %+v", changes, next)
	}
}

// A smoke time of the development loop's measures is judged on its best run, as a quick
// latency is, and a count of the same kind on its newest line.
func TestBestOfRunsJudgesADevLoopSmokeTimeOnItsBestRun(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"devloop.smoke@dev-loop": {Limit: 3000, Unit: "ms", Better: Lower, Noise: 0.5},
		"devloop.n@dev-loop":     {Limit: 1, Unit: "count", Better: Higher},
	}
	count := line("devloop.n", RunDevLoop, 0)
	count.Unit = "count"
	lines := []Line{run(line("devloop.smoke", RunDevLoop, 9000), 1), run(line("devloop.smoke", RunDevLoop, 2900), 2), run(line("devloop.smoke", RunDevLoop, 6000), 3), count}
	for _, v := range Check(th, lines, "linux") {
		switch v.Line.Metric {
		case "devloop.smoke":
			if v.Status != Pass || v.Line.Value != 2900 || !reflect.DeepEqual(v.Runs, []float64{9000, 2900, 6000}) {
				t.Errorf("the smoke time: %+v", v)
			}
		default:
			if v.Status != Fail || v.Runs != nil {
				t.Errorf("the count: %+v", v)
			}
		}
	}
}

// stores is l measured with the daemons' stores on filesystem.
func stores(l Line, filesystem string) Line {
	l.Stores = filesystem
	return l
}

// A latency measured with the stores on a RAM disk fails, however fast, and names its cause;
// the quick gate does not measure again for it, and the ratchet never moves a limit from it.
// The same value on a disk passes, and a line that records no stores is judged as before
// (F173).
func TestARAMDiskLatencyFails(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"p7.tmpfs@quick": {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"p7.ramfs@full":  {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"p7.ext4@quick":  {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"p7.apfs@quick":  {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"p7.none@quick":  {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
	}
	lines := []Line{
		stores(line("p7.tmpfs", "quick", 1), "tmpfs"), stores(line("p7.ramfs", "full", 1), "ramfs"),
		stores(line("p7.ext4", "quick", 1), "ext4"), stores(line("p7.apfs", "quick", 1), "apfs"), line("p7.none", "quick", 1),
	}
	type verdict struct {
		status Status
		cause  Cause
	}
	got := map[string]verdict{}
	verdicts := Check(th, lines, "linux")
	for _, v := range verdicts {
		got[v.Line.Key()] = verdict{v.Status, v.Cause}
	}
	want := map[string]verdict{
		"p7.tmpfs@quick": {Fail, OnRAMDisk}, "p7.ramfs@full": {Fail, OnRAMDisk},
		"p7.ext4@quick": {Pass, ""}, "p7.apfs@quick": {Pass, ""}, "p7.none@quick": {Pass, ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if retry := Retry(verdicts); len(retry) != 0 {
		t.Errorf("the quick gate would measure again for %+v", retry)
	}
	if _, changes := Ratchet(th, lines, "linux"); len(changes) != 3 || slices.ContainsFunc(changes, func(c Change) bool {
		return c.Key == "p7.tmpfs@quick" || c.Key == "p7.ramfs@full"
	}) {
		t.Errorf("the ratchet moved %+v", changes)
	}
}

// The probe names the filesystem a path is on, the one the gate records for the stores.
func TestFilesystemOfNamesTheFilesystemOfTheTemporaryDirectory(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the probe reads filesystem types on Linux and macOS")
	}
	if got := FilesystemOf(t.TempDir()); got == "" || strings.HasPrefix(got, "0x0") {
		t.Errorf("FilesystemOf(t.TempDir()) = %q", got)
	}
	if got := FilesystemOf(filepath.Join(t.TempDir(), "absent")); got != "" {
		t.Errorf("an absent path: %q", got)
	}
}

// throttled is l on Linux as a run that declares runner measured it under a CPU quota of quota.
func throttled(l Line, runner string, quota float64) Line {
	l.OS, l.Runner, l.CPUQuota = "linux", runner, quota
	return l
}

// runnerOwn is a threshold with Linux's own limit and the throttled runner's (F174).
func runnerOwn() Threshold {
	return Threshold{Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5, Floor: 10, Target: 250, Hosts: map[string]HostLimit{
		"linux":           {Limit: 20, Noise: 0.5, Reason: "disk", Finding: "F173"},
		"linux/throttled": {Limit: 40, Noise: 0.5, Reason: "the runner's CPU quota", Finding: "F174"},
	}}
}

// A line that declares the throttled runner and ran under a CPU quota is held to the runner's
// own limit, or to Linux's own where the runner keeps none. A line with a quota it did not
// declare, or a runner declared without a quota, is held to Linux's unthrottled limit.
func TestAThrottledLineIsHeldToTheRunnersOwnLimit(t *testing.T) {
	t.Parallel()
	linuxOnly := runnerOwn()
	delete(linuxOnly.Hosts, "linux/throttled")
	th := Thresholds{"p7.runner@quick": runnerOwn(), "p7.linux@quick": linuxOnly}
	type verdict struct {
		status Status
		host   string
		limit  float64
	}
	cases := []struct {
		name string
		line Line
		want verdict
	}{
		{"declared and throttled", throttled(line("p7.runner", "quick", 50), "throttled", 4), verdict{Pass, "linux/throttled", 40}},
		{"declared and throttled, past the runner's band", throttled(line("p7.runner", "quick", 61), "throttled", 4), verdict{Fail, "linux/throttled", 40}},
		{"declared and throttled, no runner limit", throttled(line("p7.linux", "quick", 25), "throttled", 4), verdict{Pass, "linux", 20}},
		{"a quota undeclared", throttled(line("p7.runner", "quick", 50), "", 4), verdict{Fail, "linux", 20}},
		{"a runner without a quota", throttled(line("p7.runner", "quick", 50), "throttled", 0), verdict{Fail, "linux", 20}},
		{"neither", throttled(line("p7.runner", "quick", 25), "", 0), verdict{Pass, "linux", 20}},
		{"declared on the Mac", onHost(throttled(line("p7.runner", "quick", 25), "throttled", 0), "darwin"), verdict{Fail, "", 10}},
	}
	for _, c := range cases {
		v := Check(th, []Line{c.line}, "linux")[0]
		if (verdict{v.Status, v.Host, v.Threshold.Limit}) != c.want {
			t.Errorf("%s: %s against %g (host %q), want %+v", c.name, v.Status, v.Threshold.Limit, v.Host, c.want)
		}
	}
	// A ratchet moves the runner's own limit from the runner's line, keeping its finding.
	next, changes := Ratchet(th, []Line{throttled(line("p7.runner", "quick", 16), "throttled", 4)}, "linux")
	if len(changes) != 1 || changes[0].Host != "linux/throttled" || next["p7.runner@quick"].Hosts["linux/throttled"].Limit != 24 ||
		next["p7.runner@quick"].Hosts["linux/throttled"].Finding != "F174" || next["p7.runner@quick"].Hosts["linux"].Limit != 20 {
		t.Errorf("the runner's ratchet: %+v %+v", changes, next["p7.runner@quick"])
	}
	// A line may declare only a runner the scorecard knows.
	if err := Append(filepath.Join(t.TempDir(), "s.jsonl"), throttled(line("p7.runner", "quick", 1), "slow", 4)); err == nil {
		t.Error("an unknown runner was accepted")
	}
}

// The runner's own limit is a host's own limit: its noise band's edge may never pass the
// design target, and a runner the scorecard does not know is refused.
func TestLoadThresholdsRefusesARunnerLimitPastItsDesignTarget(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	with := func(host string, limit float64) Thresholds {
		th := runnerOwn()
		th.Hosts = map[string]HostLimit{host: {Limit: limit, Noise: 0.5, Reason: "the runner's CPU quota", Finding: "F174"}}
		return Thresholds{"p7.runner@quick": th}
	}
	for name, c := range map[string]struct {
		th     Thresholds
		refuse string
	}{
		"past the target":     {with("linux/throttled", 170), "looser than the design target 250"},
		"an unknown runner":   {with("linux/slow", 40), "none of darwin, linux, linux/throttled"},
		"the runner on a Mac": {with("darwin/throttled", 40), "none of"},
		"within the target":   {with("linux/throttled", 160), ""},
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		if err := WriteThresholds(path, c.th); err != nil {
			t.Fatal(err)
		}
		_, err := LoadThresholds(path)
		switch {
		case c.refuse == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.refuse != "" && (err == nil || !strings.Contains(err.Error(), c.refuse)):
			t.Errorf("%s: %v, want it refused with %q", name, err, c.refuse)
		}
	}
}

// A run under a CPU quota that does not declare its runner is flagged, and so is a run that
// declares one with no quota; an unthrottled run and a declared, throttled one are not.
func TestAThrottledRunWithoutTheSettingIsFlagged(t *testing.T) {
	t.Parallel()
	undeclared := throttled(line("p7.a", "quick", 1), "", 4)
	declared := throttled(line("p7.a", "quick", 1), "throttled", 4)
	unquoted := throttled(line("p7.a", "quick", 1), "throttled", 0)
	plain := throttled(line("p7.a", "quick", 1), "", 0)
	if notes := ThrottleNotes([]Line{plain, declared}); len(notes) != 0 {
		t.Errorf("an unthrottled and a declared run: %q", notes)
	}
	notes := ThrottleNotes([]Line{undeclared, undeclared, declared, plain})
	if len(notes) != 1 || notes[0] != "2 line(s) ran under a CPU quota of 4 CPUs and declare no runner (SOMEWHERE_SCORECARD_RUNNER); they are held to the unthrottled limits" {
		t.Errorf("an undeclared quota: %q", notes)
	}
	notes = ThrottleNotes([]Line{unquoted})
	if len(notes) != 1 || notes[0] != "1 line(s) declare the throttled runner but ran under no CPU quota; they are held to the unthrottled limits" {
		t.Errorf("a runner without a quota: %q", notes)
	}
}

// The quick gate measures again only for a quick latency past its limit on its best run so
// far: not for one that passed on some run, nor for a count or a full run's latency.
func TestRetryNamesOnlyQuickLatenciesPastTheirLimitOnTheirBestRun(t *testing.T) {
	t.Parallel()
	th := Thresholds{
		"p7.missed@quick": {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"p7.passed@quick": {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"p7.lat@full":     {Limit: 10, Unit: "ms", Better: Lower, Noise: 0.5},
		"quality.n@quick": {Limit: 5, Unit: "count", Better: Lower},
	}
	n := line("quality.n", "quick", 9)
	n.Unit = "count"
	lines := []Line{
		run(line("p7.missed", "quick", 20), 1), run(line("p7.missed", "quick", 16), 2),
		run(line("p7.passed", "quick", 40), 1), run(line("p7.passed", "quick", 11), 2),
		line("p7.lat", "full", 99), n,
	}
	retry := Retry(Check(th, lines, "linux"))
	if len(retry) != 1 || retry[0].Line.Key() != "p7.missed@quick" || retry[0].Line.Value != 16 {
		t.Errorf("retry: %+v", retry)
	}
}
