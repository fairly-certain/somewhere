package scorecard

import (
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"
)

// The run kinds a measurement records under.
const (
	RunFull  = "full"
	RunQuick = "quick"
	RunEval  = "eval"
	// RunDevLoop is the development loop plan's measures (development-loop-plan.md,
	// "Measures"), which forge-dev-loop writes.
	RunDevLoop = "dev-loop"
	// RunMutants is the weekly mutants report of the whole forge-kernel crate
	// (development-loop-plan.md, phase 6 item 8), which forge-dev-loop mutants writes, and
	// RunMutantsTrial a run over a subset of its mutants, which no threshold holds.
	RunMutants      = "mutants"
	RunMutantsTrial = "mutants-trial"
	// RunRust is the run kind for Rust-measured sweeps and scale invariants.
	RunRust = "rust"
)

// Compute-brief byte-budget metrics enforced in thresholds.json (WS2 & WS5).
const (
	MetricComputeBriefBytes150Providers = "compute_brief_bytes_150_providers"
	MetricComputeBriefBytesDefault      = "compute_brief_bytes_default"
)

// The environment a measurement run reads: the scorecard file it appends to, the commit it
// measured, which run of the quick gate this is, and the runner the run declares itself to
// be. Makefile targets set the first three, and a CI job the runner; without SOMEWHERE_SCORECARD
// nothing is written.
const (
	EnvPath    = "SOMEWHERE_SCORECARD"
	EnvCommit  = "SOMEWHERE_SCORECARD_COMMIT"
	EnvAttempt = "SOMEWHERE_SCORECARD_ATTEMPT"
	EnvRunner  = "SOMEWHERE_SCORECARD_RUNNER"
)

// RunnerThrottled is the runner a CI job declares when it measures under its service's CPU
// limits: the self-hosted Linux runner's CPUQuota=400%, CPUWeight=20 and Nice=10 (F174).
const RunnerThrottled = "throttled"

// runners are the runners a line may declare.
var runners = []string{RunnerThrottled}

// Quantile is the nearest-rank q quantile of samples, zero for none.
func Quantile(samples []time.Duration, q float64) time.Duration {
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	if len(sorted) == 0 {
		return 0
	}
	i := int(q*float64(len(sorted))+0.999999) - 1
	return sorted[max(0, min(i, len(sorted)-1))]
}

// Latency is the p95 of samples in milliseconds as a Line for metric in run, stamped with
// this host, the commit from the environment and now.
func Latency(metric, run string, samples []time.Duration) Line {
	p95 := Quantile(samples, 0.95)
	return Stamp(Line{Metric: metric, Run: run, Value: float64(p95.Microseconds()) / 1000, Unit: "ms", Stat: "p95", N: len(samples)})
}

// processQuota is this process's CPU quota, read once.
var processQuota = sync.OnceValue(CPUQuota)

// Stamp adds the host name, the operating system, the commit, the quick gate's run and the
// declared runner from the environment, the process's CPU quota, and the time to l.
func Stamp(l Line) Line {
	if l.Host == "" {
		l.Host, _ = os.Hostname()
	}
	if l.OS == "" {
		l.OS = runtime.GOOS
	}
	if l.Commit == "" {
		l.Commit = os.Getenv(EnvCommit)
	}
	if l.Attempt == 0 {
		l.Attempt, _ = strconv.Atoi(os.Getenv(EnvAttempt))
	}
	if l.Runner == "" {
		l.Runner = os.Getenv(EnvRunner)
	}
	if l.CPUQuota == 0 {
		l.CPUQuota = processQuota()
	}
	if l.At.IsZero() {
		l.At = time.Now().UTC()
	}
	return l
}

// Record appends lines to the scorecard the environment names, if any.
func Record(lines ...Line) error { return Append(os.Getenv(EnvPath), lines...) }
