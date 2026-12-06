package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/tools/internal/eval"
	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// The metrics compare aggregates for a live row, in the order it prints them.
const (
	metricPassRate   = "pass_rate"
	metricWall       = "wall_ms"
	metricToolExec   = "tool_exec_ms"
	metricVerifyWall = "verify_wall_ms"
	metricItems      = "items"
	metricSpill      = "spill_count"
	metricToolErrors = "tool_errors"
	metricUSD        = "estimated_usd"
	// metricValue is a forge-eval scorecard metric line's value.
	metricValue = "value"

	// VPN scorecard hard-gate counters and scored dimensions (forge-eval.vpn.v1).
	metricVpnFalseGreens            = "vpn_false_greens"
	metricVpnLeaks                  = "vpn_leaks"
	metricVpnDNSClobbers            = "vpn_dns_clobbers"
	metricVpnLostIdentities         = "vpn_lost_identities"
	metricVpnCompositeScore         = "vpn_composite_score"
	metricVpnColdConnectMS          = "vpn_cold_connect_ms"
	metricVpnColdConnectScore       = "vpn_cold_connect_score"
	metricVpnDNSIsolationScore      = "vpn_dns_isolation_score"
	metricVpnWakeRecoveryMS         = "vpn_wake_recovery_ms"
	metricVpnWakeRecoveryScore      = "vpn_wake_recovery_score"
	metricVpnUpgradeContinuityScore = "vpn_upgrade_continuity_score"
	metricVpnFreshHostFrictionScore = "vpn_fresh_host_friction_score"
)

var (
	liveMetrics        = []string{metricWall, metricToolExec, metricVerifyWall, metricItems, metricSpill, metricToolErrors, metricUSD}
	vpnHardGateMetrics = []string{metricVpnFalseGreens, metricVpnLeaks, metricVpnDNSClobbers, metricVpnLostIdentities}
	vpnMetrics         = []string{
		metricVpnFalseGreens,
		metricVpnLeaks,
		metricVpnDNSClobbers,
		metricVpnLostIdentities,
		metricVpnCompositeScore,
		metricVpnColdConnectMS,
		metricVpnColdConnectScore,
		metricVpnDNSIsolationScore,
		metricVpnWakeRecoveryMS,
		metricVpnWakeRecoveryScore,
		metricVpnUpgradeContinuityScore,
		metricVpnFreshHostFrictionScore,
	}
	compareMetrics = slices.Concat(liveMetrics, vpnMetrics, []string{metricValue})
)

// compareKey is what trials are aggregated by. A scorecard metric line is keyed by its
// metric and statistic as the task, its run kind as the environment, and its OS as the model.
type compareKey struct {
	Task        string `json:"task"`
	Environment string `json:"environment"`
	Model       string `json:"model"`
}

func (k compareKey) less(o compareKey) int {
	return cmp.Or(cmp.Compare(k.Task, o.Task), cmp.Compare(k.Environment, o.Environment), cmp.Compare(k.Model, o.Model))
}

// Stat summarises one metric over a group's trials.
type Stat struct {
	N      int     `json:"n"`
	Median float64 `json:"median"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
}

// Aggregate is one group of trials of one scorecard.
type Aggregate struct {
	Trials int `json:"trials"`
	// PassRate is nil for scorecard metric lines, which carry no pass or fail.
	PassRate *float64        `json:"pass_rate,omitempty"`
	Metrics  map[string]Stat `json:"metrics"`
	passed   int
	samples  map[string][]float64
}

// Comparison is one group in both scorecards, or in only one of them.
type Comparison struct {
	compareKey
	Baseline    *Aggregate         `json:"baseline,omitempty"`
	Candidate   *Aggregate         `json:"candidate,omitempty"`
	Deltas      map[string]float64 `json:"deltas,omitempty"`
	Regressions []string           `json:"regressions,omitempty"`
}

// CompareReport is what compare -json prints.
type CompareReport struct {
	Baseline     string       `json:"baseline"`
	Candidate    string       `json:"candidate"`
	ThresholdPct float64      `json:"threshold_pct"`
	Groups       []Comparison `json:"groups"`
	Regressions  int          `json:"regressions"`
}

// compareCommand compares two JSONL scorecards (evals/README.md, "Compare"): forge-eval
// scorecard metric lines and live-eval rows alike, aggregated across trials per task,
// environment and model, with the candidate's deltas from the baseline.
//
//	forge-eval compare [--fail-on-regression] [--threshold-pct 20] [--round r4 | --baseline-round r3 --candidate-round r4b] [-json] <baseline.jsonl> <candidate.jsonl>
func compareCommand(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("forge-eval compare", flag.ContinueOnError)
	failOn := flags.Bool("fail-on-regression", false, "Exit non-zero when the candidate regresses")
	threshold := flags.Float64("threshold-pct", 20, "How far tool_exec_ms and verify_wall_ms may grow, in percent, before it is a regression")
	asJSON := flags.Bool("json", false, "Print the comparison as JSON")
	var rounds names
	flags.Var(&rounds, "round", "Compare only live rows of this round, such as r4; repeat for more (metric lines are kept)")
	var baseRounds, candRounds names
	flags.Var(&baseRounds, "baseline-round", "Like --round, for the baseline only; repeat for more")
	flags.Var(&candRounds, "candidate-round", "Like --round, for the candidate only; repeat for more")
	positional, err := parseInterspersed(flags, args)
	if err != nil {
		return err
	}
	if len(positional) != 2 {
		return errors.New("usage: forge-eval compare [--fail-on-regression] [--threshold-pct 20] [--round <round>] [-json] <baseline.jsonl> <candidate.jsonl>")
	}
	if *threshold < 0 {
		return errors.New("--threshold-pct is not negative")
	}
	if len(baseRounds) == 0 {
		baseRounds = rounds
	}
	if len(candRounds) == 0 {
		candRounds = rounds
	}
	baseline, err := readScorecardFile(positional[0], baseRounds)
	if err != nil {
		return err
	}
	candidate, err := readScorecardFile(positional[1], candRounds)
	if err != nil {
		return err
	}
	report := compareScorecards(baseline, candidate, *threshold)
	report.Baseline, report.Candidate = positional[0], positional[1]
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else if err := printComparison(stdout, report); err != nil {
		return err
	}
	if *failOn && report.Regressions > 0 {
		return fmt.Errorf("%d regressions against %s", report.Regressions, positional[0])
	}
	return nil
}

// parseInterspersed parses flags given before, between or after the positional arguments.
func parseInterspersed(flags *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		if flags.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, flags.Arg(0))
		args = flags.Args()[1:]
	}
}

// readScorecardFile reads a JSONL scorecard into its groups.
func readScorecardFile(path string, rounds []string) (map[compareKey]*Aggregate, error) {
	data, err := os.ReadFile(path) // #nosec G304,G703 -- a scorecard the caller names.
	if err != nil {
		return nil, err
	}
	groups, err := readScorecard(bytes.NewReader(data), rounds)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(groups) == 0 {
		return nil, fmt.Errorf("%s has no scorecard rows", path)
	}
	return groups, nil
}

// readScorecard groups the rows of a JSONL scorecard: live rows by task, environment and
// model, and forge-eval scorecard metric lines by metric, run and OS. When rounds are named,
// live rows of any other round are left out.
func readScorecard(r io.Reader, rounds []string) (map[compareKey]*Aggregate, error) {
	groups := map[compareKey]*Aggregate{}
	group := func(k compareKey) *Aggregate {
		a, ok := groups[k]
		if !ok {
			a = &Aggregate{samples: map[string][]float64{}}
			groups[k] = a
		}
		return a
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for n := 1; scanner.Scan(); n++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		var probe struct {
			Schema string  `json:"schema"`
			Metric *string `json:"metric"`
		}
		if err := json.Unmarshal([]byte(text), &probe); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		switch {
		case probe.Schema == eval.LiveSchema:
			var row eval.LiveRow
			if err := json.Unmarshal([]byte(text), &row); err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			if err := row.Validate(); err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			if len(rounds) > 0 && !slices.Contains(rounds, row.Round) {
				continue
			}
			group(compareKey{row.Task, row.Environment, row.Model}).addLive(row)
		case probe.Schema == eval.VpnEvalSchema:
			var row eval.VpnEvalRow
			if err := json.Unmarshal([]byte(text), &row); err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			if err := row.Validate(); err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			if len(rounds) > 0 && !slices.Contains(rounds, row.Round) {
				continue
			}
			group(compareKey{row.Task, row.Environment, cmp.Or(row.Model, "none")}).addVpn(row)
		case probe.Metric != nil:
			var line scorecard.Line
			if err := json.Unmarshal([]byte(text), &line); err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			task := line.Metric
			if line.Stat != "" {
				task += " (" + line.Stat + ")"
			}
			a := group(compareKey{task, cmp.Or(line.Run, "-"), cmp.Or(line.OS, "-")})
			a.Trials++
			a.samples[metricValue] = append(a.samples[metricValue], line.Value)
		default:
			return nil, fmt.Errorf("line %d is neither a %s/%s row nor a scorecard metric line", n, eval.LiveSchema, eval.VpnEvalSchema)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	for _, a := range groups {
		a.finish()
	}
	return groups, nil
}

func (a *Aggregate) addLive(row eval.LiveRow) {
	a.Trials++
	if row.Passed {
		a.passed++
	}
	if a.PassRate == nil {
		a.PassRate = new(float64)
	}
	add := func(metric string, v float64) { a.samples[metric] = append(a.samples[metric], v) }
	add(metricWall, float64(row.WallMS))
	if row.Items > 0 {
		add(metricItems, float64(row.Items))
	}
	w := row.Workspace
	if w == nil {
		return
	}
	for metric, v := range map[string]*int64{metricToolExec: w.ToolExecMS, metricVerifyWall: w.VerifyWallMS} {
		if v != nil {
			add(metric, float64(*v))
		}
	}
	for metric, v := range map[string]*int{metricSpill: w.SpillToDiskCount, metricToolErrors: w.ToolErrorCount} {
		if v != nil {
			add(metric, float64(*v))
		}
	}
	if w.EstimatedUSD != nil {
		add(metricUSD, *w.EstimatedUSD)
	}
}

func (a *Aggregate) addVpn(row eval.VpnEvalRow) {
	a.Trials++
	if row.Passed {
		a.passed++
	}
	if a.PassRate == nil {
		a.PassRate = new(float64)
	}
	add := func(metric string, v float64) { a.samples[metric] = append(a.samples[metric], v) }
	add(metricWall, float64(row.WallMS))
	add(metricVpnFalseGreens, float64(row.HardGates.FalseGreenCount))
	add(metricVpnLeaks, float64(row.HardGates.UnboundOrWrongProfileLeakCount))
	add(metricVpnDNSClobbers, float64(row.HardGates.ForeignDNSClobberCount))
	add(metricVpnLostIdentities, float64(row.HardGates.LostIdentityOnReauthCount))
	add(metricVpnCompositeScore, row.Dimensions.CompositeScore)
	add(metricVpnColdConnectMS, float64(row.Dimensions.ColdConnectMS))
	add(metricVpnColdConnectScore, row.Dimensions.ColdConnectScore)
	add(metricVpnDNSIsolationScore, row.Dimensions.DNSIsolationScore)
	add(metricVpnWakeRecoveryMS, float64(row.Dimensions.WakeRecoveryMS))
	add(metricVpnWakeRecoveryScore, row.Dimensions.WakeRecoveryScore)
	add(metricVpnUpgradeContinuityScore, row.Dimensions.UpgradeContinuityScore)
	add(metricVpnFreshHostFrictionScore, row.Dimensions.FreshHostFrictionScore)
}

func (a *Aggregate) finish() {
	if a.PassRate != nil && a.Trials > 0 {
		*a.PassRate = float64(a.passed) / float64(a.Trials)
	}
	a.Metrics = map[string]Stat{}
	for metric, values := range a.samples {
		a.Metrics[metric] = statOf(values)
	}
}

// statOf is the median, minimum and maximum of values, the median of an even count the
// mean of the middle two.
func statOf(values []float64) Stat {
	v := slices.Clone(values)
	slices.Sort(v)
	n := len(v)
	median := v[n/2]
	if n%2 == 0 {
		median = (v[n/2-1] + v[n/2]) / 2
	}
	return Stat{N: n, Median: median, Min: v[0], Max: v[n-1]}
}

// compareScorecards pairs the groups of two scorecards and finds the candidate's
// regressions: a group present in the baseline that is absent from the candidate,
// a lower pass rate, more spills or tool errors, or tool execution or verification
// time grown by more than thresholdPct.
func compareScorecards(baseline, candidate map[compareKey]*Aggregate, thresholdPct float64) CompareReport {
	keys := map[compareKey]bool{}
	for k := range baseline {
		keys[k] = true
	}
	for k := range candidate {
		keys[k] = true
	}
	ordered := make([]compareKey, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	slices.SortFunc(ordered, compareKey.less)
	report := CompareReport{ThresholdPct: thresholdPct, Groups: []Comparison{}}
	for _, k := range ordered {
		c := Comparison{compareKey: k, Baseline: baseline[k], Candidate: candidate[k]}
		switch {
		case c.Baseline != nil && c.Candidate != nil:
			c.Deltas, c.Regressions = deltas(c.Baseline, c.Candidate, thresholdPct)
			report.Regressions += len(c.Regressions)
		case c.Baseline != nil && c.Candidate == nil:
			c.Regressions = []string{"missing candidate group present in baseline"}
			report.Regressions += len(c.Regressions)
		case c.Baseline == nil && c.Candidate != nil:
			c.Regressions = candidateHardGateRegressions(c.Candidate)
			report.Regressions += len(c.Regressions)
		}
		report.Groups = append(report.Groups, c)
	}
	return report
}

const epsilon = 1e-9

func deltas(b, c *Aggregate, thresholdPct float64) (map[string]float64, []string) {
	d := map[string]float64{}
	var regressions []string
	if b.PassRate != nil && c.PassRate != nil {
		d[metricPassRate] = *c.PassRate - *b.PassRate
		if d[metricPassRate] < -epsilon {
			regressions = append(regressions, fmt.Sprintf("pass_rate fell %.2f -> %.2f", *b.PassRate, *c.PassRate))
		}
	}
	for _, metric := range compareMetrics {
		bs, okB := b.Metrics[metric]
		cs, okC := c.Metrics[metric]
		if !okB || !okC {
			continue
		}
		delta := cs.Median - bs.Median
		d[metric] = delta
		switch metric {
		case metricSpill, metricToolErrors:
			if delta > epsilon {
				regressions = append(regressions, fmt.Sprintf("%s rose %s -> %s", metric, number3(bs.Median), number3(cs.Median)))
			}
		case metricVpnFalseGreens, metricVpnLeaks, metricVpnDNSClobbers, metricVpnLostIdentities:
			if delta > epsilon {
				regressions = append(regressions, fmt.Sprintf("%s rose %s -> %s", metric, number3(bs.Median), number3(cs.Median)))
			} else if cs.Max > epsilon {
				regressions = append(regressions, fmt.Sprintf("%s non-zero in candidate (p50=%s, max=%s)", metric, number3(cs.Median), number3(cs.Max)))
			}
		case metricVpnCompositeScore,
			metricVpnColdConnectScore,
			metricVpnDNSIsolationScore,
			metricVpnWakeRecoveryScore,
			metricVpnUpgradeContinuityScore,
			metricVpnFreshHostFrictionScore:
			if pct, ok := percent(bs.Median, cs.Median); ok && -pct > thresholdPct+epsilon {
				regressions = append(regressions, fmt.Sprintf("%s fell %.1f%% (%s -> %s), beyond %.0f%%", metric, -pct, number3(bs.Median), number3(cs.Median), thresholdPct))
			}
		case metricToolExec, metricVerifyWall, metricVpnColdConnectMS, metricVpnWakeRecoveryMS:
			if pct, ok := percent(bs.Median, cs.Median); ok && pct > thresholdPct+epsilon {
				regressions = append(regressions, fmt.Sprintf("%s rose %.1f%% (%s -> %s), beyond %.0f%%", metric, pct, number3(bs.Median), number3(cs.Median), thresholdPct))
			}
		}
	}
	return d, regressions
}

func candidateHardGateRegressions(c *Aggregate) []string {
	var regressions []string
	for _, metric := range vpnHardGateMetrics {
		cs, ok := c.Metrics[metric]
		if ok && cs.Max > epsilon {
			regressions = append(regressions, fmt.Sprintf("%s non-zero in candidate (p50=%s, max=%s)", metric, number3(cs.Median), number3(cs.Max)))
		}
	}
	return regressions
}

// percent is the change from b to c in percent; none when b is zero.
func percent(b, c float64) (float64, bool) {
	if math.Abs(b) < epsilon {
		return 0, false
	}
	return (c - b) / b * 100, true
}

func printComparison(w io.Writer, r CompareReport) error {
	for i, g := range r.Groups {
		if i > 0 {
			_, _ = fmt.Fprintln(w)
		}
		_, _ = fmt.Fprintf(w, "%s · %s · %s  (trials %s -> %s)\n", g.Task, g.Environment, g.Model, trials(g.Baseline), trials(g.Candidate))
		if g.Baseline == nil || g.Candidate == nil {
			side := "candidate"
			if g.Baseline == nil {
				side = "baseline"
			}
			_, _ = fmt.Fprintf(w, "  absent from the %s\n", side)
		}
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprint(tw, "  metric\tbaseline p50\t[min..max]\tcandidate p50\t[min..max]\tdelta\n")
		_, _ = fmt.Fprint(tw, passRates(g))
		for _, metric := range compareMetrics {
			bs, okB := statFor(g.Baseline, metric)
			cs, okC := statFor(g.Candidate, metric)
			if !okB && !okC {
				continue
			}
			_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", metric, median(bs, okB), spread(bs, okB), median(cs, okC), spread(cs, okC), delta(bs, cs, okB && okC))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		for _, reg := range g.Regressions {
			_, _ = fmt.Fprintf(w, "  REGRESSION: %s\n", reg)
		}
	}
	verdict := "no regressions"
	if r.Regressions > 0 {
		verdict = fmt.Sprintf("%d regressions", r.Regressions)
	}
	_, err := fmt.Fprintf(w, "\n%d groups, %s (threshold %.0f%%)\n", len(r.Groups), verdict, r.ThresholdPct)
	return err
}

func passRates(g Comparison) string {
	var b, c string
	var bOK, cOK bool
	if g.Baseline != nil && g.Baseline.PassRate != nil {
		b, bOK = fmt.Sprintf("%.2f", *g.Baseline.PassRate), true
	}
	if g.Candidate != nil && g.Candidate.PassRate != nil {
		c, cOK = fmt.Sprintf("%.2f", *g.Candidate.PassRate), true
	}
	if !bOK && !cOK {
		return ""
	}
	d := "-"
	if bOK && cOK {
		d = fmt.Sprintf("%+.2f", *g.Candidate.PassRate-*g.Baseline.PassRate)
	}
	return fmt.Sprintf("  %s\t%s\t\t%s\t\t%s\n", metricPassRate, cmp.Or(b, "-"), cmp.Or(c, "-"), d)
}

func trials(a *Aggregate) string {
	if a == nil {
		return "0"
	}
	return fmt.Sprint(a.Trials)
}

func statFor(a *Aggregate, metric string) (Stat, bool) {
	if a == nil {
		return Stat{}, false
	}
	s, ok := a.Metrics[metric]
	return s, ok
}

func median(s Stat, ok bool) string {
	if !ok {
		return "-"
	}
	return number3(s.Median)
}

func spread(s Stat, ok bool) string {
	if !ok {
		return ""
	}
	return "[" + number3(s.Min) + ".." + number3(s.Max) + "]"
}

func delta(b, c Stat, ok bool) string {
	if !ok {
		return "-"
	}
	d := c.Median - b.Median
	if pct, has := percent(b.Median, c.Median); has {
		return fmt.Sprintf("%s (%+.1f%%)", signed(d), pct)
	}
	return signed(d)
}

// number3 prints a value with at most three decimals and no trailing zeros.
func number3(v float64) string {
	s := fmt.Sprintf("%.3f", v)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	if s == "-0" {
		return "0"
	}
	return s
}

func signed(v float64) string {
	if math.Abs(v) < epsilon {
		return "0"
	}
	if v > 0 {
		return "+" + number3(v)
	}
	return number3(v)
}
