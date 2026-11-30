// Command forge-scorecard checks a scorecard run against the repository's thresholds and
// ratchets them (docs/contributing/gates.md, "Q4: The scorecard and
// its ratchets").
//
//	forge-scorecard check   [--thresholds FILE] [--known FILE] [--findings DIR] [--host OS] [--commit COMMIT] [--complete KIND] SCORECARD
//	forge-scorecard retry   [--thresholds FILE] [--known FILE] [--findings DIR] [--host OS] SCORECARD
//	forge-scorecard ratchet [--thresholds FILE] [--host OS] SCORECARD
//
// check prints one line per metric and exits 1 when any tracked metric is past its limit by
// more than its noise band. A quick run's latency is judged on the best of its lines, one for
// each run of the quick gate, and its line shows every run's value (F170). retry exits 1 and
// names each quick latency past its limit on its best run so far, so the quick gate measures
// again; it exits 0 when none is. check fails a latency whose line records that the
// daemons' stores were on a RAM disk, whatever its value (F173). A line that declares the
// throttled runner (SOMEWHERE_SCORECARD_RUNNER=throttled) and ran under a CPU quota is held to
// that runner's own limit, linux/throttled, where one exists, and to Linux's otherwise.
// check notes the lines that ran under a quota without declaring a runner, and those that
// declare one without a quota: both are held to the unthrottled limits (F174). A line is held to its host's own limit where the thresholds keep
// one, and the line says so; its host is the OS the line records, or --host for a line that
// records none, by default the OS this command runs on. With --commit it first exits 1 on
// any line that commit did not measure, naming each, so an old file's lines never pass as
// this run's. With --complete it also exits 1 on any threshold of that run kind the file has
// no line for, so a measurement that stopped writing never passes in silence. ratchet
// rewrites the thresholds file with every limit the run beat, the host's own where it has
// one, and prints what moved; a person or agent commits that change.
//
// check and retry read the known failures, by default known-failures.json beside the
// thresholds, and hold each entry's finding to its file in --findings (development-loop-plan.md,
// phase 7 item 5). A listed line past its limit prints as known with its finding and fails
// nothing, and retry does not measure it again. A listed line that meets its limit fails, so
// the entry is removed with the fix. A list whose entry names a closed finding, a metric with
// no threshold or an id twice fails the check.
package main

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

const defaultThresholds = "testdata/scorecard/thresholds.json"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: sw-scorecard check|retry|ratchet [--thresholds FILE] SCORECARD")
		return 2
	}
	verb := args[0]
	flags := flag.NewFlagSet("sw-scorecard "+verb, flag.ContinueOnError)
	flags.SetOutput(stderr)
	thresholds := flags.String("thresholds", defaultThresholds, "The thresholds file")
	commit := flags.String("commit", "", "The commit this check is for: check fails on any line another commit measured")
	complete := flags.String("complete", "", "A run kind whose every threshold needs a line: check fails on one the run did not measure")
	host := flags.String("host", runtime.GOOS, "The host, as Go names its OS, of the lines that record none")
	knownPath := flags.String("known", "", "The known failures; by default "+scorecard.KnownFailuresFile+" beside the thresholds, none when it is absent")
	findings := flags.String("findings", "", "The folder of the open findings that known failures name; by default the repository's, three folders above the list")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if flags.NArg() != 1 {
		fmt.Fprintln(stderr, "sw-scorecard: name one scorecard file")
		return 2
	}
	th, err := scorecard.LoadThresholds(*thresholds)
	if err != nil {
		fmt.Fprintln(stderr, "sw-scorecard:", err)
		return 2
	}
	lines, err := scorecard.Read(flags.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "sw-scorecard:", err)
		return 2
	}
	var known scorecard.KnownFailures
	if verb == "check" || verb == "retry" {
		if *knownPath == "" {
			*knownPath = scorecard.KnownFailuresBeside(*thresholds)
		}
		if *findings == "" {
			*findings = scorecard.FindingsFor(*knownPath)
		}
		if known, err = loadKnown(*knownPath, *findings, th); err != nil {
			fmt.Fprintln(stdout, "known-failures:", err)
			// retry's 1 means "measure again" to p7-run; a broken list is final, so 2 stops it.
			if verb == "retry" {
				return 2
			}
			return 1
		}
	}
	switch verb {
	case "check":
		if stale := scorecard.Stale(lines, *commit); len(stale) > 0 {
			for _, l := range stale {
				fmt.Fprintf(stdout, "stale     %s = %g %s, measured at commit %q on %s, not %s\n", l.Key(), l.Value, l.Unit, l.Commit,
					l.At.Format(time.RFC3339), *commit)
			}
			fmt.Fprintf(stdout, "%s holds %d line(s) this commit did not measure; start it again with make p7-quick, then add eval-quick\n",
				flags.Arg(0), len(stale))
			return 1
		}
		status := check(th, known, lines, *host, stdout)
		if *complete != "" {
			missing := scorecard.Missing(th, lines, *complete)
			for _, key := range missing {
				held := ""
				if e, ok := known.Metric(key); ok {
					held = fmt.Sprintf(", though %s's known failure names it", e.Finding)
				}
				fmt.Fprintf(stdout, "missing   %s: the run wrote no line for this threshold%s\n", key, held)
			}
			if len(missing) > 0 {
				fmt.Fprintf(stdout, "%d threshold(s) of run kind %s have no line; a measurement stopped writing\n", len(missing), *complete)
				status = 1
			}
		}
		return status
	case "retry":
		retry := scorecard.Retry(known.Apply(scorecard.Check(th, lines, *host)))
		if len(retry) == 0 {
			return 0
		}
		for _, v := range retry {
			fmt.Fprintf(stdout, "again     %s = %g %s against %s %g within %g%%%s%s\n", v.Line.Key(), v.Line.Value, v.Line.Unit,
				limitWord(v.Threshold.Better), v.Threshold.Limit, v.Threshold.Noise*100, whose(th[v.Line.Key()], v), runs(v))
		}
		fmt.Fprintf(stdout, "%d quick latency line(s) missed their limit on their best run so far; the quick gate measures again\n", len(retry))
		return 1
	case "ratchet":
		next, changes := scorecard.Ratchet(th, lines, *host)
		if len(changes) == 0 {
			fmt.Fprintln(stdout, "no limit moved")
			return 0
		}
		if err := scorecard.WriteThresholds(*thresholds, next); err != nil {
			fmt.Fprintln(stderr, "sw-scorecard:", err)
			return 2
		}
		for _, c := range changes {
			if c.Host != "" {
				fmt.Fprintf(stdout, "%s, %s's own limit: %g -> %g\n", c.Key, c.Host, c.From, c.To)
				continue
			}
			fmt.Fprintf(stdout, "%s: %g -> %g\n", c.Key, c.From, c.To)
		}
		return 0
	default:
		fmt.Fprintf(stderr, "sw-scorecard: unknown command %q; use check, retry or ratchet\n", verb)
		return 2
	}
}

// loadKnown reads the known failures at path and refuses one whose metric has no threshold.
func loadKnown(path, findings string, th scorecard.Thresholds) (scorecard.KnownFailures, error) {
	known, err := scorecard.LoadKnownFailures(path, findings)
	if err != nil {
		return nil, err
	}
	return known, known.Validate(th)
}

func check(th scorecard.Thresholds, known scorecard.KnownFailures, lines []scorecard.Line, host string, stdout io.Writer) int {
	for _, note := range scorecard.ThrottleNotes(lines) {
		fmt.Fprintf(stdout, "note      %s (F174)\n", note)
	}
	failed := map[scorecard.Cause]int{}
	held := 0
	for _, v := range known.Apply(scorecard.Check(th, lines, host)) {
		switch v.Status {
		case scorecard.Untracked:
			fmt.Fprintf(stdout, "untracked %s = %g %s (%s, n=%d)\n", v.Line.Key(), v.Line.Value, v.Line.Unit, v.Line.Stat, v.Line.N)
		case scorecard.Known:
			held++
			fmt.Fprintf(stdout, "known     %s: %s = %g %s against %s %g within %g%%%s%s: %s\n", v.Known.Finding, v.Line.Key(), v.Line.Value, v.Line.Unit,
				limitWord(v.Threshold.Better), v.Threshold.Limit, v.Threshold.Noise*100, whose(th[v.Line.Key()], v), runs(v), v.Known.Reason)
		default:
			fmt.Fprintf(stdout, "%-9s %s = %g %s against %s %g within %g%%%s%s%s%s\n", v.Status, v.Line.Key(), v.Line.Value, v.Line.Unit,
				limitWord(v.Threshold.Better), v.Threshold.Limit, v.Threshold.Noise*100, whose(th[v.Line.Key()], v), runs(v), ramDisk(v), fixed(v))
			if v.Status == scorecard.Fail {
				failed[v.Cause]++
			}
		}
	}
	if held > 0 {
		fmt.Fprintf(stdout, "%d known failure(s) recorded and not failed, each held by its open finding in %s\n", held, scorecard.KnownFailuresFile)
	}
	if n := failed[scorecard.WorseThanKnown]; n > 0 {
		fmt.Fprintf(stdout, "%d known failure(s) are worse than their entry's at_most in %s\n", n, scorecard.KnownFailuresFile)
	}
	if n := failed[scorecard.MeetsLimit]; n > 0 {
		fmt.Fprintf(stdout, "%d known failure(s) now meet their limit; remove each entry from %s\n", n, scorecard.KnownFailuresFile)
	}
	if n := failed[scorecard.PastLimit]; n > 0 {
		fmt.Fprintf(stdout, "%d metric(s) regressed past their limit\n", n)
	}
	if n := failed[scorecard.OnRAMDisk]; n > 0 {
		fmt.Fprintf(stdout, "%d latency line(s) were measured with the stores on a RAM disk, where a commit's sync costs nothing; measure on a disk (F173)\n", n)
	}
	if len(failed) > 0 {
		return 1
	}
	return 0
}

// whose names the limit a verdict applied when the threshold keeps a host's own limit: that
// host's, with its finding, or the shared one, with the hosts that have their own. A
// threshold without host limits adds nothing, so its line reads as it always has.
func whose(t scorecard.Threshold, v scorecard.Verdict) string {
	if v.Host != "" {
		return fmt.Sprintf(", %s's own limit (%s)", v.Host, t.Hosts[v.Host].Finding)
	}
	if len(t.Hosts) == 0 {
		return ""
	}
	hosts := slices.Sorted(maps.Keys(t.Hosts))
	if len(hosts) == 1 {
		return fmt.Sprintf(", the shared limit (%s has its own)", hosts[0])
	}
	return fmt.Sprintf(", the shared limit (%s and %s have their own)", strings.Join(hosts[:len(hosts)-1], ", "), hosts[len(hosts)-1])
}

// runs shows every run's value when the verdict judged the best of more than one, so a
// line that passed on a later run never hides the runs that missed.
func runs(v scorecard.Verdict) string {
	if len(v.Runs) < 2 {
		return ""
	}
	values := make([]string, len(v.Runs))
	for i, value := range v.Runs {
		values[i] = strconv.FormatFloat(value, 'g', -1, 64)
	}
	return fmt.Sprintf(", the best of %d runs: %s", len(v.Runs), strings.Join(values, ", "))
}

// fixed says why a known failure's line that meets its limit failed.
func fixed(v scorecard.Verdict) string {
	switch v.Cause {
	case scorecard.MeetsLimit:
		return fmt.Sprintf(": it meets its limit, so remove the entry %s (%s) from %s", v.Known.ID, v.Known.Finding, scorecard.KnownFailuresFile)
	case scorecard.WorseThanKnown:
		return fmt.Sprintf(": worse than the known failure %s, which holds at most %g", v.Known.Finding, *v.Known.AtMost)
	case scorecard.PastLimit, scorecard.OnRAMDisk:
	}
	return ""
}

// ramDisk says why a latency measured on a RAM disk failed, whatever its value.
func ramDisk(v scorecard.Verdict) string {
	if v.Cause != scorecard.OnRAMDisk {
		return ""
	}
	return fmt.Sprintf(": the stores were on %s, a RAM disk, and the limit was taken on a disk", v.Line.Stores)
}

func limitWord(b scorecard.Better) string {
	if b == scorecard.Higher {
		return "at least"
	}
	return "at most"
}
