package drill

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Verdict is one check's outcome.
type Verdict string

const (
	Pass Verdict = "pass"
	Fail Verdict = "FAIL"
	// NotJudged: the drill cannot tell here, such as launchd's view on a host without it.
	NotJudged Verdict = "not judged"
)

// Row is one check of the verdict table.
type Row struct {
	Check   string  `json:"check"`
	Verdict Verdict `json:"verdict"`
	Detail  string  `json:"detail"`
}

// Observation is everything the after half judges: both snapshots, the journal between
// them and what the daemon logged since the first.
type Observation struct {
	Before  Snapshot  `json:"before"`
	After   Snapshot  `json:"after"`
	Journal []Entry   `json:"journal"`
	Log     []LogLine `json:"log"`
	// Unconnected is launchd's view before the after half first connected, so a daemon the
	// drill's own connection started through the socket is not taken for one launchd
	// started at login. Nil off macOS.
	Unconnected *Launchd `json:"unconnected,omitempty"`
	// JournalGap says why the journal between the snapshots is incomplete, if it is.
	JournalGap string `json:"journal_gap,omitempty"`
}

const (
	// Prompt bounds how soon after the host returns a read that fell due runs: the driver
	// reads the wall clock at least every 15 s, and a started daemon steps at once.
	Prompt = 30 * time.Second
	// slack is what two clocks' readings of one sleep may differ by.
	slack = 30 * time.Second
	// wakeSlack is how far a nap's ends, read from the daemon's log, may sit from the journal's.
	wakeSlack = time.Second
)

// Away is the span the daemon could not run: the sleep, or the time it was stopped.
type Away struct {
	From, To time.Time
	// Span is the sleep the driver logged, or the downtime.
	Span time.Duration
	// Found says the journal shows the span, and Why says what was missing when not.
	Found bool
	Why   string
}

// recorded are the entries whose time is when they were written: every entry but a
// next-read's, whose time is when that read is due.
func recorded(entries []Entry) []Entry {
	var out []Entry
	for _, e := range entries {
		if !e.NextRead() {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[j].Later(out[i]) })
	return out
}

// woke is the longest sleep the driver logged, daemon.woke's seconds.
func woke(log []LogLine) (time.Duration, bool) {
	var longest time.Duration
	found := false
	for _, l := range log {
		if l.Event != "daemon.woke" {
			continue
		}
		if s, err := strconv.ParseInt(l.Fields["seconds"], 10, 64); err == nil && time.Duration(s)*time.Second > longest {
			longest, found = time.Duration(s)*time.Second, true
		}
	}
	return longest, found
}

// AwayOf finds when the daemon could not run, from its journal and its log.
func AwayOf(o Observation) Away {
	entries := recorded(o.Journal)
	if !o.Before.Case.Stops() {
		span, ok := woke(o.Log)
		if !ok {
			return Away{Why: "the daemon logged no daemon.woke"}
		}
		prev := o.Before.DaemonNow
		for _, e := range entries {
			if e.At.Sub(prev) >= span-slack {
				return Away{From: prev, To: e.At, Span: span, Found: true}
			}
			if e.At.After(prev) {
				prev = e.At
			}
		}
		return Away{Span: span, Why: fmt.Sprintf("daemon.woke names %s asleep, and no gap that long is in the journal", span)}
	}
	// Stopped: the longest quiet in the journal after the before half, which the heartbeat
	// fills every 15 s while the daemon runs.
	away := Away{Why: "the journal holds no entry after the before half"}
	prev := o.Before.DaemonNow
	for _, e := range entries {
		if gap := e.At.Sub(prev); gap > away.Span {
			away = Away{From: prev, To: e.At, Span: gap, Found: true}
		}
		if e.At.After(prev) {
			prev = e.At
		}
	}
	return away
}

// SpansOf lists every span the daemon could not run. A stopped daemon has one. A host that
// sleeps may nap in several pieces with a dark wake between them, as a Mac on mains power
// does, and the driver logs each: with the daemon on the host's clock each daemon.woke line
// gives one span by its own time. A harness's log is on another clock, so its one sleep is
// found in the journal as before.
func SpansOf(o Observation) []Away {
	if !o.Before.Case.Stops() && o.Before.OwnClock() {
		var spans []Away
		for _, l := range o.Log {
			if l.Event != "daemon.woke" || l.At.IsZero() {
				continue
			}
			s, err := strconv.ParseInt(l.Fields["seconds"], 10, 64)
			if err != nil || s <= 0 {
				continue
			}
			span := time.Duration(s) * time.Second
			// The line is written a moment after the step that met the wake, and the span
			// is in whole seconds: the window is drawn a second inside both ends, so the
			// run that step made is on the return and the last run before the nap is not
			// taken for one made during it.
			spans = append(spans, Away{From: l.At.Add(wakeSlack - span), To: l.At.Add(-wakeSlack), Span: span, Found: true})
		}
		if len(spans) > 0 {
			return spans
		}
	}
	return []Away{AwayOf(o)}
}

// CompactCapability is the log's compaction, a recurring read of the daemon's own.
// ast-grep-ignore: no-capability-literal-go -- home(names): the kernel's compaction is no registry row and no Operation Intent, so it has no generated constant
const CompactCapability = "kernel.log.compact.v1"

// Unread says what the journal no longer holds of what the drill judges. The log's compaction
// keeps only a recurring read's newest run, so one at the wrong moment deletes the runs on a
// return, and the first run still held then reads as minutes late. It is empty when the
// journal is whole.
//
// Across a sleep the daemon keeps running, so every run since the before half must be there:
// each read's run count across the halves is compared with the results its journal holds.
// After a stop the overdue compaction runs on the return and rightly deletes the runs made
// before the stop, which the drill does not judge. There a compaction later than the return's
// own, between the runs on the return and the after half, is what breaks the journal.
func Unread(o Observation, away Away) []string {
	var missing []string
	if o.Before.Case.Stops() {
		for _, r := range o.Before.Reads {
			if r.Capability != CompactCapability {
				continue
			}
			for _, e := range o.Journal {
				if e.Operation == r.ID && e.Result() && away.Found && e.At.After(away.To.Add(Prompt)) {
					missing = append(missing, fmt.Sprintf("the compaction ran at %s, %s after the return", stamp(e.At), e.At.Sub(away.To).Round(time.Second)))
				}
			}
		}
		return missing
	}
	results := map[string]int64{}
	for _, e := range o.Journal {
		if e.Result() {
			results[e.Operation]++
		}
	}
	after := map[string]Read{}
	for _, r := range o.After.Reads {
		after[r.ID] = r
	}
	for _, r := range o.Before.Reads {
		a, ok := after[r.ID]
		if !ok {
			continue
		}
		if ran := a.Runs - r.Runs; results[r.ID] < ran {
			missing = append(missing, fmt.Sprintf("%s holds %d of %d runs", r.Key, results[r.ID], ran))
		}
	}
	return missing
}

// Due is how one recurring read fared across the time away.
type Due struct {
	Read Read
	// DueAt is when the read fell due, and Ran says it was due before the daemon returned.
	DueAt time.Time
	Ran   bool
	// While are the results written while the daemon could not run, First the first after
	// it returned, Within how many ran before the shortest interval passed from First, and
	// Next when the read after First is due. Began is when the run that First ends began:
	// an effect may take a minute, and how soon the daemon acted is read from its start.
	While  int
	First  *Entry
	Began  *time.Time
	Within int
	Next   *time.Time
}

// judge says whether the read ran once on the return from away, and how.
func (d Due) judge(away Away) (bool, string) {
	// How long after the return the daemon began the run: zero for a run already in flight.
	var late time.Duration
	if d.First != nil {
		began := d.First.At
		if d.Began != nil {
			began = *d.Began
		}
		late = max(began.Sub(away.To), 0)
	}
	switch {
	case d.While > 0:
		return false, fmt.Sprintf("%d results while the daemon was away", d.While)
	case d.First == nil:
		return false, fmt.Sprintf("due %s, and no result after %s", stamp(d.DueAt), stamp(away.To))
	case late > Prompt:
		return false, fmt.Sprintf("due %s, first ran %s after the return, past %s: one interval late", stamp(d.DueAt), late.Round(time.Second), Prompt)
	case d.Within != 1:
		return false, fmt.Sprintf("ran %d times within %s of its first run on return", d.Within, d.Read.Shortest())
	case d.Next == nil:
		return false, fmt.Sprintf("ran %s, and no next read is scheduled", stamp(d.First.At))
	case d.Next.Before(d.First.At.Add(d.Read.Shortest()-time.Second)) || d.Next.After(d.First.At.Add(d.Read.Longest()+time.Second)):
		return false, fmt.Sprintf("ran %s, next due %s: not one interval (%s to %s) after the run", stamp(d.First.At), stamp(*d.Next), d.Read.Shortest(), d.Read.Longest())
	}
	return true, fmt.Sprintf("due %s, ran once %s after the return at %s, next due %s", stamp(d.DueAt), late.Round(time.Second), stamp(d.First.At), stamp(*d.Next))
}

// DuesOf judges each read the daemon held before against the journal.
func DuesOf(o Observation, away Away) []Due {
	var dues []Due
	for _, r := range o.Before.Reads {
		d := Due{Read: r}
		if r.NextAt != nil {
			d.DueAt = *r.NextAt
		}
		// results are the runs the read's own wake made. A run a trigger made is another
		// cause: the idle sweep is triggered by the inventory read's settlement, so at a
		// start it runs for its overdue wake and again, seconds later, for the start's
		// inventory read. That second run is not the wake firing twice.
		var results []Entry
		latest := time.Time{}
		triggered := false
		for _, e := range o.Journal {
			if e.Operation != r.ID {
				continue
			}
			if e.Kind == "admitted" && (e.Intent == "trigger" || e.Intent == "event") {
				triggered = e.Intent == "trigger"
			}
			switch {
			case e.Result() && triggered:
				latest = e.At
			case e.Result():
				latest = e.At
				results = append(results, e)
			case e.NextRead() && !latest.After(away.From):
				// Scheduled before the daemon left: the read was due then.
				d.DueAt = e.At
			}
		}
		d.Ran = !d.DueAt.IsZero() && !d.DueAt.After(away.To)
		for i := range results {
			e := results[i]
			switch {
			case e.At.After(away.From) && e.At.Before(away.To):
				d.While++
			case !e.At.Before(away.To) && d.First == nil:
				d.First = &results[i]
			}
		}
		if d.First != nil {
			for _, e := range o.Journal {
				if e.Operation == r.ID && e.Kind == "effect_begun" && d.First.Later(e) {
					at := e.At
					d.Began = &at
				}
			}
			limit := d.First.At.Add(r.Shortest())
			for _, e := range results {
				if !e.At.Before(away.To) && e.At.Before(limit) {
					d.Within++
				}
			}
			for _, e := range o.Journal {
				if e.Operation == r.ID && e.NextRead() && e.Later(*d.First) {
					at := e.At
					d.Next = &at
					break
				}
			}
		}
		dues = append(dues, d)
	}
	return dues
}

// Judge is the verdict table.
func Judge(o Observation) []Row {
	b, a := o.Before, o.After
	var rows []Row
	add := func(check string, ok bool, detail string) {
		v := Pass
		if !ok {
			v = Fail
		}
		rows = append(rows, Row{check, v, detail})
	}
	skip := func(check, detail string) { rows = append(rows, Row{check, NotJudged, detail}) }

	add("the same daemon", b.Daemon.ID == a.Daemon.ID && b.Daemon.ID != "", fmt.Sprintf("%s before, %s after", b.Daemon.ID, a.Daemon.ID))
	if b.Case.Stops() {
		add("the daemon came back at a new epoch", a.Daemon.Epoch > b.Daemon.Epoch, fmt.Sprintf("epoch %d before, %d after", b.Daemon.Epoch, a.Daemon.Epoch))
	} else {
		add("the process stayed through the sleep", a.Daemon.Epoch == b.Daemon.Epoch, fmt.Sprintf("epoch %d before, %d after", b.Daemon.Epoch, a.Daemon.Epoch))
	}
	add("no client held a stream before", b.Load.Streams == 0 && b.Load.Detached == 0,
		fmt.Sprintf("%d event streams, %d detached exchanges", b.Load.Streams, b.Load.Detached))
	spans := SpansOf(o)
	away := spans[0]
	if len(spans) > 1 {
		// The sleep as a whole, for the rows that judge it as one.
		away = Away{From: spans[0].From, To: spans[len(spans)-1].To, Found: true}
		for _, s := range spans {
			away.Span += s.Span
		}
	}
	unread := Unread(o, away)
	gap := o.JournalGap
	if gap == "" && len(unread) > 0 {
		gap = "a compaction deleted runs the drill judges: " + strings.Join(unread, "; ")
	}
	add("the reads' journals were read whole", gap == "", nonEmpty(gap, fmt.Sprintf("%d entries of %d reads between %s and %s", len(o.Journal), len(b.Reads), b.Cursor, a.Cursor)))
	if b.Case.Stops() {
		add("the daemon was away", away.Found, nonEmpty(away.Why, fmt.Sprintf("from %s to %s, %s", stamp(away.From), stamp(away.To), away.Span.Round(time.Second))))
		opened := false
		for _, l := range o.Log {
			if l.Event == "daemon.opened" && l.Fields["epoch"] == strconv.FormatInt(a.Daemon.Epoch, 10) {
				opened = true
			}
		}
		add("daemon.opened logged at the new epoch", opened, fmt.Sprintf("epoch %d", a.Daemon.Epoch))
	} else {
		detail := fmt.Sprintf("%s asleep, from %s to %s", away.Span, stamp(away.From), stamp(away.To))
		if len(spans) > 1 {
			detail = fmt.Sprintf("%s asleep in %d naps between %s and %s", away.Span, len(spans), stamp(away.From), stamp(away.To))
		}
		add("daemon.woke logged the sleep", away.Found, nonEmpty(away.Why, detail))
		if b.OwnClock() && a.OwnClock() {
			wall, awake := a.Taken.Sub(b.Taken), a.Awake-b.Awake
			add("the host slept as long", wall-awake >= away.Span-slack, fmt.Sprintf("the wall clock moved %s and the awake clock %s", wall.Round(time.Second), awake.Round(time.Second)))
		} else {
			skip("the host slept as long", "the daemon runs on its own clock, a harness's: the host did not sleep")
		}
	}
	if !away.Found {
		return rows
	}
	if gap != "" {
		// A journal with runs deleted would fail reads that ran on time.
		skip("ran once on return", "the journal between the halves is not whole")
		return rows
	}

	// Each read is judged against each span it fell due in, and fails on the first it fails.
	type fared struct {
		read         Read
		due, failed  int
		detail, pass string
	}
	var order []string
	reads := map[string]*fared{}
	for n, span := range spans {
		for _, d := range DuesOf(o, span) {
			if !d.Ran {
				continue
			}
			f, ok := reads[d.Read.ID]
			if !ok {
				f = &fared{read: d.Read}
				reads[d.Read.ID] = f
				order = append(order, d.Read.ID)
			}
			f.due++
			ok, detail := d.judge(span)
			switch {
			case ok:
				f.pass = detail
			case f.failed == 0:
				f.failed, f.detail = n+1, detail
			}
		}
	}
	due, mine := 0, false
	for _, id := range order {
		f := reads[id]
		due++
		mine = mine || f.read.Mine
		name := f.read.Key
		if f.read.Mine {
			name += " (the drill's due wait)"
		}
		check := "ran once on return: " + name
		switch {
		case f.failed > 0 && len(spans) > 1:
			add(check, false, fmt.Sprintf("nap %d of %d: %s", f.failed, len(spans), f.detail))
		case f.failed > 0:
			add(check, false, f.detail)
		case len(spans) > 1:
			add(check, true, fmt.Sprintf("due in %d of %d naps, and ran once on each return. The last: %s", f.due, len(spans), f.pass))
		default:
			add(check, true, f.pass)
		}
	}
	if len(spans) > 1 {
		// Across several naps the drill's own wait, due every five minutes, may fall due
		// while the host is awake between two of them. The daemon's own reads stand for it.
		add("a read fell due while away", due > 0, fmt.Sprintf("%d reads fell due across %d naps, the drill's due wait among them: %v", due, len(spans), mine))
	} else {
		add("a read fell due while away", due > 0 && mine, fmt.Sprintf("%d reads fell due, the drill's due wait among them: %v", due, mine))
	}

	if b.Case.Stops() {
		var latest int64
		for _, l := range o.Log {
			if l.Event == "daemon.overdue" {
				if s, err := strconv.ParseInt(l.Fields["latest_seconds"], 10, 64); err == nil && s > latest {
					latest = s
				}
			}
		}
		if away.Span > Prompt+slack {
			add("daemon.overdue logged on return", latest > 0, fmt.Sprintf("latest %d s late", latest))
		} else {
			skip("daemon.overdue logged on return", "away too briefly for a wake to be overdue")
		}
	}

	restarts := map[string]int64{}
	for _, r := range b.Reads {
		restarts[r.ID] = r.Restarts
	}
	counted := []string{}
	for _, r := range a.Reads {
		if before, ok := restarts[r.ID]; ok && r.Restarts != before {
			counted = append(counted, fmt.Sprintf("%s %d to %d", r.Key, before, r.Restarts))
		}
	}
	add("no restart counted", len(counted) == 0, nonEmpty(fmt.Sprint(counted), fmt.Sprintf("%d reads compared", len(restarts))))

	for _, p := range b.Pending {
		var now *Pending
		for i := range a.Pending {
			if a.Pending[i].Operation == p.Operation {
				now = &a.Pending[i]
			}
		}
		check := "a pending lookup kept its budget: " + p.Resource
		switch {
		case now == nil:
			skip(check, "it settled while away")
		case b.Case.Stops():
			skip(check, "time while forged was stopped counts as awake")
		default:
			moved := now.BudgetEnds.Sub(p.BudgetEnds)
			add(check, moved >= away.Span-Prompt, fmt.Sprintf("its budget's end moved %s for %s asleep", moved.Round(time.Second), away.Span))
		}
	}

	if b.Case.Stops() {
		rows = append(rows, launchdRows(o)...)
	}
	return rows
}

// launchdRows judge the launchd agent and readiness's service step against each other.
func launchdRows(o Observation) []Row {
	if serves, why := o.After.Launchd.Serves(o.After.Socket, o.After.Daemon.Log); !serves {
		why = "not judged: this daemon is not the service's job: " + why
		return []Row{
			{"launchd ran the agent again at login", NotJudged, why},
			{"forged ran before any client connected", NotJudged, why},
			{"readiness named the service accurately", NotJudged, why},
		}
	}
	l := o.After.Launchd
	rows := []Row{}
	ok := l.Agent != Unloaded && !l.Disabled
	v := Pass
	if !ok {
		v = Fail
	}
	rows = append(rows, Row{"launchd ran the agent again at login", v, fmt.Sprintf("%s, state %s, runs %d, disabled %v, reason %s", l.Agent, l.State, l.Runs, l.Disabled, l.Reason)})
	switch u := o.Unconnected; {
	case u == nil:
		rows = append(rows, Row{"forged ran before any client connected", NotJudged, "launchd was not read before the drill connected"})
	case u.Agent == Running:
		rows = append(rows, Row{"forged ran before any client connected", Pass, fmt.Sprintf("pid %d, reason %s", u.Pid, u.Reason)})
	default:
		rows = append(rows, Row{"forged ran before any client connected", Fail, fmt.Sprintf("the agent was %s before the drill connected: the login did not start forged, so its socket would have", u.Agent)})
	}
	for _, s := range o.After.Readiness {
		if s.Step != "service boundary" {
			continue
		}
		v := Pass
		if s.Holds != ok {
			v = Fail
		}
		rows = append(rows, Row{"readiness named the service accurately", v, fmt.Sprintf("holds %v: %s", s.Holds, s.Detail)})
	}
	return rows
}

// Passed says whether no row failed.
func Passed(rows []Row) bool {
	for _, r := range rows {
		if r.Verdict == Fail {
			return false
		}
	}
	return true
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

func nonEmpty(first, otherwise string) string {
	if first != "" && first != "[]" {
		return first
	}
	return otherwise
}
