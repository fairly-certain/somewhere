package gates_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/drill"
	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// The service-boundary drill (F52) proven against forged-harness in its own home, never
// the installed daemon: both halves run as on the Mac, with the person's step played by the
// harness. A lid closed for an hour is the manual clock moving while the host's awake time
// does not, so the driver logs daemon.woke. A logout or a restart is the process killed and
// started again an hour later with nothing connected. Then the same verdict is given a
// journal in which a read that fell due ran twice, and one in which it ran an interval
// late: each fails.

// drillHarness starts a harness on a manual clock and waits for its first heartbeat, which
// the daemon View needs before it has a row.
func drillHarness(t *testing.T) (*gates.Harness, drill.Paths) {
	t.Helper()
	h := gates.Start(t, gates.Options{Config: "fleet:\n  local_name: gate\n", ManualClock: "2026-11-11T09:00:00Z"})
	paths := drill.PathsOf(h.Home)
	if paths.Socket != h.Socket {
		t.Fatalf("the drill reads %s and the harness serves %s", paths.Socket, h.Socket)
	}
	// On every host, launchd answers for the person's installed agent, as it did on the Mac:
	// running, pid 6072, serving the socket under /Users/person. It is not the harness, so its
	// rows must stay not judged rather than pass for the wrong daemon.
	paths.Launchd = func(context.Context, string) (*drill.Launchd, error) { return macAgent(t), nil }
	c := drill.Dial(paths.Socket)
	var err error
	if !wait.ForEvery(10*time.Second, 50*time.Millisecond, func() bool {
		if _, _, _, _, err = c.Daemon(context.Background()); err == nil {
			return true
		}
		advance(t, h, 1)
		return false
	}) {
		t.Fatalf("the daemon View has no row: %v", err)
	}
	return h, paths
}

// macAgent is the owner's installed agent as the Mac's launchctl printed it, reduced.
func macAgent(t *testing.T) *drill.Launchd {
	t.Helper()
	read := func(name string) string {
		data, err := os.ReadFile("../../../daemon/swd/testdata/launchd/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	l := drill.ParsePrint(read("print.txt"))
	l.Installed, l.Socket = true, drill.PlistSocket(read("dev.fairlycertain.somewhere.swd.plist"))
	return &l
}

// notJudgedLaunchd fails the test unless every launchd row stayed not judged.
func notJudgedLaunchd(t *testing.T, rows []drill.Row) {
	t.Helper()
	for _, r := range rows {
		if strings.Contains(r.Check, "launchd") || strings.Contains(r.Check, "before any client") || strings.Contains(r.Check, "named the service") {
			if r.Verdict != drill.NotJudged {
				t.Fatalf("launchd judged for a daemon that is not its job: %+v", r)
			}
		}
	}
}

// waitRead polls until the drill's due wait has read more than runs times and waits for a
// next read after the harness clock's now, so it owes no second read for the time away.
func waitRead(t *testing.T, h *gates.Harness, paths drill.Paths, key string, runs int64) int64 {
	t.Helper()
	c := drill.Dial(paths.Socket)
	c.Key = key
	var r drill.Read
	var ok bool
	var err error
	var now time.Time
	if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		r, ok, err = c.Mine(context.Background())
		if err != nil || !ok || r.Runs <= runs || r.State != "waiting" || r.NextAt == nil {
			return false
		}
		now = clockNow(t, h)
		return r.NextAt.After(now)
	}) {
		t.Fatalf("the due wait never read after the return to wait for a later read: %+v %v %v, next at %v, the clock at %s", r, ok, err, r.NextAt, now)
	}
	return r.Runs
}

// clockNow is the harness's clock.
func clockNow(t *testing.T, h *gates.Harness) time.Time {
	t.Helper()
	status, data, err := h.ControlDo(http.MethodGet, "/clock", nil)
	var clock struct {
		Now time.Time `json:"now"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &clock) != nil {
		t.Fatalf("the clock: %d %v %s", status, err, data)
	}
	return clock.Now
}

func TestTheServiceBoundaryDrillJudgesASleepOnTheHarness(t *testing.T) {
	h, paths := drillHarness(t)
	var out bytes.Buffer
	before, err := drill.Before(context.Background(), paths, drill.Sleep, &out)
	if err != nil {
		t.Fatalf("before: %v\n%s", err, out.String())
	}
	t.Logf("before:\n%s", out.String())
	wait, _ := before.Wait()

	// The lid closes for an hour: the wall clock moves and the awake clock does not.
	if status, data, err := h.ControlDo(http.MethodPost, "/clock/advance", map[string]any{"seconds": 3600, "asleep": true}); err != nil || status != http.StatusOK {
		t.Fatalf("doze: %d %v %s", status, err, data)
	}
	waitRead(t, h, paths, before.WaitKey, wait.Runs)

	out.Reset()
	o, rows, err := drill.After(context.Background(), paths, drill.Sleep, &out)
	if err != nil {
		t.Fatalf("after: %v\n%s", err, out.String())
	}
	t.Logf("after:\n%s", out.String())
	if !drill.Passed(rows) {
		t.Fatalf("the drill failed a daemon that recovered the sleep:\n%s", drill.Table(rows))
	}
	notJudgedLaunchd(t, rows)
	t.Logf("evidence:\n%s", drill.Evidence(o, rows))
	planted(t, o)
}

func TestTheServiceBoundaryDrillJudgesARestartOnTheHarness(t *testing.T) {
	h, paths := drillHarness(t)
	var out bytes.Buffer
	before, err := drill.Before(context.Background(), paths, drill.Restart, &out)
	if err != nil {
		t.Fatalf("before: %v\n%s", err, out.String())
	}
	wait, _ := before.Wait()
	// Let the due wait's first read settle and schedule its next read before simulating a
	// restart: readiness.check.daemon.v1 runs host diagnostic probes, so an immediate kill
	// catches the first run mid-flight (counting a restart and leaving no next-read scheduled).
	runs := wait.Runs
	if wait.State != "waiting" || wait.NextAt == nil {
		runs = waitRead(t, h, paths, before.WaitKey, wait.Runs)
	}

	// The host restarts: the daemon is gone for an hour and comes back with nothing connected.
	h.RestartUnattended("2026-11-11T10:00:00Z", "daemon.overdue")
	waitRead(t, h, paths, before.WaitKey, runs)

	out.Reset()
	o, rows, err := drill.After(context.Background(), paths, drill.Restart, &out)
	if err != nil {
		t.Fatalf("after: %v\n%s", err, out.String())
	}
	t.Logf("after:\n%s", out.String())
	if !drill.Passed(rows) {
		t.Fatalf("the drill failed a daemon that recovered the restart:\n%s", drill.Table(rows))
	}
	notJudgedLaunchd(t, rows)
	t.Logf("evidence:\n%s", drill.Evidence(o, rows))
	planted(t, o)
}

// planted gives the verdict the same observation with the drill's due wait run twice on
// return, and run one interval late: each must fail its row.
func planted(t *testing.T, o drill.Observation) {
	t.Helper()
	wait, _ := o.Before.Wait()
	away := drill.AwayOf(o)
	first := -1
	for i, e := range o.Journal {
		if e.Operation == wait.ID && e.Result() && !e.At.Before(away.To) {
			first = i
			break
		}
	}
	if first < 0 {
		t.Fatal("no result of the due wait after the return to plant a bug in")
	}

	twice := o
	twice.Journal = append(append([]drill.Entry{}, o.Journal[:first+1]...), o.Journal[first:]...)
	expectFailure(t, "ran twice", twice, "ran 2 times")

	// A late run begins late: the plant moves the whole run, from where its effect began.
	// The judge reads how soon the daemon acted from that entry, since an effect may be slow.
	begun := first
	for i := first - 1; i >= 0; i-- {
		e := o.Journal[i]
		if e.Operation != wait.ID {
			continue
		}
		if e.Result() || e.NextRead() {
			break // the run before
		}
		if e.Kind == "effect_begun" {
			begun = i
			break
		}
	}
	if begun == first {
		t.Fatal("the run on the return has no effect_begun entry to plant a late start in")
	}
	late := o
	late.Journal = append([]drill.Entry{}, o.Journal...)
	shift := wait.Shortest()
	for i := begun; i < len(late.Journal); i++ {
		if late.Journal[i].Operation == wait.ID {
			late.Journal[i].At = late.Journal[i].At.Add(shift)
		}
	}
	sort.SliceStable(late.Journal, func(i, j int) bool { return late.Journal[i].Seq < late.Journal[j].Seq })
	expectFailure(t, "one interval late", late, "one interval late")
}

func expectFailure(t *testing.T, plant string, o drill.Observation, want string) {
	t.Helper()
	rows := drill.Judge(o)
	for _, r := range rows {
		if r.Verdict == drill.Fail && strings.Contains(r.Check, "the drill's due wait") && strings.Contains(r.Detail, want) {
			t.Logf("planted %q fails as it should: %s: %s", plant, r.Check, r.Detail)
			return
		}
	}
	t.Fatalf("planted %q passed the verdict:\n%s", plant, drill.Table(rows))
}

// A key is answered with one Operation, so a wait submitted under a cancelled wait's key
// never starts. The drill on the Mac met that on 12 November 2026: after one after half, no
// before half could start its wait. Each before half's wait has its own key.
func TestTheServiceBoundaryDrillStartsAWaitAfterAnEarlierCaseEnded(t *testing.T) {
	_, paths := drillHarness(t)
	var out bytes.Buffer
	first, err := drill.Before(context.Background(), paths, drill.Sleep, &out)
	if err != nil {
		t.Fatalf("the first before half: %v\n%s", err, out.String())
	}
	// A before half taken again reuses the wait that still runs.
	again, err := drill.Before(context.Background(), paths, drill.Sleep, &out)
	if err != nil || again.WaitKey != first.WaitKey {
		t.Fatalf("a second before half made the wait %q, not the running %q: %v", again.WaitKey, first.WaitKey, err)
	}
	// The after half cancels the wait, whatever its verdict.
	if _, _, err := drill.After(context.Background(), paths, drill.Sleep, &out); err != nil {
		t.Fatalf("the after half: %v\n%s", err, out.String())
	}
	for _, kase := range []drill.Case{drill.Sleep, drill.Logout, drill.Restart} {
		next, err := drill.Before(context.Background(), paths, kase, &out)
		if err != nil {
			t.Fatalf("the before half of %s after an earlier case ended: %v\n%s", kase, err, out.String())
		}
		wait, ok := next.Wait()
		if !ok || next.WaitKey == first.WaitKey || wait.Key != next.WaitKey {
			t.Fatalf("%s: the wait %+v under key %q, after the first under %q", kase, wait, next.WaitKey, first.WaitKey)
		}
		if _, _, err := drill.After(context.Background(), paths, kase, &out); err != nil {
			t.Fatalf("the after half of %s: %v\n%s", kase, err, out.String())
		}
	}
}
