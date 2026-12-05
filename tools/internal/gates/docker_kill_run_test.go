package gates_test

// How the live kill gate on the Docker kind runs its scenarios (quality-loop.md, Q2, "The
// kill gate's resume and parallel scenarios"). Each scenario serves a provider instance of
// its own, so it owns its label, its name prefix and its fence records on the shared engine.
// Up to SOMEWHERE_DOCKER_KILL_PARALLEL scenarios run at once, each in a subtest. A scenario whose
// rows all pass leaves a pass record keyed by what it tested, and a later run with the same
// harness, bundle, gate and engine carries it over instead of running it again, unless
// SOMEWHERE_DOCKER_KILL_FRESH=1. The run itself is shared with the Firecracker gates
// (live_run_test.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// scenarioInstance is the provider instance a kill scenario's daemon serves. Each scenario
// has its own, so scenarios that run at once share no label, no container, capture or volume
// name prefix and no fence record (F58), and the sweep of one leaves the others alone.
func scenarioInstance(scenario string) string { return killInstance + "-" + scenario }

// killFamily says whether instance is a kill gate instance: killInstance, which the other
// live Docker gates share, or a kill scenario's own.
func killFamily(instance string) bool {
	return instance == killInstance || strings.HasPrefix(instance, killInstance+"-")
}

// owned says whether an object labelled with instance and named names is one a sweep may
// remove: ours answers for its instance, and each name carries that instance's own prefix.
// The label alone is not enough, as the kind's own rule wants both
// (providers/compute/docker/src/owner.rs).
func owned(ours func(string) bool, instance string, names ...string) bool {
	if !ours(instance) {
		return false
	}
	for _, name := range names {
		if !strings.HasPrefix(strings.TrimPrefix(name, "/"), instance+"-") {
			return false
		}
	}
	return true
}

// killFamilyLine is a configuration's line that names a kill gate instance.
var killFamilyLine = regexp.MustCompile(`(?m)^\s*-\s*id:\s*` + regexp.QuoteMeta(killInstance) + `(-[a-z0-9._-]+)?\s*$`)

// servesKillFamily says whether a harness's forge.yaml serves a kill gate instance.
func servesKillFamily(config string) bool { return killFamilyLine.MatchString(config) }

// eventLog keeps the engine's events about one instance's objects, followed live from the
// moment it starts. The engine keeps a few hundred past events for all its callers together,
// and scenarios that run at once fill that in seconds, so a read of the past would lose the
// oldest events of a row. The log keeps every event the stream delivered. When the stream
// breaks it reconnects from its newest event, and drops the repeats that brings.
//
// A reconnect replays the engine's history from the newest event, and that history may no
// longer reach back so far, so the log keeps each stretch in which it may have lost events: a
// gap. A row whose window meets a gap is judged from the engine's history instead, and only
// when that history can be shown to reach back to the row's start (recover). Otherwise the
// row is not judged, which fails it: a lost event could hide a second create or start.
type eventLog struct {
	mu       sync.Mutex
	instance string
	events   []dockerEvent
	seen     map[string]bool
	newest   int64
	// gaps are the stretches in which the log may have lost events, the last one open while
	// the stream is down.
	gaps []eventGap
	// history reads every event the engine still keeps from from to until, all its callers'.
	history func(from, until time.Time) ([]dockerEvent, error)
	// tail reads the instance's own events from from to until, flushing any in-flight engine
	// events before since judges a row.
	tail func(from, until time.Time) ([]dockerEvent, error)
	// now overrides time.Now in unit tests.
	now func() time.Time
	// settle is how far ahead of now since extends its bounded tail read, so the engine's
	// last events arrive before EOF.
	settle time.Duration
	// reading is closed when the stream is first read.
	reading chan struct{}
	done    chan struct{}
}

// eventGap is a stretch in which the log may have lost events: from the newest event it held
// when the stream broke until subscribeMargin after a stream was read again, or open while to
// is zero.
type eventGap struct {
	from, to time.Time
	why      string
}

// subscribeMargin is how long after the engine answers a request for its events the stream
// is taken to be live. The engine sends its answer's headers before it subscribes the stream,
// and replays its history from the request's since to cover that instant, but the history
// may not reach back that far.
const subscribeMargin = time.Second

// newEventLog is an empty log of instance's events from start on, with its first gap open
// until the stream is first read: an event before then can come only from the engine's
// history.
func newEventLog(instance string, start time.Time, history func(from, until time.Time) ([]dockerEvent, error)) *eventLog {
	return &eventLog{
		instance: instance, seen: map[string]bool{}, newest: start.UnixNano(), history: history,
		gaps:    []eventGap{{from: start, why: "the stream had not yet started"}},
		settle:  time.Second,
		reading: make(chan struct{}), done: make(chan struct{}),
	}
}

// follow starts the log of the engine's instance, ended by t's cleanup. It returns once the
// stream is read, before the scenario's daemon starts, so its first gap closes before the
// scenario's first row: a row that starts within subscribeMargin of it is judged from the
// engine's history, as a row in any other gap is.
func (e engine) follow(t *testing.T) *eventLog {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	l := newEventLog(e.instance, time.Now(), func(from, until time.Time) ([]dockerEvent, error) {
		return e.history(from, until, "")
	})
	// No timeout: the stream lasts as long as the scenario.
	client := &http.Client{Transport: dockerTransport()}
	filter := e.labelled()
	l.tail = func(from, until time.Time) ([]dockerEvent, error) {
		return e.history(from, until, filter)
	}
	open := func(ctx context.Context, from int64) (io.ReadCloser, error) {
		path := fmt.Sprintf("http://docker/v1.56/events?since=%d.%09d&filters=%s", from/int64(time.Second), from%int64(time.Second), filter)
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		response, err := client.Do(request)
		if err != nil {
			return nil, err
		}
		if response.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(response.Body)
			_ = response.Body.Close()
			return nil, fmt.Errorf("GET /events: %d %s", response.StatusCode, body)
		}
		return response.Body, nil
	}
	go func() {
		defer close(l.done)
		for ctx.Err() == nil {
			err := l.read(ctx, open)
			if ctx.Err() != nil {
				return
			}
			l.broke(err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-l.done
	})
	select {
	case <-l.reading:
	case <-time.After(30 * time.Second):
		t.Fatalf("the engine's event stream for %s was not read within 30 s", e.instance)
	}
	return l
}

// read follows the stream from the newest event the log holds until it breaks. A body that
// does not decode is a break like any other.
func (l *eventLog) read(ctx context.Context, open func(context.Context, int64) (io.ReadCloser, error)) error {
	l.mu.Lock()
	from := l.newest
	l.mu.Unlock()
	body, err := open(ctx, from)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	l.resumed(l.clock())
	decoder := json.NewDecoder(body)
	for {
		var event dockerEvent
		if err := decoder.Decode(&event); err != nil {
			return fmt.Errorf("the stream ended: %w", err)
		}
		l.add(event)
	}
}

// resumed closes the open gap: the stream is live subscribeMargin after at.
func (l *eventLog) resumed(at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.gaps); n > 0 && l.gaps[n-1].to.IsZero() {
		l.gaps[n-1].to = at.Add(subscribeMargin)
	}
	select {
	case <-l.reading:
	default:
		close(l.reading)
	}
}

// broke opens a gap from the newest event the log holds, the last it knows it did not lose.
// A gap still open stays as it is: the stream has not been read since it opened.
func (l *eventLog) broke(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.gaps); n > 0 && l.gaps[n-1].to.IsZero() {
		return
	}
	l.gaps = append(l.gaps, eventGap{from: time.Unix(0, l.newest), why: err.Error()})
}

// add keeps event unless the log holds it already.
func (l *eventLog) add(event dockerEvent) {
	key := fmt.Sprintf("%s %s %s %d", event.Type, event.Action, event.Actor.ID, event.TimeNano)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[key] {
		return
	}
	l.seen[key] = true
	l.events = append(l.events, event)
	l.newest = max(l.newest, event.TimeNano)
}

func (l *eventLog) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// since answers the events from from on, and why the row they judge is not judged, or empty.
// When tail is set it runs a bounded /events?until= catch-up for the instance, merging any
// late events into the log before reading. A window that meets a gap, or that ends while the
// stream is down, is answered from the engine's history (recover).
func (l *eventLog) since(t *testing.T, from time.Time) ([]dockerEvent, string) {
	t.Helper()
	until := l.clock().Add(l.settle)
	var met []string
	if l.tail != nil {
		tailEvents, err := l.tail(from, until)
		if err != nil {
			met = append(met, fmt.Sprintf("the engine's tail read failed: %v", err))
		} else {
			for _, event := range tailEvents {
				l.add(event)
			}
		}
	}
	l.mu.Lock()
	var live []dockerEvent
	for _, event := range l.events {
		if event.TimeNano >= from.UnixNano() {
			live = append(live, event)
		}
	}
	for _, gap := range l.gaps {
		if !gap.from.After(until) && (gap.to.IsZero() || !gap.to.Before(from)) {
			met = append(met, gap.why)
		}
	}
	l.mu.Unlock()
	if len(met) == 0 {
		return live, ""
	}
	t.Logf("the engine's event stream for %s may have lost events in this row's window (%v), so the row is judged from the engine's history", l.instance, met)
	// The read starts well before the row, so that an event before the row's start can show
	// the history reaches back to it.
	past, err := l.history(from.Add(-time.Hour), until)
	if err != nil {
		return nil, fmt.Sprintf("the event stream broke in the row (%s) and the engine's history could not be read: %v", strings.Join(met, "; "), err)
	}
	return recoverEvents(l.instance, from, past, met)
}

// recoverEvents answers the instance's events from from on in past, every event the engine
// keeps for all its callers, read after the row. The engine drops its oldest events first,
// so an event at or before from shows that it has dropped none after from. Without one the
// history cannot be shown to cover the row, and the row is not judged.
func recoverEvents(instance string, from time.Time, past []dockerEvent, met []string) ([]dockerEvent, string) {
	covered := false
	var out []dockerEvent
	for _, event := range past {
		if event.TimeNano <= from.UnixNano() {
			covered = true
		}
		if event.TimeNano >= from.UnixNano() && event.Actor.Attributes[instanceLabel] == instance {
			out = append(out, event)
		}
	}
	if !covered {
		return nil, fmt.Sprintf("the event stream broke in the row (%s) and the engine's history does not reach back to the row's start", strings.Join(met, "; "))
	}
	return out, ""
}

// dockerKillGate is the live kill gate on the Docker kind, as the shared run knows it.
var dockerKillGate = liveGate{
	title: "the live kill gate on the Docker kind", recordEnv: "SOMEWHERE_DOCKER_KILL_RECORD", column: "Engine",
	metric: "durability.docker_kill", parallelEnv: "SOMEWHERE_DOCKER_KILL_PARALLEL", freshEnv: "SOMEWHERE_DOCKER_KILL_FRESH",
	passesEnv: "SOMEWHERE_DOCKER_KILL_PASSES",
}

// dockerPlan is a run of the Docker kill gate.
type dockerPlan = killPlan[killScenario]

// killScenarioMemory is the memory one scenario takes, with room to spare: measured on
// 15 November 2026 with the debug builds, the harness holds 64 MB, the bundle's processes
// 21 MB and the home 157 MB of /tmp, a RAM disk on the Linux host, before the store grows
// and a failed scenario's home is kept.
const killScenarioMemory = 512 << 20

// killParallelMost is the default's ceiling. The engine serialises much of its own work, and
// a first parallel run is watched at this width before any wider one.
const killParallelMost = 4

// dockerWidth is the Docker kill gate's width rule.
var dockerWidth = widthRule{env: "SOMEWHERE_DOCKER_KILL_PARALLEL", memory: killScenarioMemory, most: killParallelMost}

// killParallel is how many scenarios run at once and why: SOMEWHERE_DOCKER_KILL_PARALLEL when set,
// 1 being one at a time as before; otherwise one for every four CPUs, no more than the
// available memory holds at killScenarioMemory each, and at most killParallelMost. available
// is zero when it is not known.
func killParallel(env string, cpus int, available uint64) (int, string, error) {
	return dockerWidth.width(env, cpus, available, 0)
}

// chooseScenarios is the scenarios SOMEWHERE_DOCKER_KILL_ONLY names, or every one when it is
// empty, in the gate's order: ascending kills (killOrder). A name no scenario has is refused.
func chooseScenarios(only string) ([]killScenario, error) {
	if only == "" {
		return killOrder(killScenarios), nil
	}
	named := map[string]bool{}
	for _, name := range strings.Split(only, ",") {
		if name = strings.TrimSpace(name); name != "" {
			named[name] = true
		}
	}
	var out []killScenario
	for _, s := range killOrder(killScenarios) {
		if named[s.name] {
			out = append(out, s)
			delete(named, s.name)
		}
	}
	if len(named) > 0 {
		var unknown []string
		for name := range named {
			unknown = append(unknown, name)
		}
		return nil, fmt.Errorf("SOMEWHERE_DOCKER_KILL_ONLY names %v, which no scenario is", unknown)
	}
	return out, nil
}

// planKillRun plans the run (dockerKillPlan) with what it tests, opens a cut when
// SOMEWHERE_DOCKER_KILL_FRESH=1 runs the whole gate, and says so before any runs. It answers what
// the run tests, without a scenario.
func planKillRun(t *testing.T, e engine) (dockerPlan, killPassKey) {
	t.Helper()
	only, passes, fresh := os.Getenv("SOMEWHERE_DOCKER_KILL_ONLY"), os.Getenv("SOMEWHERE_DOCKER_KILL_PASSES"), os.Getenv("SOMEWHERE_DOCKER_KILL_FRESH") == "1"
	parallel, why, err := killParallel(os.Getenv("SOMEWHERE_DOCKER_KILL_PARALLEL"), runtime.NumCPU(), memAvailable())
	if err != nil {
		t.Fatal(err)
	}
	tested := killPassKey{Engine: e.version(t)}
	digestsOf(t, map[*string]string{
		&tested.Harness: os.Getenv("SOMEWHERE_SWD_HARNESS"),
		&tested.Bundle:  os.Getenv("SOMEWHERE_DOCKER_BUNDLE"),
		&tested.Gate:    executable(t),
	})
	plan, err := dockerKillPlan(only, passes, fresh, tested)
	if err == nil && fresh && only == "" && passes != "" {
		err = openCut(passes, plan)
	}
	if err != nil {
		t.Fatal(err)
	}
	plan.parallel, plan.why = parallel, why+"; "+plan.why
	plan.announce()
	return plan, tested
}

// version is the engine's version and API version, as GET /version answers them.
func (e engine) version(t *testing.T) string {
	t.Helper()
	var v struct {
		Version    string `json:"Version"`
		APIVersion string `json:"ApiVersion"`
	}
	if err := e.do(http.MethodGet, "/version", &v); err != nil {
		t.Fatalf("the engine's version: %v", err)
	}
	return "Docker Engine " + v.Version + " (API " + v.APIVersion + ")"
}

// judgedDocker frees the scenario's daemon home once its rows are judged, about 160 MB with
// the bundle's private copy, the store and the log (F187), and writes its pass record when
// every row passed. A scenario with a failed row, or that failed its subtest, keeps its home
// for diagnosis and leaves no pass.
func judgedDocker(t *testing.T, plan dockerPlan, p killPlanned[killScenario], d *killDriver, notes string) {
	t.Helper()
	if !allPassed(t.Failed(), d.rows) {
		d.h.Keep()
		return
	}
	d.h.Discard()
	plan.keepPass(t, p, d.rows, notes)
}
