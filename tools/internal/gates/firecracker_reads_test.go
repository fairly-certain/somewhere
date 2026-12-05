package gates_test

// How the Firecracker gates read sw-machined: every read is a GET, and a read the runtime
// fails with a 5xx or that times out is retried a few times inside a total bound. A retried
// read is written into the record beside the row it served, and a read still failing when
// the bound is spent fails the run as before. Nothing with an effect is ever retried.
//
// Where the runtime lists machine-observation-filter, the rows' observations of their own
// machine read that machine alone (GET /v1/observations?machine=ID); elsewhere they read every
// machine and keep its row, as before.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// machineObservationFilterCapability is the runtime's one-machine observation
// (docs/runtime/execution/observations.md).
const machineObservationFilterCapability = "machine-observation-filter"

// readBound is how often and for how long one runtime read is tried: attempts in all, the
// first wait between two, doubled after each, and the whole read's time.
type readBound struct {
	attempts int
	first    time.Duration
	total    time.Duration
}

// runtimeReadBound covers one observation the runtime fails at its own 20 s limit and two
// more tries; a quiet host answers the whole read in about a second and one machine's in
// far less.
var runtimeReadBound = readBound{attempts: 4, first: time.Second, total: time.Minute}

// readLog is what a scenario's runtime reads retried, in order, and how many lines a row
// has already taken.
type readLog struct {
	mu    sync.Mutex
	lines []string
	taken int
}

func (l *readLog) add(line string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
}

// take answers the lines no row has taken yet.
func (l *readLog) take() []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := slices.Clone(l.lines[l.taken:])
	l.taken = len(l.lines)
	return out
}

// filterMode is whether the runtime serves one machine's observation, read once a run.
type filterMode struct {
	once     sync.Once
	filtered bool
}

// scenario is the runtime as one scenario reads it: its own log of retried reads.
func (r fcRuntime) scenario() fcRuntime {
	r.reads = &readLog{}
	return r
}

// get decodes the answer to GET path into out, and fails the test when the read fails.
func (r fcRuntime) get(t *testing.T, path string, out any) {
	t.Helper()
	body, retried, err := r.read(path)
	if retried != "" {
		t.Log(retried)
	}
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
}

func (r fcRuntime) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r fcRuntime) pause(ctx context.Context, d time.Duration) error {
	if r.wait != nil {
		return r.wait(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// read answers the body of GET path. A 5xx answer or a timeout is tried again after a wait
// that doubles, while attempts and time are left in the bound; any other failure is final at
// once. retried describes a read that needed more than one attempt, and is in the log too.
func (r fcRuntime) read(path string) (body []byte, retried string, err error) {
	bound := r.bound
	if bound.attempts == 0 {
		bound = runtimeReadBound
	}
	began := r.clock()
	deadline := began.Add(bound.total)
	wait := bound.first
	var failures []string
	for attempt := 1; ; attempt++ {
		started := r.clock()
		body, why, again := r.once(deadline.Sub(started), path)
		took := r.clock().Sub(started).Round(time.Millisecond)
		if why == "" {
			if len(failures) > 0 {
				retried = fmt.Sprintf("GET %s answered on attempt %d, %s after the first: %s", path, attempt, r.clock().Sub(began).Round(time.Millisecond), strings.Join(failures, "; "))
				r.reads.add(retried)
			}
			return body, retried, nil
		}
		failures = append(failures, fmt.Sprintf("attempt %d %s after %s", attempt, why, took))
		if !again {
			return nil, "", errors.New(strings.Join(failures, "; "))
		}
		now := r.clock()
		if attempt >= bound.attempts || now.Add(wait).After(deadline) {
			retried = fmt.Sprintf("GET %s failed %d times in %s, which spent its bound of %d attempts in %s: %s", path, attempt, now.Sub(began).Round(time.Millisecond), bound.attempts, bound.total, strings.Join(failures, "; "))
			r.reads.add(retried)
			return nil, retried, errors.New(retried)
		}
		ctx, cancel := context.WithTimeout(context.Background(), max(deadline.Sub(now), 0))
		_ = r.pause(ctx, wait)
		cancel()
		wait *= 2
	}
}

// once sends GET path once, within timeout at the latest, and answers its body, or why it
// failed and whether that may be tried again: a 5xx or a timeout.
func (r fcRuntime) once(timeout time.Duration, path string) ([]byte, string, bool) {
	if timeout <= 0 {
		return nil, context.DeadlineExceeded.Error(), true
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://sw-machined"+path, nil)
	if err != nil {
		return nil, err.Error(), false
	}
	request.Header.Set("X-Sw-Runtime-Protocol", "1")
	response, err := r.client.Do(request)
	if err != nil {
		var timeout net.Error
		return nil, err.Error(), errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout()
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		var timeout net.Error
		return nil, err.Error(), errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout()
	}
	if response.StatusCode != http.StatusOK {
		var refusal struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(body, &refusal)
		why := fmt.Sprintf("%d %s", response.StatusCode, refusal.Code)
		if refusal.Detail != "" {
			why += " (" + refusal.Detail + ")"
		}
		return nil, why, response.StatusCode >= http.StatusInternalServerError
	}
	return body, "", false
}

// observedID is the runtime's observation of the machine id, named name, if it stands. Where
// the runtime lists machine-observation-filter it reads that machine alone; elsewhere it reads
// every machine and keeps the row. A row of another machine, or of id under another name, is
// a broken read and fails the test.
func (r fcRuntime) observedID(t *testing.T, id, name string) (machineObservation, bool) {
	t.Helper()
	r.observe.once.Do(func() {
		var status struct {
			Capabilities []string `json:"capabilities"`
		}
		r.get(t, "/v1/status", &status)
		r.observe.filtered = slices.Contains(status.Capabilities, machineObservationFilterCapability)
		if r.observe.filtered {
			t.Logf("the runtime lists %s: each row reads its own machine's observation", machineObservationFilterCapability)
		} else {
			t.Logf("the runtime lists no %s: each row reads every machine's observation and keeps its own", machineObservationFilterCapability)
		}
	})
	path := "/v1/observations"
	if r.observe.filtered {
		path += "?machine=" + url.QueryEscape(id)
	}
	var all struct {
		Machines []machineObservation `json:"machines"`
	}
	r.get(t, path, &all)
	var out []machineObservation
	for _, m := range all.Machines {
		switch {
		case m.Machine.ID == id && m.Machine.Spec.Name != name:
			t.Fatalf("the runtime names machine %s %q, not %q", id, m.Machine.Spec.Name, name)
		case m.Machine.ID == id:
			out = append(out, m)
		case r.observe.filtered:
			t.Fatalf("the runtime's observation of machine %s holds machine %s", id, m.Machine.ID)
		}
	}
	if len(out) > 1 {
		t.Fatalf("the runtime observes machine %s %d times", id, len(out))
	}
	if len(out) == 0 || len(out[0].Retirement) != 0 && string(out[0].Retirement) != "null" || out[0].State == "destroyed" {
		return machineObservation{}, false
	}
	return out[0], true
}

// observed is the runtime's observation of the scenario's own machine, if it stands.
func (d *fcDriver) observed() (machineObservation, bool) {
	return d.runtime.observedID(d.t, d.id, d.machine)
}

// retried writes the runtime reads retried since the last row into row, so the record shows
// each beside the row it served.
func (d *fcDriver) retried(row *killRow) {
	if lines := d.runtime.reads.take(); len(lines) > 0 {
		row.Engine += "; runtime reads retried: " + strings.Join(lines, " | ")
	}
}

// readNotes is the scenario's notes with the runtime reads retried after its last row.
func (d *fcDriver) readNotes(notes string) string {
	for _, line := range d.runtime.reads.take() {
		notes += "\n- runtime read retried after the last row: " + line
	}
	return notes
}
