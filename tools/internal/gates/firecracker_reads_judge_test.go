package gates_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

// readStandIn is a runtime on a Unix socket that answers each GET by answer, called with the
// request and how many requests came before it. It lists machine-observation-filter when
// filtered, and keeps every request's method and path.
type readStandIn struct {
	mu       sync.Mutex
	requests []string
}

func (s *readStandIn) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func newReadStandIn(t *testing.T, filtered bool, answer func(q *http.Request, n int) (int, any)) (fcRuntime, *readStandIn) {
	t.Helper()
	socket := filepath.Join(gates.ShortDir(t, "fj"), "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	stand := &readStandIn{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		stand.mu.Lock()
		n := len(stand.requests)
		stand.requests = append(stand.requests, q.Method+" "+q.URL.RequestURI())
		stand.mu.Unlock()
		if q.URL.Path == "/v1/status" {
			capabilities := []string{"machine-observations"}
			if filtered {
				capabilities = append(capabilities, machineObservationFilterCapability)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"capabilities": capabilities})
			return
		}
		status, body := answer(q, n)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return fcRuntime{
		client: &http.Client{Timeout: 200 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}},
		history: &historyMode{}, observe: &filterMode{}, reads: &readLog{},
		bound: readBound{attempts: 4, first: 10 * time.Millisecond, total: 5 * time.Second},
	}, stand
}

func observationRow(id, name, state string) map[string]any {
	return map[string]any{"machine": map[string]any{"id": id, "spec": map[string]any{"name": name}}, "state": state, "desired": state}
}

var failedObservation = map[string]any{"code": "machine-observation-failed", "message": "cannot read runtime machine observations", "detail": "context deadline exceeded"}

// A read the runtime fails with a 5xx is tried again, and the record shows the retry beside
// the row it served.
func TestARuntimeReadFailedWithA5xxIsRetriedAndRecorded(t *testing.T) {
	r, stand := newReadStandIn(t, false, func(_ *http.Request, n int) (int, any) {
		if n < 2 {
			return http.StatusInternalServerError, failedObservation
		}
		return http.StatusOK, map[string]any{"machines": []any{observationRow("aa", "o6-test-kill-start", "running")}}
	})
	d := &fcDriver{killDriver: &killDriver{t: t}, runtime: r, machine: "o6-test-kill-start", id: "aa"}
	now, ok := d.observed()
	if !ok || now.State != "running" {
		t.Fatalf("the retried read gave %+v, %v", now, ok)
	}
	if got := stand.seen(); len(got) != 3 || got[0] != "GET /v1/status" || got[1] != "GET /v1/observations" || got[2] != "GET /v1/observations" {
		t.Fatalf("the runtime saw %v", got)
	}
	row := killRow{Engine: "new launches 1"}
	d.retried(&row)
	if !strings.Contains(row.Engine, "runtime reads retried: GET /v1/observations answered on attempt 2") || !strings.Contains(row.Engine, "attempt 1 500 machine-observation-failed (context deadline exceeded)") {
		t.Fatalf("the row does not show the retried read: %s", row.Engine)
	}
	again := killRow{}
	d.retried(&again)
	if again.Engine != "" {
		t.Fatalf("a retry was written beside two rows: %s", again.Engine)
	}
}

// A read that times out is tried again; one that still fails when its bound is spent fails,
// and the scenario's notes say so; a refusal that is not a 5xx is never tried again.
func TestARuntimeReadIsRetriedOnlyOnA5xxOrATimeoutAndWithinItsBound(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		r, stand := newReadStandIn(t, false, func(request *http.Request, n int) (int, any) {
			if n == 0 {
				<-request.Context().Done() // Answer once the reader has given up at its timeout.
			}
			return http.StatusOK, map[string]any{"machines": []any{}}
		})
		body, retried, err := r.read("/v1/observations")
		if err != nil || !strings.Contains(string(body), "machines") || !strings.Contains(retried, "answered on attempt 2") || len(stand.seen()) != 2 {
			t.Fatalf("a timed-out read: %s, %q, %v, %v", body, retried, err, stand.seen())
		}
	})
	withFakeClock := func(r *fcRuntime) *[]time.Duration {
		clock := time.Date(2026, 11, 15, 21, 0, 0, 0, time.UTC)
		var waits []time.Duration
		r.now = func() time.Time { return clock }
		r.wait = func(_ context.Context, d time.Duration) error {
			waits = append(waits, d)
			clock = clock.Add(d)
			return nil
		}
		return &waits
	}
	t.Run("bound spent", func(t *testing.T) {
		r, stand := newReadStandIn(t, false, func(*http.Request, int) (int, any) {
			return http.StatusInternalServerError, failedObservation
		})
		waits := withFakeClock(&r)
		_, retried, err := r.read("/v1/observations")
		if err == nil || !strings.Contains(retried, "failed 4 times in 70ms") || !strings.Contains(retried, "spent its bound of 4 attempts") || len(stand.seen()) != 4 || !slices.Equal(*waits, []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond}) {
			t.Fatalf("a read that always fails: %q, %v, waits=%v, %v", retried, err, *waits, stand.seen())
		}
		d := &fcDriver{killDriver: &killDriver{t: t}, runtime: r}
		if notes := d.readNotes("Other machines' launch history: unchanged."); !strings.Contains(notes, "runtime read retried after the last row: GET /v1/observations failed 4 times") {
			t.Fatalf("the notes do not show the spent read: %s", notes)
		}
	})
	t.Run("time spent", func(t *testing.T) {
		r, stand := newReadStandIn(t, false, func(*http.Request, int) (int, any) {
			return http.StatusServiceUnavailable, failedObservation
		})
		r.bound = readBound{attempts: 10, first: 300 * time.Millisecond, total: 500 * time.Millisecond}
		waits := withFakeClock(&r)
		if _, retried, err := r.read("/v1/observations"); err == nil || !strings.Contains(retried, "failed 2 times in 300ms") || len(stand.seen()) != 2 || !slices.Equal(*waits, []time.Duration{300 * time.Millisecond}) {
			t.Fatalf("a read ran past its total bound: %q %v waits=%v seen=%v", retried, err, *waits, stand.seen())
		}
	})
	t.Run("not a 5xx", func(t *testing.T) {
		r, stand := newReadStandIn(t, false, func(*http.Request, int) (int, any) {
			return http.StatusBadRequest, map[string]any{"code": "invalid-observation-machine"}
		})
		_, retried, err := r.read("/v1/observations?machine=zz")
		if err == nil || retried != "" || len(stand.seen()) != 1 || r.reads.take() != nil {
			t.Fatalf("a 400 was retried: %q, %v, %v", retried, err, stand.seen())
		}
	})
}

// A row reads the same observation of its machine from a runtime that observes one machine
// as from one that does not, and only a filtering runtime is asked for one machine.
func TestARowReadsTheSameObservationWithOrWithoutTheFilter(t *testing.T) {
	rows := []any{observationRow("bb", "other", "running"), observationRow("aa", "o6-test-kill-stop", "stopped"), observationRow("cc", "o6-test-kill-stop", "destroyed")}
	for _, filtered := range []bool{false, true} {
		r, stand := newReadStandIn(t, filtered, func(q *http.Request, _ int) (int, any) {
			machine := q.URL.Query().Get("machine")
			if machine == "" {
				return http.StatusOK, map[string]any{"machines": rows}
			}
			if !filtered {
				return http.StatusBadRequest, map[string]any{"code": "invalid-observation-machine"}
			}
			return http.StatusOK, map[string]any{"machines": []any{rows[1]}}
		})
		d := &fcDriver{killDriver: &killDriver{t: t}, runtime: r, machine: "o6-test-kill-stop", id: "aa"}
		now, ok := d.observed()
		if !ok || now.Machine.ID != "aa" || now.State != "stopped" {
			t.Fatalf("filtered %v: %+v, %v", filtered, now, ok)
		}
		want := "GET /v1/observations"
		if filtered {
			want += "?machine=aa"
		}
		if got := stand.seen(); got[len(got)-1] != want {
			t.Fatalf("filtered %v: the runtime saw %v", filtered, got)
		}
		// A retired machine of the same ID does not stand.
		gone := &fcDriver{killDriver: &killDriver{t: t}, runtime: r, machine: "o6-test-kill-stop", id: "cc"}
		if !filtered {
			if _, ok := gone.observed(); ok {
				t.Fatal("a destroyed machine was read as standing")
			}
		}
	}
}

// An unknown observation, such as a read's last answer while the runtime could not probe the
// machine, never passes a row that needed the machine in a known state.
func TestAnUnknownObservationNeverPassesARowThatNeededAKnownState(t *testing.T) {
	for _, s := range fcScenarios {
		for _, state := range []string{"unknown", "starting", "stopping", ""} {
			tr := fcTruth{state: state, desired: s.to, unit: "loaded/active/running"}
			if s.name == "start" {
				tr.attempts, tr.ours = []launchAttempt{{ID: "a"}}, 1
			}
			verdict := fcJudge(s, contract.Operation{State: contract.OperationStateSucceeded}, tr, "confirmed owner op_1")
			if verdict == "pass" {
				t.Fatalf("%s succeeded with the machine %q and passed", s.name, state)
			}
		}
	}
}
