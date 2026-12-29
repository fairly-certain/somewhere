package gates_test

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// The P7 measurements against the Rust forged (rust-r2.md, "The P7 path and the scorecard"):
// the socket rig over forged-harness, Intent acceptance, a committed entry reaching a
// connected client on the direct and the relayed path, the Views and a write beside a stuck
// provider instance, and the S8 burst with slow subscribers; and the catalogue rig (fleet
// in p7_fleet_test.go). Without -p7 or -p7quick they run at a smoke size and record nothing;
// make p7 and p7-quick run them at the plan's and CI's sizes against a release build
// of the harness. Each result line starts "P7 |"; a missed target fails the test at a
// recorded size, and a broken invariant fails it at any size.

var (
	p7      = flag.Bool("p7", false, "run the P7 measurements at the plan's sizes instead of the smoke size")
	p7Quick = flag.Bool("p7quick", false, "run the P7 measurements at the quick sizes CI uses, recording to the scorecard")
)

// p7Run is the scorecard run kind: full at the plan's sizes, quick at CI's, and none at the
// smoke size, which records nothing and fails no target.
func p7Run() string {
	switch {
	case *p7:
		return scorecard.RunFull
	case *p7Quick:
		return scorecard.RunQuick
	}
	return ""
}

// p7Pick is full, quick or smoke by the run kind.
func p7Pick(full, quick, smoke int) int {
	switch p7Run() {
	case scorecard.RunFull:
		return full
	case scorecard.RunQuick:
		return quick
	}
	return smoke
}

// p7Known is the known-failures list, read once (development-loop-plan.md, phase 7 item 5).
var p7Known = sync.OnceValues(func() (scorecard.KnownFailures, error) {
	path := scorecard.KnownFailuresBeside(filepath.Join("..", "..", "testdata", "scorecard", "thresholds.json"))
	return scorecard.LoadKnownFailures(path, scorecard.FindingsFor(path))
})

// The P7 rigs read the repository's known-failures list, which exists and holds; no daemon.
func TestP7ReadsTheKnownFailuresList(t *testing.T) {
	t.Parallel()
	path := scorecard.KnownFailuresBeside(filepath.Join("..", "..", "testdata", "scorecard", "thresholds.json"))
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if _, err := p7Known(); err != nil {
		t.Fatal(err)
	}
}

func TestLeaseHolderAndIntentsClock(t *testing.T) {
	t.Parallel()
	if id, held := leaseHolder([]byte(`{"error":{"reason":"SW_LEASE_HELD","message":"machine:fake/int-9313 is held by op_01ABC"}}`)); !held || id != "op_01ABC" {
		t.Fatalf("leaseHolder(held) = %q, %v", id, held)
	}
	if id, held := leaseHolder([]byte(`{"error":{"reason":"SW_EFFECT_FAILED","message":"failed"}}`)); held || id != "" {
		t.Fatalf("leaseHolder(other) = %q, %v", id, held)
	}
	fixed := time.Date(2026, 11, 15, 21, 0, 0, 0, time.UTC)
	if got := (&intents{now: func() time.Time { return fixed }}).clock(); !got.Equal(fixed) {
		t.Fatalf("intents.clock() = %v, want %v", got, fixed)
	}
}

// p7Report prints one measurement's line with its verdict against target, none when target
// is zero. At a recorded size it appends the p95 to the scorecard as metric and fails the
// test when the target is missed (quality-loop.md, Q4), unless the known-failures list holds
// the line: then it prints "P7 | known <finding>: ..." instead.
func p7Report(t *testing.T, metric, name string, samples []time.Duration, target time.Duration, detail string) {
	t.Helper()
	if len(samples) == 0 {
		t.Fatalf("P7 %s: no samples", name)
	}
	p95 := scorecard.Quantile(samples, 0.95)
	verdict := "no target"
	switch {
	case target > 0 && p95 < target:
		verdict = fmt.Sprintf("target p95 < %v: pass", target)
	case target > 0:
		verdict = fmt.Sprintf("target p95 < %v: FAIL", target)
	}
	run := p7Run()
	if run == "" {
		verdict += " (smoke size)"
	}
	t.Logf("P7 | %s | n=%d p50=%v p95=%v p99=%v max=%v | %s | %s", name, len(samples),
		scorecard.Quantile(samples, 0.5).Round(time.Microsecond), p95.Round(time.Microsecond),
		scorecard.Quantile(samples, 0.99).Round(time.Microsecond), slices.Max(samples).Round(time.Microsecond), verdict, detail)
	if run == "" {
		return
	}
	// gates.Start makes every daemon's home, and so its store, under the temporary directory,
	// which make p7 and p7-quick put on a disk (F173).
	line := scorecard.Latency(metric, run, samples)
	line.Stores = scorecard.FilesystemOf(os.TempDir())
	if err := scorecard.Record(line); err != nil {
		t.Errorf("scorecard: %v", err)
	}
	if target <= 0 || p95 < target {
		return
	}
	known, err := p7Known()
	if err != nil {
		t.Errorf("known failures: %v", err)
	}
	// The list's one rule, against the target with no noise band, as the check uses its limit.
	if e, worse := known.Worse(line.Key(), line.Value, scorecard.Lower); worse {
		name += fmt.Sprintf(", worse than the known failure %s, which holds at most %g ms,", e.Finding, *e.AtMost)
	}
	if e, ok, held := known.Judge(line.Key(), line.Value, float64(target.Microseconds())/1000, scorecard.Lower); ok && held {
		t.Logf("P7 | known %s: %s = %v against %v: %s", e.Finding, line.Key(), p95, target, e.Reason)
		return
	}
	t.Errorf("P7 target missed: %s p95 %v, target %v", name, p95, target)
}

// intents sends machine.start.v1 and machine.stop.v1 Intents to one daemon, each with its
// schema digest read once from the harness's registry.
type intents struct {
	h           *gates.Harness
	authority   string
	schemas     map[string]string
	now         func() time.Time
	client      *http.Client
	heldRetries int // Intents the daemon first answered SW_LEASE_HELD.
}

func newIntents(t *testing.T, h *gates.Harness, authority string) *intents {
	t.Helper()
	return &intents{
		h: h, authority: authority,
		schemas: map[string]string{"machine.start.v1": schemaIn(t, h, "machine.start.v1"), "machine.stop.v1": schemaIn(t, h, "machine.stop.v1")},
		client: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", h.Socket)
		}}},
	}
}

func (s *intents) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func leaseHolder(data []byte) (string, bool) {
	var resp struct {
		Error struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &resp) != nil || resp.Error.Reason != "SW_LEASE_HELD" {
		return "", false
	}
	_, after, ok := strings.Cut(resp.Error.Message, " is held by ")
	if !ok {
		return "", true
	}
	id, _, _ := strings.Cut(after, " ")
	return strings.TrimRight(id, ".,;:"), true
}

func (s *intents) waitOperationSettled(t *testing.T, op string, limit time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), max(limit, 0))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://forged/v1/operations/"+op+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Sw-API", "1")
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/operations/%s/events: %v", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("GET /v1/operations/%s/events: %d %s", op, resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	lines := bufio.NewScanner(resp.Body)
	lines.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for name := ""; lines.Scan(); {
		if line := lines.Text(); strings.HasPrefix(line, "event: ") {
			name = strings.TrimPrefix(line, "event: ")
		} else if line == "" && name != "" {
			if name == "settled" {
				return
			}
			name = ""
		}
	}
	t.Fatalf("no settled entry of %s within %v (%v)", op, limit, lines.Err())
}

// send submits capability on machine under key, timing the request to its answer, and
// answers the Operation and the time it took.
func (s *intents) send(t *testing.T, capability, key, machine string) (contract.Operation, time.Duration) {
	t.Helper()
	arguments := map[string]any{"machine": machine}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": capability,
		"schema": s.schemas[capability], "authority": s.authority, "arguments": arguments, "payload_digest": digest,
	}
	// A held lease is the daemon's own answer when the machine's previous transition has
	// not settled yet, and its hint is to retry the same key once it has. The rig does what
	// the hint says, and times the accepted call.
	deadline := s.clock().Add(30 * time.Second)
	var (
		status int
		data   []byte
		took   time.Duration
	)
	for {
		started := s.clock()
		status, data, err = s.h.Do(http.MethodPost, "/v1/intents", body)
		took = s.clock().Sub(started)
		if err == nil && status == http.StatusConflict {
			if holder, held := leaseHolder(data); held && s.clock().Before(deadline) {
				if holder == "" {
					t.Fatalf("%s %s answered SW_LEASE_HELD without naming the holder: %s", capability, key, data)
				}
				s.heldRetries++
				s.waitOperationSettled(t, holder, deadline.Sub(s.clock()))
				continue
			}
		}
		break
	}
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("%s %s answered %d %v: %s", capability, key, status, err, data)
	}
	var op contract.Operation
	if err := json.Unmarshal(data, &op); err != nil {
		t.Fatalf("not an Operation: %v\n%s", err, data)
	}
	return op, took
}

// transition alternates a start and a stop, starting with a start, since the fake's machines
// start stopped.
func transition(i int) string {
	if i%2 == 0 {
		return "machine.start.v1"
	}
	return "machine.stop.v1"
}

// follower reads an event stream on its own goroutine and tells waiters when an
// Operation's entry of a kind arrives, or that a resnapshot frame came first.
type follower struct {
	mu      sync.Mutex
	seen    map[string]time.Time
	resnaps int
	waiters map[string]chan struct{}
}

func follow(t *testing.T, h *gates.Harness, path string) *follower {
	t.Helper()
	stream := openEvents(t, h, path)
	f := &follower{seen: map[string]time.Time{}, waiters: map[string]chan struct{}{}}
	go func() {
		lines := bufio.NewScanner(stream.reader)
		lines.Buffer(make([]byte, 0, 64<<10), 4<<20)
		var name, data string
		for lines.Scan() {
			line := lines.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				name = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				data = strings.TrimPrefix(line, "data: ")
			case line == "" && name != "":
				at := time.Now()
				var entry struct {
					Operation string `json:"operation"`
				}
				_ = json.Unmarshal([]byte(data), &entry)
				f.mu.Lock()
				if name == "resnapshot" {
					f.resnaps++
				}
				key := entry.Operation + "/" + name
				if _, ok := f.seen[key]; !ok {
					f.seen[key] = at
				}
				if w, ok := f.waiters[key]; ok {
					close(w)
					delete(f.waiters, key)
				}
				f.mu.Unlock()
				name, data = "", ""
			}
		}
	}()
	return f
}

// wait answers when op's entry of kind arrived, within limit.
func (f *follower) wait(t *testing.T, op, kind string, limit time.Duration) time.Time {
	t.Helper()
	key := op + "/" + kind
	f.mu.Lock()
	if at, ok := f.seen[key]; ok {
		f.mu.Unlock()
		return at
	}
	w := make(chan struct{})
	f.waiters[key] = w
	f.mu.Unlock()
	select {
	case <-w:
	case <-time.After(limit):
		t.Fatalf("no %s entry of %s within %v", kind, op, limit)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[key]
}

// P7 (b) and (c), direct: a person's Intent over the socket is accepted, timed from the
// request to the 202; a client following /v1/events sees its accepted entry and its settled
// entry, each timed from the same request, so the settled time includes the fake effect.
func TestP7IntentAcceptanceAndTheDirectPathToAConnectedClient(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: fakeConfig})
	send := newIntents(t, h, daemonID(t, h))
	events := follow(t, h, "/v1/events")
	var accepted, visible, settled []time.Duration
	repeats := p7Pick(250, 50, 5)
	for i := range repeats {
		sent := time.Now()
		op, took := send.send(t, transition(i), fmt.Sprintf("p7-%d", i), "fake/int-9299")
		accepted = append(accepted, took)
		visible = append(visible, events.wait(t, op.ID, "accepted", 5*time.Second).Sub(sent))
		settled = append(settled, events.wait(t, op.ID, "settled", 5*time.Second).Sub(sent))
	}
	n := fmt.Sprintf("%d Intents one after another, alternating start and stop of one fake machine, concurrency 1, SQLite store, %d resnapshots",
		repeats, events.resnaps)
	p7Report(t, "p7.transport.intent_acceptance", "b: Intent acceptance over the socket", accepted, 250*time.Millisecond, n)
	p7Report(t, "p7.transport.accepted_visible", "c: accepted entry seen on /v1/events, from the request", visible, time.Second, n)
	p7Report(t, "p7.transport.settled_visible", "c: settled entry seen on /v1/events, from the request", settled, time.Second, n+"; includes the fake effect")
}

// P7 (c), relayed: through Pair, a client of A follows an Operation B owns, which A carried to
// B; the settled entry B commits reaches A's client through B's change notice, A's
// replication and A's stream of the Operation, timed from the request at A.
func TestP7TheRelayedPathToAConnectedClient(t *testing.T) {
	p, idA, _ := relayPair(t, gates.PairSide{}, gates.PairSide{})
	send := newIntents(t, p.A, idA)
	var relayed []time.Duration
	repeats := p7Pick(100, 20, 5)
	for i := range repeats {
		sent := time.Now()
		op, _ := send.send(t, transition(i), fmt.Sprintf("p7-relay-%d", i), "fake/int-9299")
		events := follow(t, p.A, "/v1/operations/"+op.ID+"/events")
		relayed = append(relayed, events.wait(t, op.ID, "settled", 10*time.Second).Sub(sent))
	}
	p7Report(t, "p7.transport.relayed_visible", "c: settled entry seen by A's client on the relayed path", relayed, time.Second,
		fmt.Sprintf("%d relayed Intents, two forged-harness daemons over TLS on loopback with a fake tailnet; the relay, B's notice, A's replication and A's stream of the Operation", repeats))
}

// stuckConfig is the fake instance with two machines beside a second fake instance, stuck,
// whose machines' starts the test holds.
func stuckConfig(stuck int) string {
	var b strings.Builder
	b.WriteString(fakeConfig)
	b.WriteString("  - id: stuck\n    kind: fake\n    configuration:\n      resources:\n")
	for i := range stuck {
		fmt.Fprintf(&b, "        - {name: int-s%03d}\n", i)
	}
	return b.String()
}

// P7 (f), a stuck provider: a second instance whose starts never return holds its own
// bulkhead; while it does, the machines, daemon and providers Views answer, and writes to
// the host's own instance settle on theirs, each timed from its request to its settled
// entry.
func TestP7AStuckProviderNeitherBlocksTheViewsNorHoldsTheOtherInstancesWrites(t *testing.T) {
	stuck := p7Pick(32, 8, 4)
	h := gates.Start(t, gates.Options{Config: stuckConfig(stuck)})
	send := newIntents(t, h, daemonID(t, h))
	events := follow(t, h, "/v1/events")
	for i := range stuck {
		status, data, err := h.ControlDo(http.MethodPost, "/faults", map[string]any{
			"instance": "stuck", "kind": "hang_before", "action": "start", "resource": fmt.Sprintf("int-s%03d", i)})
		if err != nil || status != http.StatusOK {
			t.Fatalf("the stuck instance's fault: %d %v %s", status, err, data)
		}
	}
	var held []string
	for i := range stuck {
		op, _ := send.send(t, "machine.start.v1", fmt.Sprintf("stuck-%d", i), fmt.Sprintf("stuck/int-s%03d", i))
		held = append(held, op.ID)
	}
	for _, id := range held {
		events.wait(t, id, "effect_begun", 5*time.Second)
	}

	var views []time.Duration
	repeats := p7Pick(500, 100, 10)
	for range repeats {
		for _, view := range []string{"machines", "daemon", "providers"} {
			path := "/v1/views/" + view
			if view == "daemon" {
				path = "/v1/daemon"
			}
			started := time.Now()
			if status, data, err := h.Do(http.MethodGet, path, nil); err != nil || status != http.StatusOK {
				t.Fatalf("%s View while a provider is stuck: %d %v %s", view, status, err, data)
			}
			views = append(views, time.Since(started))
		}
	}
	p7Report(t, "p7.transport.views_while_stuck", "f: Views while a provider is stuck", views, 100*time.Millisecond,
		fmt.Sprintf("machines, daemon and providers Views over the socket, %d starts held by the stuck instance", stuck))

	var local []time.Duration
	writes := p7Pick(100, 40, 6)
	for i := range writes {
		sent := time.Now()
		op, _ := send.send(t, transition(i), fmt.Sprintf("local-%d", i), "fake/int-9313")
		local = append(local, events.wait(t, op.ID, "settled", 5*time.Second).Sub(sent))
	}
	p7Report(t, "p7.transport.write_beside_hung_instance", "f: a write to the host's own instance while starts on another instance hang", local, 100*time.Millisecond,
		fmt.Sprintf("starts and stops of fake/int-9313, each from its request to its settled entry, while %d starts on the stuck instance hang past its bulkhead of 4", stuck))
	for _, id := range held {
		if status, op := operationAt(t, h, id); status != http.StatusOK || op.State == contract.OperationStateSucceeded {
			t.Fatalf("a held start on the stuck instance: %d %s", status, op.State)
		}
	}
}

// slowReader follows a stream reading one frame every pace, counting what it read; one with
// resume set reads one frame, then nothing until resume closes, then as fast as it can.
type slowReader struct {
	mu          sync.Mutex
	frames      int
	resnapshots int
	firstAt     int
	last        int64
}

func (s *slowReader) follow(t *testing.T, h *gates.Harness, path string, pace time.Duration, resume, done <-chan struct{}) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", h.Socket)
	}, ReadBufferSize: 4 << 10}}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://forged"+path, nil)
	if err != nil {
		t.Error(err)
		return
	}
	request.Header.Set("X-Sw-API", "1")
	response, err := client.Do(request)
	if err != nil {
		t.Error(err)
		return
	}
	defer func() { _ = response.Body.Close() }()
	go func() {
		<-done
		_ = response.Body.Close()
	}()
	lines := bufio.NewScanner(response.Body)
	lines.Buffer(make([]byte, 0, 64<<10), 4<<20)
	var id, name string
	for lines.Scan() {
		line := lines.Text()
		switch {
		case strings.HasPrefix(line, "id: "):
			id = strings.TrimPrefix(line, "id: ")
		case strings.HasPrefix(line, "event: "):
			name = strings.TrimPrefix(line, "event: ")
		case line == "" && name != "":
			cursor, _ := kernel.ParseCursor(id)
			s.mu.Lock()
			s.frames++
			if name == "resnapshot" {
				s.resnapshots++
				if s.firstAt == 0 {
					s.firstAt = s.frames
				}
			}
			s.last = cursor.Seq
			s.mu.Unlock()
			name = ""
			if resume != nil {
				select {
				case <-done:
					return
				case <-resume:
				}
				continue
			}
			if pace > 0 {
				select {
				case <-done:
					return
				case <-time.After(pace):
				}
			}
		}
	}
}

func (s *slowReader) read() (frames, resnapshots, firstAt int, last int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.frames, s.resnapshots, s.firstAt, s.last
}

// cursorOf is the cursor a View answers at path names.
func cursorOf(t *testing.T, h *gates.Harness, path string) kernel.Cursor {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, path, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("GET %s: %d %v %s", path, status, err, data)
	}
	var view struct {
		Cursor string `json:"cursor"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatal(err)
	}
	cursor, err := kernel.ParseCursor(view.Cursor)
	if err != nil {
		t.Fatalf("the View's cursor %q: %v", view.Cursor, err)
	}
	return cursor
}

// P7 (f), S8: under a burst of Intents, a subscriber that keeps up, one that reads 50 frames
// a second and one that has stalled, beside a machine's large raw log followed on its own
// channel and never read: the socket keeps answering, a subscriber keeping up is never told
// to resnapshot, and each slow one is told to rather than fed a stalled stream.
func TestP7ASlowSubscriberIsResnapshottedAndTheLargeLogStaysOnItsChannel(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: fakeConfig})
	send := newIntents(t, h, daemonID(t, h))
	origin := cursorOf(t, h, "/v1/views/machines")
	wide := strings.Repeat("x", 1024)
	log := make([]string, 256)
	for i := range log {
		log[i] = fmt.Sprintf("%04d %s", i, wide)
	}
	for range 8 {
		appendLog(t, h, "int-9299", "mis", log...)
	}
	openOutput(t, h, "/v1/output/fake%2Fint-9299?components=mis&follow=true")

	done := make(chan struct{})
	var readers sync.WaitGroup
	t.Cleanup(func() { close(done); readers.Wait() })
	fast, slow, stalled := &slowReader{}, &slowReader{}, &slowReader{}
	path := "/v1/events?after=" + url.QueryEscape(origin.String())
	resume := make(chan struct{})
	readers.Go(func() { fast.follow(t, h, path, 0, nil, done) })
	readers.Go(func() { slow.follow(t, h, path, 20*time.Millisecond, nil, done) })
	readers.Go(func() { stalled.follow(t, h, path, 0, resume, done) })

	burst := p7Pick(2000, 800, 60)
	var accepted, views []time.Duration
	var last contract.Operation
	loadStarted := time.Now()
	for i := range burst {
		op, took := send.send(t, transition(i), fmt.Sprintf("s8-%d", i), "fake/int-9313")
		accepted = append(accepted, took)
		last = op
		if i%10 == 0 {
			sent := time.Now()
			if status, data, err := h.Do(http.MethodGet, "/v1/views/machines", nil); err != nil || status != http.StatusOK {
				t.Fatalf("machines View: %d %v %s", status, err, data)
			}
			views = append(views, time.Since(sent))
		}
		if i%100 == 99 {
			appendLog(t, h, "int-9299", "mis", log...)
		}
	}
	submitted := time.Since(loadStarted)
	if send.heldRetries > 0 {
		t.Logf("P7 | f: %d Intents first answered SW_LEASE_HELD and were retried as the hint says", send.heldRetries)
	}
	state := settledWithin(t, h, last.ID, 5*time.Minute).State
	load := time.Since(loadStarted)
	end := cursorOf(t, h, "/v1/views/machines")
	// The daemon's own count of its step loop, from the daemon View's load row: its steps
	// since it started and their p95 over the newest 4,096, inside the daemon the rig measures.
	if row := (*h.Daemon().Rows)[0]; row["load"] != nil {
		steps, _ := json.Marshal(row["load"].(map[string]any)["steps"])
		t.Logf("P7 | f: S8 the step loop, from the daemon's load row (steps since the start, p95 over the newest 4,096) | %s", steps)
	}
	// The stalled subscriber reads again; each has a few seconds more to be told to resnapshot
	// or to catch up.
	close(resume)
	_ = wait.ForEvery(5*time.Second, 50*time.Millisecond, func() bool {
		_, _, _, w := fast.read()
		_, a, _, x := slow.read()
		_, b, _, y := stalled.read()
		return w >= end.Seq && (a > 0 || x >= end.Seq) && (b > 0 || y >= end.Seq)
	})
	detail := fmt.Sprintf("%d Intents submitted in %v and settled (the last %s) in %v, log seq %d..%d (%d entries), a subscriber keeping up, one at 50 frames/s, one stalled, a raw log of %d lines of 1 KiB followed and never read",
		burst, submitted.Round(time.Millisecond), state, load.Round(time.Millisecond), origin.Seq, end.Seq, end.Seq-origin.Seq, len(log)*(8+burst/100))
	p7Report(t, "p7.transport.s8_intent_acceptance", "f: Intent acceptance during the S8 load", accepted, 250*time.Millisecond, detail)
	p7Report(t, "p7.transport.s8_machines_view", "f: machines View during the S8 load", views, 100*time.Millisecond, detail)
	frames, resnapshots, firstAt, seq := fast.read()
	verdict := "pass: never told to resnapshot"
	if resnapshots > 0 || seq < end.Seq {
		verdict = fmt.Sprintf("FAIL: %d resnapshot instructions, the first at frame %d, last frame seq %d of %d", resnapshots, firstAt, seq, end.Seq)
	}
	t.Logf("P7 | f: S8 a subscriber keeping up through the load | %s | %d frames read, %.0f entries a second", verdict, frames, float64(end.Seq-origin.Seq)/load.Seconds())
	if p7Run() != "" && strings.HasPrefix(verdict, "FAIL") {
		t.Errorf("P7 S8: a subscriber keeping up was told to resnapshot or fell behind")
	}
	for _, s := range []struct {
		name   string
		reader *slowReader
	}{{"a subscriber reading 50 frames/s", slow}, {"a subscriber stalled through the load, then reading again", stalled}} {
		frames, resnapshots, firstAt, seq := s.reader.read()
		verdict := "pass: told to resnapshot"
		if resnapshots == 0 {
			verdict = "FAIL: no resnapshot instruction"
		}
		t.Logf("P7 | f: S8 %s | %s | %d frames read, first resnapshot at frame %d, last frame seq %d of %d, %d entries behind",
			s.name, verdict, frames, firstAt, seq, end.Seq, end.Seq-seq)
		// Only the full run fails here: at the smaller sizes every frame can fit in the
		// loopback socket's buffers, so a slow subscriber is never charged (findings.md, F27).
		if p7Run() == scorecard.RunFull && resnapshots == 0 {
			t.Errorf("P7 S8: %s was never told to resnapshot", s.name)
		}
	}
}

// openOutput opens path, the raw output channel, checks it answers newline-delimited JSON,
// and never reads its body, which the test closes at its end.
func openOutput(t *testing.T, h *gates.Harness, path string) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", h.Socket)
	}}}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://forged"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Sw-API", "1")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("the raw log: %d %s", response.StatusCode, response.Header.Get("Content-Type"))
	}
}
