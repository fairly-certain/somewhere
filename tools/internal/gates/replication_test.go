package gates_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

// pairFake is forge.yaml's fake instance holding one stopped machine, name.
func pairFake(name string) string {
	return fmt.Sprintf("instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n        - {name: %s}\n", name)
}

// enrolPair enrols each daemon of p on itself and on the other as an authority and a
// catalogue, so each replicates the other, and answers their IDs.
func enrolPair(t *testing.T, p *gates.Pair) (string, string) {
	t.Helper()
	idA, idB := daemonID(t, p.A), daemonID(t, p.B)
	intents := t.TempDir()
	for _, h := range []*gates.Harness{p.A, p.B} {
		if r := forge(h, intents, "daemon", "enroll", "--role", "authority", "--role", "catalogue"); r.err != nil {
			t.Fatalf("forge daemon enroll: %v\n%s%s", r.err, r.stdout, r.stderr)
		}
	}
	for _, side := range []struct {
		h    *gates.Harness
		node gates.FakeNode
	}{{p.A, p.Tailnet.Nodes[1]}, {p.B, p.Tailnet.Nodes[0]}} {
		r := forge(side.h, intents, "daemon", "enroll", "--peer", side.node.Name+":"+strconv.Itoa(side.node.Port), "--role", "authority", "--role", "catalogue")
		if r.err != nil {
			t.Fatalf("forge daemon enroll --peer %s: %v\n%s%s", side.node.Name, r.err, r.stdout, r.stderr)
		}
	}
	return idA, idB
}

// catalogue is h's machines View as a client reads it.
func catalogue(t *testing.T, h *gates.Harness) contract.View {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/machines", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("GET /v1/views/machines: %d %v %s", status, err, data)
	}
	var view contract.View
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatalf("the machines View does not decode: %v\n%s", err, data)
	}
	return view
}

// machineRow is the row of machine in view, nil when it holds none.
func machineRow(view contract.View, machine string) map[string]any {
	if view.Rows == nil {
		return nil
	}
	for _, row := range *view.Rows {
		if current, ok := row["current"].(map[string]any); ok && current["machine"] == machine {
			return row
		}
	}
	return nil
}

// sourceCoverage is view's coverage entry of source.
func sourceCoverage(view contract.View, source string) *contract.CoverageEntry {
	for _, entry := range view.Coverage {
		if entry.Source == source {
			return &entry
		}
	}
	return nil
}

// waitMachine waits up to limit for h's machines View to hold machine's row and satisfy ok.
func waitMachine(t *testing.T, h *gates.Harness, machine string, limit time.Duration, what string, ok func(row map[string]any, view contract.View) bool) map[string]any {
	t.Helper()
	var view contract.View
	var row map[string]any
	if !wait.ForEvery(limit, 100*time.Millisecond, func() bool {
		view = catalogue(t, h)
		row = machineRow(view, machine)
		return row != nil && ok(row, view)
	}) {
		logged, _ := os.ReadFile(h.Log)
		t.Fatalf("the machines View's row of %s was not %s within %s: %v\ncoverage: %+v\nthe log:\n%s", machine, what, limit, row, view.Coverage, logged)
	}
	return row
}

// M5's gate that both hosts are in one list, through Pair: each daemon replicates the
// other, so forge fleet on either lists both hosts' machines, each labelled with the
// daemon that owns it and when that daemon was last seen. A partition keeps the other
// daemon's last-known rows, told apart by reachable and the authority's own coverage
// entry while the rows' own freshness is unchanged, and a change made during it arrives
// once the partition ends.
func TestPairListsBothHostsMachinesWithOwnerAndLastSeenAndKeepsThemThroughAPartition(t *testing.T) {
	p := gates.StartPairWith(t, pairFake("int-9313"), pairFake("int-9299"))
	idA, idB := enrolPair(t, p)
	for _, side := range []struct {
		h                 *gates.Harness
		own, owner, other string
	}{{p.A, idA, idB, "fake/int-9299"}, {p.B, idB, idA, "fake/int-9313"}} {
		row := waitMachine(t, side.h, side.other, 15*time.Second, "replicated", func(row map[string]any, view contract.View) bool {
			authority := sourceCoverage(view, side.owner)
			return row["owner"] == side.owner && row["origin"] == side.owner && row["reachable"] == true &&
				row["last_seen"] != nil && row["owner_freshness"] == "current" && row["source"] == side.owner+"/fake" &&
				authority != nil && authority.Status == contract.CoverageEntryStatusChecked && sourceCoverage(view, side.owner+"/fake") != nil
		})
		t.Logf("%s's row of %s: owner %v, last seen %v", side.own, side.other, row["owner"], row["last_seen"])
		mine := ""
		for _, r := range *catalogue(t, side.h).Rows {
			if r["owner"] == side.own {
				mine, _ = r["source"].(string)
			}
		}
		if mine != "fake" {
			t.Fatalf("%s's own row is labelled as its own with its own source: %q", side.own, mine)
		}
	}
	for _, side := range []struct {
		h                   *gates.Harness
		other, host, absent string
	}{{p.A, "int-9299", "forge-b", "int-9313"}, {p.B, "int-9313", "forge-a", "int-9299"}} {
		listed := forge(side.h, t.TempDir(), "fleet")
		if listed.err != nil {
			t.Fatalf("forge fleet: %v\n%s", listed.err, listed.stderr)
		}
		var line string
		for _, l := range strings.Split(listed.stdout, "\n") {
			if strings.Contains(l, side.other) {
				line = l
			}
		}
		if !strings.Contains(listed.stdout, side.host+":") || !strings.Contains(line, side.host) || !strings.Contains(line, " ago") ||
			!strings.Contains(listed.stdout, "this daemon") {
			t.Fatalf("forge fleet does not list %s on %s with its owner and when it was last seen:\n%s", side.other, side.host, listed.stdout)
		}
		t.Logf("forge fleet:\n%s", listed.stdout)
	}

	// A partition: B's tailscaled no longer names the far end of A's connections, so B
	// refuses A's exchanges.
	p.APIB.SetFar(nil)
	waitMachine(t, p.A, "fake/int-9299", 30*time.Second, "kept and unreachable", func(row map[string]any, view contract.View) bool {
		authority := sourceCoverage(view, idB)
		return row["reachable"] == false && row["freshness"] == "current" && row["owner"] == idB &&
			authority != nil && authority.Status != contract.CoverageEntryStatusChecked
	})
	wakeB := forge(p.B, t.TempDir(), "fleet", "wake", "int-9299")
	if wakeB.err != nil {
		t.Fatalf("forge fleet wake on B: %v\n%s%s", wakeB.err, wakeB.stdout, wakeB.stderr)
	}
	if current, _ := machineRow(catalogue(t, p.A), "fake/int-9299")["current"].(map[string]any); current["observed"] != "stopped" {
		t.Fatalf("A's row changed during the partition: %v", current)
	}
	// The partition ends: the wake on B arrives at A.
	p.APIB.SetFar(&p.Tailnet.Nodes[0])
	waitMachine(t, p.A, "fake/int-9299", 40*time.Second, "running and reachable again", func(row map[string]any, view contract.View) bool {
		current, _ := row["current"].(map[string]any)
		authority := sourceCoverage(view, idB)
		return row["reachable"] == true && current["observed"] == "running" && authority != nil && authority.Status == contract.CoverageEntryStatusChecked
	})
}

// M5's expired cursor and paged snapshot, through Pair: B, a catalogue enrolled at A, reads
// a page of A's log; a cursor past A's log is answered 410 with SW_REPLICA_RESNAPSHOT;
// a snapshot is read a page at a time, every page at one position, and a page of a
// snapshot no longer held is 410 too; a claim of an ID A never enrolled is refused.
func TestPairAnswersAnExpiredCursorWithGoneAndAPagedSnapshot(t *testing.T) {
	p := gates.StartPairWith(t, pairFake("int-9313"), "")
	idA, idB := enrolPair(t, p)
	nodeA := p.Tailnet.Nodes[0]
	client := p.Tailnet.Client()

	status, body, err := p.Peer(client, nodeA, "/v1/peers/replicate?after=0&bytes=1", idB)
	if err != nil || status != http.StatusOK {
		t.Fatalf("a page: %d %v %s", status, err, body)
	}
	var page contract.ReplicationPage
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatal(err)
	}
	if page.Origin != idA || len(page.Frames) != 1 || page.Through == 0 || page.Through > page.Last {
		t.Fatalf("a one-byte page holds one frame of A's log: %s", body)
	}

	status, body, err = p.Peer(client, nodeA, "/v1/peers/replicate?after=99999999", idB)
	if err != nil || status != http.StatusGone || !strings.Contains(string(body), "SW_REPLICA_RESNAPSHOT") {
		t.Fatalf("an expired cursor: %d %v %s", status, err, body)
	}

	status, body, err = p.Peer(client, nodeA, "/v1/peers/snapshot?offset=0&bytes=1", idB)
	if err != nil || status != http.StatusOK {
		t.Fatalf("a snapshot's first page: %d %v %s", status, err, body)
	}
	var first contract.ReplicationSnapshot
	if err := json.Unmarshal(body, &first); err != nil {
		t.Fatal(err)
	}
	pages, parts, views := 1, 0, map[string]bool{}
	count := func(s contract.ReplicationSnapshot) {
		if s.Views != nil {
			parts += len(*s.Views)
			for _, v := range *s.Views {
				views[v.View] = true
			}
		}
		if s.Frames != nil {
			parts += len(*s.Frames)
		}
	}
	count(first)
	for next := first.Next; next != 0; {
		status, body, err = p.Peer(client, nodeA, fmt.Sprintf("/v1/peers/snapshot?seq=%d&offset=%d&bytes=1", first.Seq, next), idB)
		if err != nil || status != http.StatusOK {
			t.Fatalf("snapshot page %d: %d %v %s", pages, status, err, body)
		}
		var s contract.ReplicationSnapshot
		if err := json.Unmarshal(body, &s); err != nil {
			t.Fatal(err)
		}
		if s.Seq != first.Seq || s.Offset != next {
			t.Fatalf("a snapshot page names another position: %s", body)
		}
		count(s)
		pages++
		next = s.Next
	}
	if pages < 2 || parts != first.Total || !views["machines"] {
		t.Fatalf("the snapshot was %d pages of %d parts, of %d, with the Views %v", pages, parts, first.Total, views)
	}
	t.Logf("A's snapshot at %d: %d parts in %d one-byte pages", first.Seq, parts, pages)
	status, body, err = p.Peer(client, nodeA, fmt.Sprintf("/v1/peers/snapshot?seq=%d&offset=1&bytes=1", first.Seq), idB)
	if err != nil || status != http.StatusGone {
		t.Fatalf("a page of a snapshot no longer held: %d %v %s", status, err, body)
	}

	status, body, err = p.Peer(client, nodeA, "/v1/peers/replicate?after=0", "dmn_01M6G4SN3EDVQ0Q013B4DMDYMX")
	if err != nil || status != http.StatusConflict || !strings.Contains(string(body), "SW_PEER_UNKNOWN") {
		t.Fatalf("an unenrolled claim: %d %v %s", status, err, body)
	}
}

// M5's rebuild checked, through Pair: with A stopped, forged --rebuild-catalogue forgets
// B's replica only once B's hello answers, snapshots it again with the entries after,
// verifies that the cursor meets B's newest position with every catalogue View restored,
// and reports the recovery time; A then starts with B's rows shown from its store.
func TestRebuildCatalogueRebuildsEachAuthorityAndVerifiesIt(t *testing.T) {
	p := gates.StartPairWith(t, "", pairFake("int-9299"))
	_, idB := enrolPair(t, p)
	waitMachine(t, p.A, "fake/int-9299", 15*time.Second, "replicated", func(row map[string]any, _ contract.View) bool {
		return row["owner"] == idB
	})
	p.A.Kill()
	stdout, stderr, err := p.A.RunStopped("--rebuild-catalogue")
	if err != nil {
		t.Fatalf("forged --rebuild-catalogue: %v\n%s\n%s", err, stdout, stderr)
	}
	var report struct {
		Seconds     float64 `json:"seconds"`
		Authorities []struct {
			Origin   string            `json:"origin"`
			Seq      int64             `json:"seq"`
			Last     int64             `json:"last"`
			Folds    map[string]string `json:"folds"`
			Verified bool              `json:"verified"`
			Failure  string            `json:"failure"`
		} `json:"authorities"`
	}
	if err := json.Unmarshal(stdout, &report); err != nil {
		t.Fatalf("the rebuild's report: %v\n%s", err, stdout)
	}
	if len(report.Authorities) != 1 {
		t.Fatalf("the rebuild's report: %s", stdout)
	}
	v := report.Authorities[0]
	if v.Origin != idB || !v.Verified || v.Seq != v.Last || v.Folds["machines"] == "" || report.Seconds <= 0 {
		t.Fatalf("the rebuild did not verify B: %s", stdout)
	}
	t.Logf("the rebuild of %s took %.3f s and verified %d = %d", v.Origin, report.Seconds, v.Seq, v.Last)
	p.A.Restart()
	row := machineRow(catalogue(t, p.A), "fake/int-9299")
	if row == nil || row["owner"] != idB {
		t.Fatalf("A's restart does not show B's rows from its rebuilt replica: %v", row)
	}
}

// M5's build log followed from the other host, through Pair: forge logs on A reads and
// follows a machine B runs, relayed over B's /v1/peers/output as output frames, never as
// event frames, and the cursor frame names B as the owner.
func TestForgeLogsFollowsAMachineOnTheOtherHost(t *testing.T) {
	p := gates.StartPairWith(t, "", pairFake("int-9299"))
	_, idB := enrolPair(t, p)
	if r := forge(p.B, t.TempDir(), "fleet", "wake", "int-9299"); r.err != nil {
		t.Fatalf("forge fleet wake on B: %v\n%s%s", r.err, r.stdout, r.stderr)
	}
	appendLog(t, p.B, "fake/int-9299", "mis", "2026-11-07T09:00:00Z INFO mis started on B", "2026-11-07T09:00:01Z ERROR a failure on B")
	waitMachine(t, p.A, "fake/int-9299", 30*time.Second, "replicated and running", func(row map[string]any, _ contract.View) bool {
		current, _ := row["current"].(map[string]any)
		return row["owner"] == idB && current["observed"] == "running"
	})
	t.Setenv("HOME", t.TempDir())

	status, body, err := p.A.Do(http.MethodGet, "/v1/output/fake%2Fint-9299?components=mis", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("GET /v1/output on A: %d %v %s", status, err, body)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	var last contract.OutputFrame
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil || last.Kind != contract.OutputFrameKindCursor || last.Owner == nil || *last.Owner != idB {
		t.Fatalf("the relayed stream's cursor frame does not name B: %v\n%s", err, body)
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "event:") || strings.HasPrefix(l, "data:") {
			t.Fatalf("an event frame in the relayed output:\n%s", body)
		}
	}

	var out, errs bytes.Buffer
	root := cli.NewRootCommand(cli.Dependencies{Out: &out, ErrOut: &errs, DaemonSocket: p.A.Socket, ContextName: "default"})
	root.SetArgs([]string{"logs", "int-9299", "mis", "--filter", "error"})
	root.SetOut(&out)
	root.SetErr(&errs)
	if err := root.Execute(); err != nil {
		t.Fatalf("forge logs on A: %v\n%s", err, errs.String())
	}
	if !strings.Contains(out.String(), "a failure on B") || strings.Contains(out.String(), "mis started") {
		t.Fatalf("forge logs --filter error on A printed:\n%s", out.String())
	}

	followed := &syncBuffer{}
	var followErrs bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	follow := cli.NewRootCommand(cli.Dependencies{Out: followed, ErrOut: &followErrs, DaemonSocket: p.A.Socket, ContextName: "default"})
	follow.SetArgs([]string{"logs", "fake/int-9299", "mis", "--follow", "-o", "json"})
	follow.SetOut(followed)
	follow.SetErr(&followErrs)
	done := make(chan error, 1)
	go func() { done <- follow.ExecuteContext(ctx) }()
	waitFor := func(text string) {
		t.Helper()
		if !wait.For(15*time.Second, func() bool { return strings.Contains(followed.String(), text) }) {
			t.Fatalf("forge logs --follow on A never printed %q:\n%s\n%s", text, followed.String(), followErrs.String())
		}
	}
	waitFor("mis started on B")
	appended := time.Now()
	appendLog(t, p.B, "fake/int-9299", "mis", "2026-11-07T09:00:02Z INFO a later line on B")
	waitFor("a later line on B")
	t.Logf("forge logs --follow on A printed a line appended on B after %v", time.Since(appended))
	cancel()
	select {
	case _ = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("forge logs --follow did not end when cancelled")
	}
}
