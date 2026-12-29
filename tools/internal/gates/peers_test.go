package gates_test

import (
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// peerRow is a peers View row as forge daemon peers reads it.
type peerRow struct {
	Daemon      string   `json:"daemon"`
	Epoch       int64    `json:"epoch"`
	Node        string   `json:"node"`
	Roles       []string `json:"roles"`
	Address     string   `json:"address"`
	Self        bool     `json:"self"`
	RevokedAt   string   `json:"revoked_at"`
	Quarantined *struct {
		Claimed   string `json:"Claimed"`
		HeldBy    string `json:"HeldBy"`
		Presented string `json:"Presented"`
	} `json:"quarantined"`
}

// peersOf is the peers View of h, through forge daemon peers -o json.
func peersOf(t *testing.T, h *gates.Harness) []peerRow {
	t.Helper()
	r := forge(h, t.TempDir(), "daemon", "peers", "-o", "json")
	if r.err != nil {
		t.Fatalf("forge daemon peers: %v\n%s", r.err, r.stderr)
	}
	var view struct {
		Rows []peerRow `json:"rows"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &view); err != nil {
		t.Fatalf("forge daemon peers -o json: %v\n%s", err, r.stdout)
	}
	return view.Rows
}

// daemonRows is the daemon View of h: its own row and one per enrolled peer.
func daemonRows(t *testing.T, h *gates.Harness) map[string]map[string]any {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/daemon", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("GET /v1/views/daemon: %d %v %s", status, err, data)
	}
	var view contract.View
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatal(err)
	}
	rows := map[string]map[string]any{}
	if view.Rows == nil {
		return rows
	}
	for _, row := range *view.Rows {
		key, _ := row["key"].(string)
		rows[key] = row
	}
	return rows
}

// waitRow waits up to limit for h's daemon View row of daemon to satisfy ok.
func waitRow(t *testing.T, h *gates.Harness, daemon string, limit time.Duration, what string, ok func(map[string]any) bool) map[string]any {
	t.Helper()
	var row map[string]any
	if !wait.ForEvery(limit, 100*time.Millisecond, func() bool {
		row = daemonRows(t, h)[daemon]
		return row != nil && ok(row)
	}) {
		logged, _ := os.ReadFile(h.Log)
		t.Fatalf("the daemon View's row of %s was not %s within %s: %v\nthe View: %v\nthe log:\n%s", daemon, what, limit, row, daemonRows(t, h), logged)
	}
	return row
}

// M5's enrolment gate through Pair: two Rust daemons on a fake tailnet enrol themselves and
// each other through forge daemon enroll, each binding the other's ID and epoch to the node
// its own fake tailscaled says answered; each sees the other answer and its heartbeat
// current; a claim of B's ID from another node is refused with 409
// SW_IDENTITY_DUPLICATE and quarantined beside B's untouched row; and a revocation is
// recorded, refuses B's sessions and leaves A unreachable from B.
func TestPairEnrolsRefusesADuplicateIdentityAndRevokes(t *testing.T) {
	p := gates.StartPair(t)
	nodeA, nodeB := p.Tailnet.Nodes[0], p.Tailnet.Nodes[1]
	idA := daemonID(t, p.A)
	idB := daemonID(t, p.B)
	intents := t.TempDir()

	for _, h := range []*gates.Harness{p.A, p.B} {
		r := forge(h, intents, "daemon", "enroll", "--role", "authority", "--role", "catalogue")
		if r.err != nil || !strings.HasPrefix(r.stdout, "Enrolled ") {
			t.Fatalf("forge daemon enroll: %v\n%s%s", r.err, r.stdout, r.stderr)
		}
	}
	// A names B bare, completed with A's own MagicDNS suffix; B names A in full.
	enrolB := forge(p.A, intents, "daemon", "enroll", "--peer", "forge-b:"+strconv.Itoa(nodeB.Port), "--role", "authority", "--role", "catalogue")
	if enrolB.err != nil || !strings.Contains(enrolB.stdout, "Enrolled "+idB+": epoch 1, tailscale:"+nodeB.ID) {
		t.Fatalf("A enrols B: %v\n%s%s", enrolB.err, enrolB.stdout, enrolB.stderr)
	}
	enrolA := forge(p.B, intents, "daemon", "enroll", "--peer", nodeA.Name+":"+strconv.Itoa(nodeA.Port), "--role", "authority", "--role", "catalogue")
	if enrolA.err != nil || !strings.Contains(enrolA.stdout, "tailscale:"+nodeA.ID) {
		t.Fatalf("B enrols A: %v\n%s%s", enrolA.err, enrolA.stdout, enrolA.stderr)
	}
	listed := forge(p.A, intents, "daemon", "peers")
	if listed.err != nil || !strings.Contains(listed.stdout, "This daemon: "+idA+", enrolled") || !strings.Contains(listed.stdout, idB) {
		t.Fatalf("forge daemon peers on A: %v\n%s", listed.err, listed.stdout)
	}
	rows := peersOf(t, p.A)
	if len(rows) != 2 {
		t.Fatalf("A's peers View holds %d rows, want itself and B: %+v", len(rows), rows)
	}
	for _, row := range rows {
		switch row.Daemon {
		case idA:
			if !row.Self || row.Node != nodeA.ID {
				t.Fatalf("A's own row: %+v", row)
			}
		case idB:
			if row.Self || row.Node != nodeB.ID || row.Epoch != 1 || row.Address != nodeB.Name || len(row.Roles) != 2 {
				t.Fatalf("B's row on A: %+v", row)
			}
		default:
			t.Fatalf("an unexpected row: %+v", row)
		}
	}

	// Heartbeats: each greets the other at once on enrolment, then on the schedule.
	for _, side := range []struct {
		h    *gates.Harness
		peer string
	}{{p.A, idB}, {p.B, idA}} {
		waitRow(t, side.h, side.peer, 10*time.Second, "answering with a current heartbeat", func(row map[string]any) bool {
			return row["reachable"] == true && row["daemon_health"] == "ok" && row["owner_freshness"] == "current" && row["last_seen"] != nil
		})
	}
	own := daemonRows(t, p.A)[idA]
	if own["daemon_health"] != "ok" || own["owner"] != idA || own["last_seen"] == nil {
		t.Fatalf("A's own daemon View row: %v", own)
	}

	// A claim of B's ID from a node that is not B's.
	client := p.Tailnet.Client()
	stranger := gates.FakeNode{ID: "nStranger1CNTRL", Name: "forge-c." + "fake.ts.net", Login: "person@example.com"}
	p.APIA.SetFar(&stranger)
	status, body, err := p.Hello(client, nodeA, idB)
	if err != nil || status != http.StatusConflict {
		t.Fatalf("a duplicate claim's hello: %d %v %s", status, err, body)
	}
	var refused contract.ErrorResponse
	if err := json.Unmarshal(body, &refused); err != nil {
		t.Fatal(err)
	}
	if refused.Error.Code != contract.ErrorCodeDuplicateIdentity || refused.Error.Reason == nil || *refused.Error.Reason != "SW_IDENTITY_DUPLICATE" ||
		refused.Error.Identity == nil || refused.Error.Identity.Claimed != idB || refused.Error.Identity.Presented != "tailscale:nStranger1CNTRL" ||
		refused.Error.Identity.HeldBy != "tailscale:"+nodeB.ID {
		t.Fatalf("the duplicate claim's refusal: %s", body)
	}
	p.APIA.SetFar(&nodeB)
	if !wait.ForEvery(10*time.Second, 100*time.Millisecond, func() bool {
		var quarantined, held int
		for _, row := range peersOf(t, p.A) {
			if row.Daemon == idB && row.Quarantined != nil && row.Node == stranger.ID && len(row.Roles) == 0 {
				quarantined++
			}
			if row.Daemon == idB && row.Quarantined == nil && row.Node == nodeB.ID && row.RevokedAt == "" {
				held++
			}
		}
		return quarantined == 1 && held == 1
	}) {
		t.Fatalf("A's peers View did not hold the quarantined claim beside B's row: %+v", peersOf(t, p.A))
	}
	// B itself still answers and is still current on A.
	waitRow(t, p.A, idB, 10*time.Second, "answering", func(row map[string]any) bool { return row["reachable"] == true })

	// Revocation.
	revoked := forge(p.A, intents, "daemon", "revoke", idB)
	if revoked.err != nil || !strings.HasPrefix(revoked.stdout, "Revoked "+idB) {
		t.Fatalf("forge daemon revoke: %v\n%s%s", revoked.err, revoked.stdout, revoked.stderr)
	}
	again := forge(p.A, intents, "daemon", "revoke", idB)
	if again.err == nil || !strings.Contains(again.stderr+again.err.Error(), "SW_REVOKE_DONE") {
		t.Fatalf("a second revocation: %v\n%s%s", again.err, again.stdout, again.stderr)
	}
	for _, row := range peersOf(t, p.A) {
		if row.Daemon == idB && row.Quarantined == nil && (row.RevokedAt == "" || row.Node != nodeB.ID) {
			t.Fatalf("B's row after its revocation: %+v", row)
		}
	}
	waitRow(t, p.A, idB, 5*time.Second, "revoked", func(row map[string]any) bool { return row["revoked"] == true })
	status, body, err = p.Hello(client, nodeA, idB)
	if err != nil || status != http.StatusConflict || !strings.Contains(string(body), "SW_PEER_REVOKED") {
		t.Fatalf("a revoked peer's hello: %d %v %s", status, err, body)
	}
	// B's greetings of A are refused now, so A stops answering B.
	waitRow(t, p.B, idA, 30*time.Second, "unreachable", func(row map[string]any) bool { return row["reachable"] == false })
}
