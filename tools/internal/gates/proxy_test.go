package gates_test

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// Slice 7's proxy against the Rust forged, through Pair (rust-r2.md, commit 19): A, on the
// person's host, carries an Intent for a machine B owns to B under a proxy; B admits it as
// the person under its own policy, and A follows the Operation from its replica.

// approvalsWithout are a pair daemon's saved approvals without the person's machine.*
// one, so its shipped writes-ask rule asks before a wake.
var approvalsWithout = `- {principal: "*@*", action: "kernel.daemon.enroll.v1", resources: ["*"], scope: user}
- {principal: "*@*", action: "kernel.daemon.revoke.v1", resources: ["*"], scope: user}
`

// relayPair starts a pair, A owning fake/int-9313 and B fake/int-9299 and fake/int-9300,
// enrols each on the other as an authority and a catalogue, and waits until A's catalogue
// lists B's int-9299; it answers both daemons' IDs.
func relayPair(t *testing.T, a, b gates.PairSide) (*gates.Pair, string, string) {
	t.Helper()
	a.Config = pairFake("int-9313") + a.Config
	b.Config = "instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9299}\n        - {name: int-9300}\n" + b.Config
	p := gates.StartPairSides(t, a, b)
	idA, idB := enrolPair(t, p)
	waitMachine(t, p.A, "fake/int-9299", 20*time.Second, "replicated", func(row map[string]any, _ contract.View) bool {
		return row["owner"] == idB
	})
	return p, idA, idB
}

// within waits until ok holds, failing the test after limit, and answers how long it took.
func within(t *testing.T, limit time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	started := time.Now()
	wait.Until(t, limit, ok, "%s did not happen within %s", what, limit)
	return time.Since(started)
}

// operationAt is GET /v1/operations/id at h, decoded.
func operationAt(t *testing.T, h *gates.Harness, id string) (int, contract.Operation) {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/operations/"+id, nil)
	if err != nil {
		t.Fatal(err)
	}
	var op contract.Operation
	if status == http.StatusOK {
		if err := json.Unmarshal(data, &op); err != nil {
			t.Fatalf("GET /v1/operations/%s does not decode: %v\n%s", id, err, data)
		}
	}
	return status, op
}

// relayed submits a wake of machine at A, as the CLI sends it to its own daemon, and checks
// it was carried to B and answered as B's Operation.
func relayed(t *testing.T, p *gates.Pair, idA, idB, key, machine string) contract.Operation {
	t.Helper()
	status, data := wake(t, p.A, idA, key, machine)
	var op contract.Operation
	if err := json.Unmarshal(data, &op); err != nil || status != http.StatusAccepted || op.Authority.Daemon != idB {
		t.Fatalf("the wake at A was not carried to B: %d %v %s", status, err, data)
	}
	return op
}

// A relay's answer triggers A's replication of B at once: the wake A carried to B is in A's
// replica within the relay's own exchange, so its journal streams from A within two
// seconds, where the next exchange on the schedule is up to twenty seconds away.
func TestARelaysResultTriggersTheOwnersReplication(t *testing.T) {
	p, idA, idB := relayPair(t, gates.PairSide{}, gates.PairSide{})
	op := relayed(t, p, idA, idB, "wake-relayed", "fake/int-9299")
	started := time.Now()
	stream := openEvents(t, p.A, "/v1/operations/"+op.ID+"/events")
	first := stream.next(t, 2*time.Second)
	if first.name != "accepted" || !strings.HasPrefix(first.id, idB+":") {
		t.Fatalf("the first frame of the carried wake at A: %+v", first)
	}
	t.Logf("the carried wake's accepted entry streamed from A's replica %s after the relay", time.Since(started))
	var settledAt contract.Operation
	within(t, 10*time.Second, "the carried wake settling at A", func() bool {
		var status int
		status, settledAt = operationAt(t, p.A, op.ID)
		return status == http.StatusOK && settledAt.State == contract.OperationStateSucceeded
	})
	if settledAt.Authority.Daemon != idB {
		t.Fatalf("A serves the wake with authority %s, not B", settledAt.Authority.Daemon)
	}
	// B decided it as the person, under a proxy that came through A.
	_, atB := operationAt(t, p.B, op.ID)
	data, _ := json.Marshal(atB)
	if !strings.Contains(string(data), `"kind":"proxy"`) || !strings.Contains(string(data), `"via":"`+idA+`"`) {
		t.Fatalf("B did not admit the wake under A's proxy: %s", data)
	}
}

// The later entries of an Operation A carried to B reach A at once, with no relay to trigger
// them: B notices that the Operation's journal grew and tells A on its peer route, and A
// reads B then. The ask B raised for the person is in A's decisions queue within two
// seconds, the answer the person gives at A is carried to B, and the settlement is at A
// within two seconds of the answer.
func TestARelayedOperationsLaterEntriesReachTheRelayingDaemonAtOnce(t *testing.T) {
	p, idA, idB := relayPair(t, gates.PairSide{}, gates.PairSide{Approvals: &approvalsWithout})
	intents := t.TempDir()
	woke := forge(p.A, intents, "fleet", "wake", "int-9299", "--key", "wake-asked", "--no-wait")
	if woke.err != nil || !strings.Contains(woke.stdout+woke.stderr, idB+" owns it and decided it") {
		t.Fatalf("forge fleet wake on A: %v\n%s%s", woke.err, woke.stdout, woke.stderr)
	}
	var row map[string]any
	took := within(t, 2*time.Second, "B's ask in A's decisions queue", func() bool {
		for _, r := range decisionRows(t, p.A) {
			if r["authority"] == idB && r["action"] == "machine.start.v1" {
				row = r
				return true
			}
		}
		return false
	})
	t.Logf("B's ask reached A's decisions queue %s after the wake: %v", took, row["summary"])
	id, _ := row["operation"].(string)
	if row["answer_key"] != "attempt-1" || !strings.Contains(row["save_pattern"].(string), "login:person@example.com") {
		t.Fatalf("A's row of B's ask: %v", row)
	}
	answered := time.Now()
	if r := forge(p.A, intents, "operation", "answer", id, "--once"); r.err != nil {
		t.Fatalf("forge operation answer on A: %v\n%s%s", r.err, r.stdout, r.stderr)
	}
	within(t, 2*time.Second, "the settlement at A after the answer", func() bool {
		status, op := operationAt(t, p.A, id)
		return status == http.StatusOK && op.State == contract.OperationStateSucceeded
	})
	t.Logf("the wake settled at A %s after the answer it carried to B", time.Since(answered))
	for _, r := range decisionRows(t, p.A) {
		if r["operation"] == id {
			t.Fatalf("the answered ask is still in A's queue: %v", r)
		}
	}
	_, atB := operationAt(t, p.B, id)
	if atB.State != contract.OperationStateSucceeded {
		t.Fatalf("at B the wake is %s", atB.State)
	}

	// Entries no relay of A's precedes: a second carried wake waits on B's ask, which the
	// person answers at B itself. Only B's notice brings the settlement to A before A's
	// next exchange on the schedule, fifteen seconds or more away.
	again := relayed(t, p, idA, idB, "wake-asked-again", "fake/int-9299")
	within(t, 2*time.Second, "the second ask in A's decisions queue", func() bool {
		for _, r := range decisionRows(t, p.A) {
			if r["operation"] == again.ID {
				return true
			}
		}
		return false
	})
	answered = time.Now()
	if r := forge(p.B, t.TempDir(), "operation", "answer", again.ID, "--once"); r.err != nil {
		t.Fatalf("forge operation answer on B: %v\n%s%s", r.err, r.stdout, r.stderr)
	}
	within(t, 2*time.Second, "B's settlement at A through its notice", func() bool {
		status, op := operationAt(t, p.A, again.ID)
		return status == http.StatusOK && op.State == contract.OperationStateSucceeded
	})
	t.Logf("B's notice brought the settlement of an answer given at B to A %s after it", time.Since(answered))
	for _, r := range decisionRows(t, p.A) {
		if r["operation"] == again.ID {
			t.Fatalf("the ask answered at B is still in A's queue: %v", r)
		}
	}
}

// ownTicket is a ceiling covering machine.* on machine alone.
func ownTicket(machine string) string {
	return "layer: ceiling\nversion: 1\nstatements:\n  - {id: own-ticket, when: {action: \"machine.*\", resources: [\"" + machine + "\"]}, effect: allow}\n"
}

// granted grants run the own-ticket ceiling at h and answers the delegation it acts under:
// the Decision that granted it and its expiry.
func granted(t *testing.T, h *gates.Harness, run string) (string, string) {
	t.Helper()
	r := forge(h, t.TempDir(), "agent", "grant", "--ceiling", "own-ticket", "--expires", "1h", "--run", run)
	var grant struct {
		Delegation struct {
			GrantedBy string `json:"granted_by"`
			Expires   string `json:"expires"`
		} `json:"delegation"`
	}
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &grant) != nil || grant.Delegation.GrantedBy == "" {
		t.Fatalf("forge agent grant %s: %v\n%s\n%s", run, r.err, r.stdout, r.stderr)
	}
	return grant.Delegation.GrantedBy, grant.Delegation.Expires
}

// runWake submits a wake of machine at A as the agent run under its delegation, which
// expires at expires.
func runWake(t *testing.T, h *gates.Harness, authority, run, grantedBy, expires, key, machine string) (int, []byte) {
	t.Helper()
	arguments := map[string]any{"machine": machine}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": "machine.start.v1",
		"schema": schemaIn(t, h, "machine.start.v1"), "authority": authority, "principal": run,
		"arguments": arguments, "payload_digest": digest,
		"delegation": map[string]any{
			"for": os.Getenv("USER") + "@" + hostShort(t), "ceiling": "own-ticket",
			"expires": expires, "granted_by": grantedBy,
		},
	}
	status, data, err := h.Do(http.MethodPost, "/v1/intents", body)
	if err != nil {
		t.Fatal(err)
	}
	return status, data
}

// A run's Intent is carried to the owner only under a grant in force at the relaying
// daemon, narrowed to that grant's ceiling there: a run with no grant is refused with a
// typed reason, and so is an Intent the run's ceiling at A does not cover even where B's
// ceiling of the same name would, with nothing sent to B; one within it is carried, and B
// records the grant's person as the proxy's.
func TestARunsIntentIsCarriedOnlyUnderAGrantNarrowedToItsCeiling(t *testing.T) {
	approvals := approvalsWithout + `- {principal: "*@*", action: "machine.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "kernel.delegation.grant.*", resources: ["*"], scope: user}
- {principal: "agent:claude/*", action: "machine.*", resources: ["*"], scope: user}
`
	p, idA, idB := relayPair(t,
		gates.PairSide{Approvals: &approvals, Files: map[string]string{".config/somewhere/ceilings/own-ticket.yaml": ownTicket("fake/int-9299")}},
		gates.PairSide{Approvals: &approvals, Files: map[string]string{".config/somewhere/ceilings/own-ticket.yaml": ownTicket("fake/*")}},
	)
	const run = "agent:claude/run77"
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	status, data := runWake(t, p.A, idA, run, "dec_01M6P17C88ZSDZED5SGBPVX9AW", later, "run77-nogrant", "fake/int-9299")
	if status == http.StatusAccepted || !strings.Contains(string(data), "SW_PROXY_RUN_GRANT") {
		t.Fatalf("a run with no grant: %d %s", status, data)
	}
	grantedBy, expires := granted(t, p.A, run)
	status, data = runWake(t, p.A, idA, run, grantedBy, expires, "run77-outside", "fake/int-9300")
	if status == http.StatusAccepted || !strings.Contains(string(data), "SW_PROXY_RUN_CEILING") || !strings.Contains(string(data), "own-ticket") {
		t.Fatalf("an Intent outside the grant's ceiling at A: %d %s", status, data)
	}
	if status, _, err := p.B.Do(http.MethodGet, "/v1/intents/run77-outside", nil); err != nil || status == http.StatusOK {
		t.Fatalf("B holds the refused run's Intent: %d %v", status, err)
	}
	status, data = runWake(t, p.A, idA, run, grantedBy, expires, "run77-within", "fake/int-9299")
	var op contract.Operation
	if err := json.Unmarshal(data, &op); err != nil || status != http.StatusAccepted || op.Authority.Daemon != idB {
		t.Fatalf("the run's wake within its grant: %d %v %s", status, err, data)
	}
	_, atB := operationAt(t, p.B, op.ID)
	if atB.Intent.Principal == nil || *atB.Intent.Principal != run {
		t.Fatalf("B admitted the run's wake as %v", atB.Intent.Principal)
	}
	text, _ := json.Marshal(atB)
	for _, want := range []string{`"kind":"proxy"`, `"ceiling":"own-ticket"`, `"via":"` + idA + `"`} {
		if !strings.Contains(string(text), want) {
			t.Fatalf("B's record of the run's wake lacks %s: %s", want, text)
		}
	}
}

// hostShort is this host's short name, as the socket principal user@host names it.
func hostShort(t *testing.T) string {
	t.Helper()
	name, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	short, _, _ := strings.Cut(name, ".")
	return strings.ToLower(short)
}
