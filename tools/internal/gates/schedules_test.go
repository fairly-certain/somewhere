package gates_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// The recurring Operations of R2 commit 11 against the Rust forged: the S11 notification
// gate over the harness's fake GitLab source and the person's own cancel that does not
// alert. forged's harness rows prove the idle sweep under a manual clock.

// notification is what these tests read of a notifications View row.
type notification struct {
	Rule      string         `json:"rule"`
	Subject   string         `json:"subject"`
	Previous  map[string]any `json:"previous"`
	Current   map[string]any `json:"current"`
	Alert     bool           `json:"alert"`
	AlertedAt string         `json:"alerted_at"`
	Reason    string         `json:"reason"`
	Refetch   *struct {
		View string `json:"view"`
	} `json:"refetch"`
}

// notifications reads the notifications View, as a following client does.
func notifications(t *testing.T, h *gates.Harness) []notification {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/notifications", nil)
	var view struct {
		Rows []notification `json:"rows"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &view) != nil {
		t.Fatalf("GET /v1/views/notifications: %d %v %s", status, err, data)
	}
	return view.Rows
}

// eventually waits up to 10 s for the daemon to make cond true, as these tests' reads of
// another process's state do, and fails with what when it does not.
func eventually(t *testing.T, cond func() bool, what string, args ...any) {
	t.Helper()
	wait.Until(t, 10*time.Second, cond, what, args...)
}

// pipelineRows is the rows of the pipeline rule's subjects: the daemon's own readiness
// checklist folds rows of its own into the same View.
func pipelineRows(rows []notification) []notification {
	var out []notification
	for _, row := range rows {
		if strings.HasPrefix(row.Subject, "gitlab:") {
			out = append(out, row)
		}
	}
	return out
}

// told is every alert a client was shown, by subject and alert time.
func told(rows []notification) []string {
	var out []string
	for _, row := range rows {
		if row.Alert {
			out = append(out, row.Subject+"@"+row.AlertedAt)
		}
	}
	return out
}

func pipelines(t *testing.T, h *gates.Harness, rows ...map[string]any) {
	t.Helper()
	if status, data, err := h.ControlDo(http.MethodPost, "/pipelines", map[string]any{"pipelines": rows}); err != nil || status != http.StatusOK {
		t.Fatalf("set the pipelines: %d %v %s", status, err, data)
	}
}

func pipeline(id int, ref, status string) map[string]any {
	return map[string]any{"provider": "gitlab", "project": "development/frontend/frontend", "pipeline": id, "ref": ref, "status": status}
}

// advance moves the harness's manual clock.
func advance(t *testing.T, h *gates.Harness, seconds int) {
	t.Helper()
	if status, data, err := h.ControlDo(http.MethodPost, "/clock/advance", map[string]any{"seconds": seconds}); err != nil || status != http.StatusOK {
		t.Fatalf("advance the clock: %d %v %s", status, err, data)
	}
}

// reads polls the recurring Operation until it has read runs times and waits for its next
// read, and answers it.
func reads(t *testing.T, h *gates.Harness, id string, runs int64) contract.Operation {
	t.Helper()
	var op contract.Operation
	if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		op = operationByID(t, h, id)
		return op.Retained != nil && op.Retained.Runs >= runs && op.State == contract.OperationStateWaiting
	}) {
		t.Fatalf("%s never read %d times: %+v", id, runs, op.Retained)
	}
	return op
}

// trigger delivers kernel.operation.trigger.v1 under key, as a webhook receiver does, and
// answers the HTTP status.
func trigger(t *testing.T, h *gates.Harness, id, key string) int {
	t.Helper()
	arguments := map[string]any{}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	schema, _ := kernel.KernelSchema(kernel.CapabilityTrigger)
	status, data, err := h.Do(http.MethodPost, "/v1/operations/"+id+"/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "capability": kernel.CapabilityTrigger, "key": key,
		"arguments": arguments, "authority": daemonID(t, h), "payload_digest": digest, "schema": schema,
	})
	if err != nil || status >= 300 {
		t.Fatalf("trigger %s: %d %v %s", key, status, err, data)
	}
	return status
}

// S11 against the Rust forged, as the Go core test of this name runs it in process: one
// recurring Operation reads the person's pipelines; its first fold never alerts, the
// finished pipeline alerts once and two clients reading the View see the same alert, a
// forged trigger reads early and finds no change, and a restart's fold alerts nothing again.
func TestS11AFinishedPipelineNotifiesOncePerSubjectAcrossClientsAndRestarts(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: "fleet:\n  local_name: gate\n", ManualClock: "2026-11-07T09:00:00Z"})
	pipelines(t, h, pipeline(418223, "INT-9313", "running"))
	id := submit(t, h, "pipelines-example", "pipelines.observe.v1", map[string]any{"account": "gitlab/gitlab.test"})
	op := reads(t, h, id, 1)
	if op.Schedule == nil || op.Schedule.Budget != "source:gitlab/gitlab.test" || op.Schedule.IntervalSeconds != 60 {
		t.Fatalf("the schedule %+v", op.Schedule)
	}
	first := pipelineRows(notifications(t, h))
	if len(first) != 1 || first[0].Alert || first[0].Reason != "first fold" || first[0].Previous != nil ||
		first[0].Subject != "gitlab:development/frontend/frontend:pipeline:418223" {
		t.Fatalf("the first fold: %+v", first)
	}

	// The pipeline finishes between two reads: the next read alerts once, the same for
	// every client.
	pipelines(t, h, pipeline(418223, "INT-9313", "success"), pipeline(418240, "INT-9327", "running"))
	advance(t, h, 70)
	op = reads(t, h, id, 2)
	mac, cli := pipelineRows(notifications(t, h)), pipelineRows(notifications(t, h))
	once := told(mac)
	if len(once) != 1 || !strings.HasPrefix(once[0], "gitlab:development/frontend/frontend:pipeline:418223@") ||
		strings.Join(told(cli), ",") != strings.Join(once, ",") {
		t.Fatalf("the clients were told %v and %v", once, told(cli))
	}
	for _, row := range mac {
		if row.Alert && (row.Previous["status"] != "running" || row.Current["status"] != "success" || row.Refetch == nil || row.Refetch.View != "operation") {
			t.Fatalf("the alert %+v", row)
		}
	}
	if op.Retained.Changes != 1 {
		t.Fatalf("retained %+v", op.Retained)
	}

	// A forged trigger schedules an early read, which finds no change; the same key again
	// records nothing.
	if status := trigger(t, h, id, "webhook-forged"); status != http.StatusAccepted {
		t.Fatalf("the trigger answered %d", status)
	}
	op = reads(t, h, id, 3)
	if op.Retained.Changes != 1 {
		t.Fatalf("the early read changed %+v", op.Retained)
	}
	trigger(t, h, id, "webhook-forged")
	if again := reads(t, h, id, 3); again.Retained.Runs != 3 {
		t.Fatalf("a repeated trigger key read again: %+v", again.Retained)
	}
	if got := told(pipelineRows(notifications(t, h))); strings.Join(got, ",") != strings.Join(once, ",") {
		t.Fatalf("the early read told %v", got)
	}

	// A restart folds the log again: nothing alerts again, before or after its first read.
	h.Kill()
	h.Restart()
	// The fake source lives in the harness process; GitLab outlives the daemon, so it is set
	// again as it was.
	pipelines(t, h, pipeline(418223, "INT-9313", "success"), pipeline(418240, "INT-9327", "running"))
	if got := told(pipelineRows(notifications(t, h))); strings.Join(got, ",") != strings.Join(once, ",") {
		t.Fatalf("after the restart: %v", got)
	}
	// The restarted harness starts its manual clock at the same instant again, before
	// the next read the log scheduled: the clock moves past it.
	advance(t, h, 200)
	reads(t, h, id, 4)
	if got := told(pipelineRows(notifications(t, h))); strings.Join(got, ",") != strings.Join(once, ",") {
		t.Fatalf("the restart's first read alerted again: %v", got)
	}
}

// The person's own cancel of a write ends it without an alert (operation-settled): a
// provision cancelled in its build settles cancelled, its row says the person's cancel
// ended it, and nothing alerts.
func TestThePersonsCancelDoesNotAlert(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	// The running machine is unaccounted work until the person adopts it (O5).
	adoptUnaccounted(t, h)
	intents := t.TempDir()
	fault(t, h, "hold_stage", "build")
	r := forge(h, intents, "machine", "provision", "apple/int-9313", "--branch", "INT-9401", "--key", "cli-provision-int-9401", "--no-wait", "-o", "json")
	var parent contract.Operation
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &parent) != nil {
		t.Fatalf("provision: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	runningStage(t, h, parent.ID, "build")
	// The adoption has its own settled row; the provision's is the one this test follows.
	var accepted []notification
	for _, row := range notifications(t, h) {
		if row.Subject == "operation:"+parent.ID {
			accepted = append(accepted, row)
		}
	}
	if len(accepted) != 1 || accepted[0].Alert || accepted[0].Current["state"] != "accepted" {
		t.Fatalf("the accepted provision: %+v", accepted)
	}
	if c := forge(h, intents, "operation", "cancel", parent.ID, "--wait"); c.err != nil {
		t.Fatalf("cancel: %v\n%s", c.err, c.stderr)
	}
	var row *notification
	rows := notifications(t, h)
	for i := range rows {
		if rows[i].Subject == "operation:"+parent.ID {
			row = &rows[i]
		}
	}
	if row == nil || row.Alert || row.Current["ended_by"] != "cancel" || row.Current["state"] != "cancelled" || row.Previous["state"] != "accepted" {
		t.Fatalf("the cancelled provision's row: %+v of %+v", row, rows)
	}
}

// forge readiness daemon from the Rust forged, through the CLI's own root command: the
// daemon follows its own checklist as a recurring read, every 60 s while a step does not
// hold, so the CLI shows the heartbeat held and the steps a throwaway daemon lacks, and a
// read 70 s on, past the 60 s and its 6 s of jitter, shows a later check.
func TestForgeReadinessDaemonShowsTheChecklistReadOnItsSchedule(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: "fleet:\n  local_name: gate\n", ManualClock: "2026-11-07T09:00:00Z"})
	intents := t.TempDir()
	checked := func() string {
		t.Helper()
		var r ran
		var view struct {
			Rows []struct {
				Step      string `json:"step"`
				Holds     bool   `json:"holds"`
				CheckedAt string `json:"checked_at"`
			} `json:"rows"`
		}
		if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
			r = forge(h, intents, "readiness", "daemon", "-o", "json")
			view.Rows = nil
			return r.err == nil && json.Unmarshal([]byte(r.stdout), &view) == nil && len(view.Rows) >= 10 && view.Rows[0].Holds
		}) {
			t.Fatalf("forge readiness daemon: %v\n%s\n%s", r.err, r.stdout, r.stderr)
		}
		return view.Rows[0].CheckedAt
	}
	first := checked()
	r := forge(h, intents, "readiness", "daemon")
	for _, want := range []string{"✓ heartbeat: Runs ", "✗ installed build: Runs ", "✗ socket: ", "✗ restart on failure: ", "is not installed: ", "✗ service boundary: ", "✓ disk headroom: ", "MiB floor", "✗ tailnet: ", "✓ schedules: ", "ownership: Owns ", "✓ host services: "} {
		if r.err != nil || !strings.Contains(r.stdout, want) {
			t.Fatalf("forge readiness daemon lacks %q: %v\n%s\n%s", want, r.err, r.stdout, r.stderr)
		}
	}
	advance(t, h, 70)
	eventually(t, func() bool { return checked() != first }, "the checklist was not read again 70 s on: still %s", first)
	t.Logf("forge readiness daemon:\n%s", r.stdout)
}

// readiness-failed against the Rust forged: the daemon's host services step holds on a
// throwaway home, a stale unit written into the home makes the next scheduled read fail it,
// and that read alerts once with the step's own detail, as a client following the
// notifications View is told (the stale units of 26 November 2026 alerted nobody).
func TestAReadinessStepThatStopsHoldingAlertsOnce(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: "fleet:\n  local_name: gate\n", ManualClock: "2026-11-07T09:00:00Z"})
	const subject = "readiness:daemon#host services"
	row := func() *notification {
		for _, n := range notifications(t, h) {
			if n.Subject == subject {
				return &n
			}
		}
		return nil
	}
	eventually(t, func() bool { r := row(); return r != nil && r.Current["holds"] == true }, "the host services step was not folded holding")
	units := filepath.Join(h.Home, ".config", "systemd", "user")
	if err := os.MkdirAll(units, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := "[Service]\nExecStart=/x/somewhere host artifacts listen --address 172.31.240.1 --port 9419 --root /x/artifacts\n"
	if err := os.WriteFile(filepath.Join(units, "sw-artifact-cache.service"), []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	// The checklist is read every 300 s with up to 30 s of jitter.
	advance(t, h, 340)
	eventually(t, func() bool { r := row(); return r != nil && r.Alert }, "the step that stopped holding did not alert")
	got := row()
	if got.Rule != "readiness-failed" || got.Previous["holds"] != true || got.Current["holds"] != false ||
		!strings.Contains(fmt.Sprint(got.Current["detail"]), "sw-artifact-cache.service") || got.Refetch == nil || got.Refetch.View != "readiness" {
		t.Fatalf("the alert %+v", got)
	}
	// The next read, still failing, alerts nothing new.
	checkedAt := func() string {
		status, data, err := h.Do(http.MethodGet, "/v1/views/readiness?subject=daemon", nil)
		var view struct {
			Rows []struct {
				Key       string `json:"key"`
				CheckedAt string `json:"checked_at"`
			} `json:"rows"`
		}
		if err != nil || status != http.StatusOK || json.Unmarshal(data, &view) != nil {
			t.Fatalf("GET /v1/views/readiness: %d %v %s", status, err, data)
		}
		for _, r := range view.Rows {
			if r.Key == "daemon#host services" {
				return r.CheckedAt
			}
		}
		return ""
	}
	first, before := got.AlertedAt, checkedAt()
	// A step that does not hold is read again every 60 s with up to 6 s of jitter.
	advance(t, h, 70)
	eventually(t, func() bool { return checkedAt() != before }, "the failing step was not read again 70 s on")
	if again := row(); again == nil || again.AlertedAt != first {
		t.Fatalf("a step that still fails alerted again: %+v", again)
	}
}
