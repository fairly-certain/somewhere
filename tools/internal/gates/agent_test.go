package gates_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

// The agent gates against the Rust forged (rust-r2.md, commit 15): a provision resumed from
// its resume View after the daemon was killed mid-provision, forge operation export in both
// formats, forge mcp call and read against the MCP export, and a delegated run that reads
// and acts under the grant forge agent grant made, its reads recorded on the grant.

// resumeView is what these tests read of the resume View's row.
type resumeView struct {
	Rows []struct {
		Operation string `json:"operation"`
		Objective struct {
			IntentKey  string `json:"intent_key"`
			Capability string `json:"capability"`
		} `json:"objective"`
		Completed []resumeStep `json:"completed"`
		Active    []resumeStep `json:"active"`
	} `json:"rows"`
}

type resumeStep struct {
	Key        string `json:"key"`
	Capability string `json:"capability"`
	State      string `json:"state"`
	LastCursor string `json:"last_cursor"`
}

func readResume(t *testing.T, h *gates.Harness, intents, id string) resumeView {
	t.Helper()
	r := forge(h, intents, "operation", "resume", id, "-o", "json")
	if r.err != nil {
		t.Fatalf("forge operation resume: %v\n%s", r.err, r.stderr)
	}
	var view resumeView
	if err := json.Unmarshal([]byte(r.stdout), &view); err != nil || len(view.Rows) != 1 {
		t.Fatalf("the resume View: %v\n%s", err, r.stdout)
	}
	return view
}

func keys(steps []resumeStep) []string {
	out := []string{}
	for _, s := range steps {
		out = append(out, s.Key+":"+s.State)
	}
	return out
}

// The M4 resume gate: a provision is killed with the daemon after its first stage settled
// and while its second runs. The restarted daemon's resume View, read with forge operation
// resume, keeps the first stage completed, with the stages in plan order and anything not
// settled active with its last cursor; followed from there the provision settles with every
// stage completed, the first stage run once and the interrupted one run again under a
// counted restart rather than from scratch.
func TestAProvisionResumesFromItsResumeViewAfterTheDaemonWasKilled(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	// The running machine is unaccounted work until the person adopts it (O5).
	adoptUnaccounted(t, h)
	intents := t.TempDir()
	fault(t, h, "hold_stage", "companion")
	id := submit(t, h, "provision-resume", "machine.provision.v1", map[string]any{"machine": "apple/int-9313", "branch": "INT-9313"})
	runningStage(t, h, id, "companion")

	before := readResume(t, h, intents, id).Rows[0]
	if got := keys(before.Completed); !slices.Equal(got, []string{"credentials:succeeded"}) {
		t.Fatalf("completed before the kill %v", got)
	}
	if len(before.Active) != 1 || before.Active[0].Key != "companion" || before.Active[0].LastCursor == "" {
		t.Fatalf("active before the kill %+v", before.Active)
	}

	h.Kill()
	h.Restart()
	after := readResume(t, h, intents, id).Rows[0]
	if after.Operation != id || after.Objective.IntentKey != "provision-resume" || after.Objective.Capability != "machine.provision.v1" {
		t.Fatalf("the objective %+v", after)
	}
	completed := keys(after.Completed)
	if len(completed) == 0 || completed[0] != "credentials:succeeded" {
		t.Fatalf("completed after the restart %v", completed)
	}
	for i, step := range after.Completed {
		if step.Key != stages[i] {
			t.Fatalf("completed out of plan order %v", completed)
		}
	}
	for _, step := range after.Active {
		if step.LastCursor == "" {
			t.Fatalf("an active step without its last cursor %+v", step)
		}
	}

	// Follow it to settlement from where the resume View said it stood.
	if state := settled(t, h, id); state != "succeeded" {
		t.Fatalf("the provision ended %s\n%s", state, h.Stderr())
	}
	done := readResume(t, h, intents, id).Rows[0]
	want := []string{}
	for _, stage := range stages {
		want = append(want, stage+":succeeded")
	}
	if got := keys(done.Completed); !slices.Equal(got, want) || len(done.Active) != 0 {
		t.Fatalf("completed %v, active %+v", got, done.Active)
	}
	parent := operationByID(t, h, id)
	if first := operationByID(t, h, childID(parent, "credentials")); first.Restarts != 0 {
		t.Fatalf("the completed first stage ran again: %d restarts", first.Restarts)
	}
	if second := operationByID(t, h, childID(parent, "companion")); second.Restarts != 1 {
		t.Fatalf("the interrupted stage resumed with %d restarts, want 1", second.Restarts)
	}
}

// forge operation export prints the tree's journal in both formats from the Rust forged:
// an ATIF trajectory whose first step is the person's call, and OTLP/JSON spans whose root
// span is the capability's.
func TestForgeOperationExportPrintsATrajectoryAndSpans(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	// The running machine is unaccounted work until the person adopts it (O5).
	adoptUnaccounted(t, h)
	intents := t.TempDir()
	id := submit(t, h, "provision-export", "machine.provision.v1", map[string]any{"machine": "apple/int-9313", "branch": "INT-9313"})
	if state := settled(t, h, id); state != "succeeded" {
		t.Fatalf("the provision ended %s", state)
	}
	r := forge(h, intents, "operation", "export", id, "--format", "atif")
	if r.err != nil {
		t.Fatalf("export atif: %v\n%s", r.err, r.stderr)
	}
	var trajectory struct {
		SchemaVersion string `json:"schema_version"`
		SessionID     string `json:"session_id"`
		Steps         []struct {
			Source    string `json:"source"`
			ToolCalls []struct {
				FunctionName string `json:"function_name"`
			} `json:"tool_calls"`
		} `json:"steps"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &trajectory); err != nil {
		t.Fatalf("the trajectory: %v\n%s", err, r.stdout)
	}
	if trajectory.SchemaVersion != "ATIF-v1.7" || trajectory.SessionID != id || len(trajectory.Steps) == 0 ||
		trajectory.Steps[0].Source != "user" || trajectory.Steps[0].ToolCalls[0].FunctionName != "machine.provision.v1" {
		t.Fatalf("the trajectory %+v", trajectory)
	}
	r = forge(h, intents, "operation", "export", id, "--format", "otlp-json")
	if r.err != nil {
		t.Fatalf("export otlp-json: %v\n%s", r.err, r.stderr)
	}
	var spans struct {
		ResourceSpans []struct {
			ScopeSpans []struct {
				Spans []struct {
					Name         string `json:"name"`
					ParentSpanID string `json:"parentSpanId"`
				} `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &spans); err != nil || len(spans.ResourceSpans) != 1 {
		t.Fatalf("the spans: %v\n%s", err, r.stdout)
	}
	all := spans.ResourceSpans[0].ScopeSpans[0].Spans
	if len(all) != 1+len(stages) || all[0].Name != "machine.provision.v1" || all[0].ParentSpanID != "" || all[1].ParentSpanID == "" {
		t.Fatalf("the spans %+v", all)
	}
}

// The ceiling and approvals a delegated run works under in these tests.
const runCeiling = `layer: ceiling
version: 1
statements:
  - {id: machines, when: {action: "machine.*"}, effect: allow}
  - {id: notes, when: {action: "kernel.operation.*"}, effect: allow}
`

var runApprovals = `- {principal: "*@*", action: "machine.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "kernel.delegation.grant.*", resources: ["*"], scope: user}
- {principal: "agent:*", action: "machine.*", resources: ["*"], scope: user}
`

// forge mcp call lists and describes capabilities from the Rust forged, and calls one: the
// registry View through forge mcp read lists the tools, the same read for one capability
// describes it with its example, and a call names the Operation it ran. Under the grant
// forge agent grant prints, the run reads and calls as itself, and the grant's export
// counts what it read.
func TestForgeMCPCallListsDescribesAndCallsUnderAGrant(t *testing.T) {
	h := gates.Start(t, gates.Options{
		Config: lifecycleConfig, Approvals: &runApprovals,
		Files: map[string]string{".config/somewhere/ceilings/own-ticket.yaml": runCeiling},
	})
	// The running machine is unaccounted work until the person adopts it (O5).
	adoptUnaccounted(t, h)
	intents := t.TempDir()

	r := forge(h, intents, "mcp", "read", "registry")
	if r.err != nil {
		t.Fatalf("forge mcp read registry: %v\n%s", r.err, r.stderr)
	}
	var listed struct {
		Rows []struct {
			Capability string `json:"capability"`
		} `json:"rows"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &listed); err != nil || len(listed.Rows) == 0 {
		t.Fatalf("the registry: %v\n%s", err, r.stdout)
	}
	r = forge(h, intents, "mcp", "read", "registry", "--arg", "capability=machine.provision.v1")
	var described struct {
		Rows []struct {
			Capability string         `json:"capability"`
			Summary    string         `json:"summary"`
			Example    map[string]any `json:"example"`
		} `json:"rows"`
	}
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &described) != nil || len(described.Rows) != 1 ||
		described.Rows[0].Capability != "machine.provision.v1" || described.Rows[0].Summary == "" {
		t.Fatalf("describe: %v\n%s", r.err, r.stdout)
	}

	r = forge(h, intents, "mcp", "call", "machine.provision.v1", `{"machine": "apple/int-9313", "branch": "INT-9313"}`, "--key", "mcp-provision")
	if r.err != nil {
		t.Fatalf("forge mcp call: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	var called struct {
		IsError bool             `json:"isError"`
		Content []map[string]any `json:"content"`
		Meta    map[string]any   `json:"_meta"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &called); err != nil || called.IsError {
		t.Fatalf("the call: %v\n%s", err, r.stdout)
	}
	op, _ := called.Meta["dev.fairlycertain.somewhere/operation"].(string)
	text, _ := called.Content[0]["text"].(string)
	if op == "" || !strings.HasPrefix(text, op+" succeeded") {
		t.Fatalf("the result names no Operation: %s", r.stdout)
	}

	// The person grants the run a ceiling, and the run reads and acts under it.
	r = forge(h, intents, "agent", "grant", "--ceiling", "own-ticket", "--expires", "1h", "--run", "agent:claude/run-15")
	if r.err != nil {
		t.Fatalf("forge agent grant: %v\n%s", r.err, r.stderr)
	}
	var granted struct {
		Principal  string `json:"principal"`
		Operation  string `json:"operation"`
		Delegation struct {
			GrantedBy string `json:"granted_by"`
			Ceiling   string `json:"ceiling"`
		} `json:"delegation"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &granted); err != nil || granted.Delegation.GrantedBy == "" {
		t.Fatalf("the grant: %v\n%s", err, r.stdout)
	}
	delegation := granted.Delegation.GrantedBy
	r = forge(h, intents, "mcp", "read", "machines", "--delegation", delegation)
	if r.err != nil {
		t.Fatalf("the run's read: %v\n%s", r.err, r.stderr)
	}
	r = forge(h, intents, "mcp", "call", "machine.provision.v1", `{"machine": "apple/int-9313", "branch": "INT-9315"}`, "--key", "run-provision", "--delegation", delegation)
	if r.err != nil {
		t.Fatalf("the run's call: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	runCallOut := r.stdout
	r = forge(h, intents, "operation", "export", granted.Operation, "--format", "atif")
	var trajectory struct {
		Steps []struct {
			Extra struct {
				Sw struct {
					Read *struct {
						View  string `json:"view"`
						Bytes int    `json:"bytes"`
					} `json:"read"`
				} `json:"sw"`
			} `json:"extra"`
		} `json:"steps"`
	}
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &trajectory) != nil {
		t.Fatalf("the grant's export: %v\n%s", r.err, r.stdout)
	}
	var views []string
	for _, s := range trajectory.Steps {
		if read := s.Extra.Sw.Read; read != nil && read.Bytes > 0 {
			views = append(views, read.View)
		}
	}
	if !slices.Contains(views, "machines") {
		t.Fatalf("the grant recorded the reads %v", views)
	}

	// The run's own call ran as the run, under its delegation.
	var runCall struct {
		Meta map[string]any `json:"_meta"`
	}
	if err := json.Unmarshal([]byte(runCallOut), &runCall); err != nil {
		t.Fatalf("the run's call result: %v\n%s", err, runCallOut)
	}
	runOp, _ := runCall.Meta["dev.fairlycertain.somewhere/operation"].(string)
	if got := operationByID(t, h, runOp); got.Intent.Principal == nil || *got.Intent.Principal != "agent:claude/run-15" {
		t.Fatalf("the run's call ran as %+v", got.Intent)
	}
}
