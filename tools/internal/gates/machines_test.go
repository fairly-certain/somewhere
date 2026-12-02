package gates_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

// The runtime machine IDs the gates' Firecracker instance imports.
const (
	idA = "face0000000000000000000000000078"
	idB = "f4206205b8809cada8674d6693efba21"
)

// machinesConfig configures the harness's host instance, the Firecracker kind, over the
// fake runtime's socket, importing idA and idB, on the host named gate.
func machinesConfig(r *gates.Runtime) string {
	return fmt.Sprintf(`fleet:
  local_name: gate
instances:
  - id: local
    kind: firecracker
    configuration:
      socket: %s
      imported_machine_ids: [%s, %s]
`, r.Socket, idA, idB)
}

type ran struct {
	stdout, stderr string
	err            error
}

// forge is one forge command run against the harness, with its root Intents persisted under
// intents, as a person types it on the host named gate.
func forge(h *gates.Harness, intents string, args ...string) ran {
	var stdout, stderr bytes.Buffer
	command := cli.NewRootCommand(cli.Dependencies{
		Out: &stdout, ErrOut: &stderr, DaemonSocket: h.Socket, IntentDir: intents, ContextName: "default",
		LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{Fleet: config.Fleet{LocalName: "gate"}}, nil
		},
	})
	command.SetArgs(args)
	command.SetOut(&stdout)
	command.SetErr(&stderr)
	err := command.Execute()
	return ran{stdout.String(), stderr.String(), err}
}

// adoptUnaccounted adopts, as they are, the machines the daemon's first read lists as
// unaccounted work, as a person does once after the first start on an empty store (M6, O5):
// until then a start, stop, delete or lifecycle stage on one is refused
// SW_RESOURCE_UNACCOUNTED.
func adoptUnaccounted(t *testing.T, h *gates.Harness) {
	t.Helper()
	fleetOnceRead(t, h)
	intents := t.TempDir()
	for _, machine := range unaccounted(t, h) {
		key := "adopt-" + strings.ReplaceAll(machine, "/", "-")
		if r := forge(h, intents, "fleet", "adopt", machine, "--key", key); r.err != nil {
			t.Fatalf("adopt %s: %v\n%s\n%s", machine, r.err, r.stdout, r.stderr)
		}
	}
}

// unaccounted is every resource the ownership View lists as unaccounted work.
func unaccounted(t *testing.T, h *gates.Harness) []string {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/ownership", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("ownership View: %d %v %s", status, err, data)
	}
	var view struct {
		Rows []contract.OwnershipRow `json:"rows"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatalf("ownership View: %v\n%s", err, data)
	}
	var out []string
	for _, row := range view.Rows {
		if row.Standing == contract.OwnershipStandingUnaccounted {
			out = append(out, row.Resource)
		}
	}
	return out
}

// fleetOnceRead is the fleet once the daemon's first read of the host is in, as forge fleet
// folds it from the machines View.
func fleetOnceRead(t *testing.T, h *gates.Harness) contract.Fleet {
	t.Helper()
	intents := t.TempDir()
	var r ran
	var out contract.Fleet
	if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		if r = forge(h, intents, "fleet", "-o", "json"); r.err != nil {
			return false
		}
		out = contract.Fleet{}
		if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
			t.Fatal(err)
		}
		read := len(out.Hosts) > 0
		for _, host := range out.Hosts {
			read = read && host.Status != contract.HostStatusEmpty
		}
		return read
	}) {
		t.Fatalf("no read of the host arrived: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	return out
}

// byKey polls GET /v1/intents/{key} until its Operation settles.
func byKey(t *testing.T, h *gates.Harness, key string) contract.Operation {
	t.Helper()
	var status int
	var data []byte
	var err error
	var op contract.Operation
	if !wait.ForEvery(20*time.Second, 20*time.Millisecond, func() bool {
		status, data, err = h.Do(http.MethodGet, "/v1/intents/"+key, nil)
		op = contract.Operation{}
		return err == nil && status == http.StatusOK && json.Unmarshal(data, &op) == nil && !unsettled(op.State)
	}) {
		t.Fatalf("%s did not settle: %d %v %s", key, status, err, data)
	}
	return op
}

// act runs forge fleet wake or sleep under key and answers the settled Operation the command
// followed through its event stream.
func act(t *testing.T, h *gates.Harness, intents, action, machine, key string, extra ...string) (contract.Operation, ran) {
	t.Helper()
	args := append([]string{"fleet", action, machine, "--key", key, "-o", "json"}, extra...)
	r := forge(h, intents, args...)
	if r.err != nil {
		t.Fatalf("%s %s: %v\n%s\n%s", action, machine, r.err, r.stdout, r.stderr)
	}
	var op contract.Operation
	if err := json.Unmarshal([]byte(r.stdout), &op); err != nil {
		t.Fatalf("%s %s: %v\n%s", action, machine, err, r.stdout)
	}
	return op, r
}

// forged serves the machines list as its machines View, which forge fleet folds: every
// client sends Intents and reads Views. The running machine it never started is unaccounted
// work until forge fleet adopt takes it as it is. A wake is a start Intent on the daemon's
// own provider instance, the Firecracker kind over its runtime's socket, and one on a host
// the View does not name is refused. TestTheCLIsWakeSurvivesAKilledCLIAndAKilledDaemon
// covers a wake across a killed daemon. forged's harness rows (daemon/swd/tests/harness)
// prove the retired routes' 404, the held store's refusal and the give-way's restart.
func TestForgedServesTheMachinesAndWakesByIntent(t *testing.T) {
	r := gates.StartRuntime(t, gates.RuntimeMachine{ID: idA, Name: "int-9313", State: "stopped"},
		gates.RuntimeMachine{ID: idB, Name: "int-9299", State: "running"})
	h := gates.Start(t, gates.Options{Config: machinesConfig(r)})
	intents := t.TempDir()

	listed := fleetOnceRead(t, h)
	if len(listed.Hosts) != 1 {
		t.Fatalf("fleet %+v", listed)
	}
	if host := listed.Hosts[0]; host.Name != "gate" || !host.Local || host.Status != contract.HostStatusOk || len(host.Machines) != 2 ||
		host.Backend == nil || *host.Backend != "firecracker" {
		t.Fatalf("this host %+v", host)
	}
	if got := unaccounted(t, h); !slices.Equal(got, []string{"firecracker/int-9299"}) {
		t.Fatalf("the running machine this daemon never started is not the one unaccounted: %v", got)
	}

	// The person's resolution (R3): forge fleet adopt takes the running machine into the
	// daemon's account as it is, with no start or stop, and forge fleet no longer marks it.
	if ran := forge(h, intents, "fleet"); ran.err != nil || !strings.Contains(ran.stdout, "running (unaccounted)") {
		t.Fatalf("forge fleet does not mark the unaccounted machine: %v\n%s", ran.err, ran.stdout)
	}
	adopted, ran := act(t, h, intents, "adopt", "int-9299", "adopt-int-9299")
	if adopted.State != contract.OperationStateSucceeded || r.Starts() != 0 || r.State(idB) != "running" {
		t.Fatalf("adopt: %+v\n%s\n%s, %d starts, int-9299 %s", adopted, ran.stdout, ran.stderr, r.Starts(), r.State(idB))
	}
	if ran := forge(h, intents, "fleet", "adopt", "int-9299", "--key", "adopt-int-9299-again"); ran.err != nil || !strings.Contains(ran.stdout, "adopt int-9299 on gate: adopted, running") {
		t.Fatalf("a second adoption: %v\n%s\n%s", ran.err, ran.stdout, ran.stderr)
	}
	if got := unaccounted(t, h); len(got) != 0 {
		t.Fatalf("the adopted machine is still unaccounted work: %v", got)
	}

	if ran := forge(h, intents, "fleet", "wake", "int-9313", "--host", "elsewhere", "-o", "json"); ran.err == nil || !strings.Contains(ran.err.Error(), "not a host") || r.Starts() != 0 {
		t.Fatalf("another host: %v", ran.err)
	}
	woken, ran := act(t, h, intents, "wake", "int-9313", "wake-int-9313", "--host", "gate")
	if woken.State != contract.OperationStateSucceeded || woken.Arguments == nil || (*woken.Arguments)["instance"] != "local" || r.Starts() != 1 {
		t.Fatalf("a wake on this host: %+v\n%s\n%s, %d starts", woken, ran.stdout, ran.stderr, r.Starts())
	}
	if r.State(idA) != "running" {
		t.Fatalf("the runtime holds int-9313 %s", r.State(idA))
	}
}

// Slice 1's done-when sentence, from the CLI, against the Rust forged: the wake Intent
// survives a killed client and a killed daemon with one Operation and no duplicate start at
// the runtime. forge fleet and forge machine list read the daemon's View. A wake submitted
// with --key whose command is gone after acceptance (--no-wait stands in for the killed CLI)
// has its effect performed by the runtime when the daemon is killed before the answer; the
// restarted daemon finds the launch by the request its Operation named, and the same command
// run again with the same key follows that one Operation to its result and submits nothing.
// A command following a wake when the daemon is killed resumes after the restart and reports
// the result; each machine is started once.
func TestTheCLIsWakeSurvivesAKilledCLIAndAKilledDaemon(t *testing.T) {
	r := gates.StartRuntime(t, gates.RuntimeMachine{ID: idA, Name: "int-9313", State: "stopped"},
		gates.RuntimeMachine{ID: idB, Name: "int-9314", State: "stopped"})
	began, release := make(chan string, 2), make(chan struct{})
	r.OnStart(func(id string) {
		began <- id
		<-release
	})
	h := gates.Start(t, gates.Options{Config: machinesConfig(r)})
	intents := filepath.Join(h.Home, "intents")
	fleetOnceRead(t, h)

	out := forge(h, intents, "fleet", "--no-color")
	if out.err != nil || !strings.Contains(out.stdout, "gate (this host): firecracker") || !strings.Contains(out.stdout, "0 running, 2 stopped") || !strings.Contains(out.stdout, "int-9313") {
		t.Fatalf("forge fleet: %v\n%s", out.err, out.stdout)
	}
	out = forge(h, intents, "machine", "list", "-o", "json")
	var listed []struct {
		Name  string `json:"name"`
		State string `json:"state"`
	}
	if out.err != nil || json.Unmarshal([]byte(out.stdout), &listed) != nil || len(listed) != 2 || listed[0].Name != "int-9313" {
		t.Fatalf("forge machine list: %v\n%s", out.err, out.stdout)
	}

	// The first command returns once accepted, and the daemon is killed after the runtime
	// performed the start and before its answer reached the daemon.
	const key = "cli-test-wake-9313"
	firstRun := make(chan ran, 1)
	go func() {
		firstRun <- forge(h, intents, "fleet", "wake", "int-9313", "--key", key, "--no-wait", "-o", "json")
	}()
	if id := <-began; id != idA {
		t.Fatalf("the runtime started %s", id)
	}
	h.Kill()
	release <- struct{}{}
	if r.Starts() != 1 {
		t.Fatalf("starts before the restart: %d", r.Starts())
	}
	first := <-firstRun
	var accepted contract.Operation
	if first.err != nil || json.Unmarshal([]byte(first.stdout), &accepted) != nil || accepted.ID == "" {
		t.Fatalf("the first command: %v\n%s\n%s", first.err, first.stdout, first.stderr)
	}
	t.Logf("first command: %s", strings.TrimSpace(first.stderr))
	h.Restart()
	fleetOnceRead(t, h)

	// The restarted daemon resolves the interrupted start by its reconcile read, which finds
	// the launch and begins no effect again. One killed daemon is one restart: since F41 the
	// recovery that hands out a lookup after a process loss counts that loss with a resume
	// entry, as kernel.md's restart limit counts process loss. Before F41 a loss resolved by
	// a lookup counted nothing, and this gate expected no restart.
	settled, again := act(t, h, intents, "wake", "int-9313", key)
	t.Logf("the same command again: %s; %s %s after %d restart(s)", strings.TrimSpace(again.stderr), settled.ID, settled.State, settled.Restarts)
	if settled.ID != accepted.ID || settled.State != contract.OperationStateSucceeded || settled.Restarts != 1 || !strings.Contains(again.stderr, "Following "+accepted.ID) {
		t.Fatalf("the retry named %s %s after %d restarts, not the accepted %s", settled.ID, settled.State, settled.Restarts, accepted.ID)
	}
	if r.Starts() != 1 {
		t.Fatalf("int-9313 was started %d times", r.Starts())
	}
	status, body, err := h.Do(http.MethodGet, "/v1/intents/"+key, nil)
	var op contract.Operation
	if err != nil || status != http.StatusOK || json.Unmarshal(body, &op) != nil || op.ID != accepted.ID {
		t.Fatalf("the key names %d %s %v", status, body, err)
	}
	if left, _ := filepath.Glob(filepath.Join(intents, "*.json")); len(left) != 0 {
		t.Fatalf("persisted Intents left: %v", left)
	}

	// A command following its wake when the daemon is killed resumes after the restart.
	const second = "cli-test-wake-9314"
	following := make(chan ran, 1)
	go func() { following <- forge(h, intents, "fleet", "wake", "int-9314", "--key", second, "-o", "jsonl") }()
	if id := <-began; id != idB {
		t.Fatalf("the runtime started %s", id)
	}
	h.Kill()
	release <- struct{}{}
	h.Restart()
	followed := <-following
	fleetOnceRead(t, h)
	woken := byKey(t, h, second)
	// Killed while its start was in flight, as the first wake was: one restart (F41).
	if woken.State != contract.OperationStateSucceeded || woken.Restarts != 1 {
		t.Fatalf("the second wake ended %s after %d restarts", woken.State, woken.Restarts)
	}
	out = forge(h, intents, "machine", "list", "-o", "json")
	if out.err != nil || json.Unmarshal([]byte(out.stdout), &listed) != nil || len(listed) != 2 || listed[0].State != "running" || listed[1].State != "running" {
		t.Fatalf("after both wakes: %v\n%s", out.err, out.stdout)
	}
	if r.Starts() != 2 {
		t.Fatalf("two machines were started %d times", r.Starts())
	}
	lines := strings.Split(strings.TrimSpace(followed.stdout), "\n")
	if followed.err != nil || len(lines) < 3 || !strings.Contains(lines[0], `"kind":"accepted"`) || !strings.Contains(followed.stdout, `"kind":"effect_begun"`) {
		t.Fatalf("the following command: %v\n%s\n%s", followed.err, followed.stdout, followed.stderr)
	}
}
