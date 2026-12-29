package gates_test

// The live kill gate on the Docker kind (durability delivery, "the failure campaign"): a real
// forged-harness with one docker instance in a home of its own for each scenario dies by
// SIGKILL at every journal
// boundary of an Operation, and once between the provider's answer and its receipt. It is
// started again plainly, its recovery runs, and the client that lost its answer sends the same
// key again. The verdict is read from the Docker engine's side as well as Forge's: one
// container per machine, created, started, stopped, committed or destroyed exactly as often
// as the Operation asked, and nothing left.
//
// The kind runs only as its provider bundle's process (K2 phase 3), which the gate installs in
// every home. Two rows are the process form's own: the bundle's process killed once the
// engine has answered a request, the daemon alive, and after each death of the daemon, no
// bundle process of the home left within two seconds.
//
// It runs only with SOMEWHERE_DOCKER_LIVE=1, from make live-docker-kill. Each scenario's
// daemon serves an instance of its own, forge-docker-test-kill-<scenario>, so every object a
// scenario makes carries that instance's label and a name with that instance and a dash in
// front, and the scenarios can run at once (docker_kill_run_test.go). Each scenario removes
// its own objects when it ends, and the gate removes every object of every such instance, and
// of forge-docker-test-kill, which the other live Docker gates serve, when it ends. It lists,
// stops and removes nothing else.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

const (
	killInstance = "forge-docker-test-kill"
	killPrefix   = "forge-docker-test-kill-"
	killImage    = "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
	// instanceLabel is the label the kind puts on every object of an instance.
	instanceLabel = "dev.fairlycertain.somewhere.instance"
	dockerSocket  = "/var/run/docker.sock"
	worldFile     = ".config/somewhere/harness-world.json"
)

// killConfig is the configuration of the other live Docker gates, which serve killInstance.
var killConfig = killConfigFor(killInstance)

// killConfigFor is forge.yaml with one docker instance, instance, whose containers are named
// with its own prefix, instance followed by a dash.
func killConfigFor(instance string) string {
	return `fleet:
  local_name: gate
instances:
  - id: ` + instance + `
    kind: docker
    configuration:
      image: ` + killImage + `
      prefix: ` + instance + `-
      command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"]
      stop_grace_seconds: 5
`
}

// engine reads and cleans the Docker engine, only ever through one instance's label and
// name prefix: killInstance's for the gates that share it, a kill scenario's own for each
// scenario of the kill gate.
type engine struct {
	client   *http.Client
	instance string
	// log, when set, is the instance's events followed live, which events reads instead
	// of the engine's short history.
	log *eventLog
}

// dockerTransport dials the engine's socket, with no connection kept between requests.
func dockerTransport() *http.Transport {
	return &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", dockerSocket)
	}}
}

func newEngine() engine {
	return engine{client: &http.Client{Timeout: 60 * time.Second, Transport: dockerTransport()}, instance: killInstance}
}

// scoped is the engine as instance's: its label, its name prefix and no event log yet.
func (e engine) scoped(instance string) engine {
	return engine{client: e.client, instance: instance}
}

// prefix is the name prefix of the engine's instance: the kind's prefix in killConfigFor.
func (e engine) prefix() string { return e.instance + "-" }

// labelled is a filter for the objects of the engine's instance.
func (e engine) labelled(extra ...string) string {
	return labelFilter(append([]string{instanceLabel + "=" + e.instance}, extra...)...)
}

// labelFilter is the engine's filters parameter for labels.
func labelFilter(labels ...string) string {
	text, _ := json.Marshal(map[string][]string{"label": labels})
	return url.QueryEscape(string(text))
}

func (e engine) do(method, path string, out any) error {
	request, err := http.NewRequestWithContext(context.Background(), method, "http://docker/v1.56"+path, nil)
	if err != nil {
		return err
	}
	response, err := e.client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	var body bytes.Buffer
	if _, err := body.ReadFrom(response.Body); err != nil {
		return err
	}
	if response.StatusCode >= 300 && response.StatusCode != http.StatusNotFound {
		return fmt.Errorf("%s %s: %d %s", method, path, response.StatusCode, body.String())
	}
	if out != nil && response.StatusCode < 300 {
		return json.Unmarshal(body.Bytes(), out)
	}
	return nil
}

type dockerContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
}

type dockerImage struct {
	ID       string            `json:"Id"`
	Labels   map[string]string `json:"Labels"`
	RepoTags []string          `json:"RepoTags"`
}

// tagged says whether the image still carries a tag: a retired capture carries none.
func (i dockerImage) tagged() bool {
	for _, tag := range i.RepoTags {
		if tag != "<none>:<none>" {
			return true
		}
	}
	return false
}

// dockerVolume is one of the fence's owner records or revocations (F58).
type dockerVolume struct {
	Name   string            `json:"Name"`
	Labels map[string]string `json:"Labels"`
}

type dockerEvent struct {
	Type     string `json:"Type"`
	Action   string `json:"Action"`
	TimeNano int64  `json:"timeNano"`
	Actor    struct {
		ID         string            `json:"ID"`
		Attributes map[string]string `json:"Attributes"`
	} `json:"Actor"`
}

func (e engine) containers(t *testing.T) []dockerContainer {
	t.Helper()
	return e.containersBy(t, e.labelled())
}

func (e engine) containersBy(t *testing.T, filter string) []dockerContainer {
	t.Helper()
	var rows []dockerContainer
	if err := e.do(http.MethodGet, "/containers/json?all=true&filters="+filter, &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func (e engine) images(t *testing.T) []dockerImage {
	t.Helper()
	return e.imagesBy(t, e.labelled())
}

func (e engine) imagesBy(t *testing.T, filter string) []dockerImage {
	t.Helper()
	var rows []dockerImage
	if err := e.do(http.MethodGet, "/images/json?filters="+filter, &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func (e engine) volumes(t *testing.T) []dockerVolume {
	t.Helper()
	return e.volumesBy(t, e.labelled())
}

func (e engine) volumesBy(t *testing.T, filter string) []dockerVolume {
	t.Helper()
	var list struct {
		Volumes []dockerVolume `json:"Volumes"`
	}
	if err := e.do(http.MethodGet, "/volumes?filters="+filter, &list); err != nil {
		t.Fatal(err)
	}
	return list.Volumes
}

// left is everything carrying the instance's label: containers, images and volumes.
func (e engine) left(t *testing.T) []string {
	t.Helper()
	return e.leftBy(t, e.labelled(), func(string) bool { return true })
}

// leftInFamily is everything of every kill gate instance: killInstance's and each kill
// scenario's own.
func (e engine) leftInFamily(t *testing.T) []string {
	t.Helper()
	return e.leftBy(t, labelFilter(instanceLabel), killFamily)
}

func (e engine) leftBy(t *testing.T, filter string, ours func(instance string) bool) []string {
	t.Helper()
	var out []string
	for _, c := range e.containersBy(t, filter) {
		if ours(c.Labels[instanceLabel]) {
			out = append(out, "container "+strings.Join(c.Names, ","))
		}
	}
	for _, i := range e.imagesBy(t, filter) {
		if ours(i.Labels[instanceLabel]) {
			out = append(out, "image "+i.ID)
		}
	}
	for _, v := range e.volumesBy(t, filter) {
		if ours(v.Labels[instanceLabel]) {
			out = append(out, "volume "+v.Name)
		}
	}
	return out
}

// events are the engine's events about the instance's objects between since and a second
// from now: from its live log when it keeps one, else from the engine's history. The text is
// why the row they judge is not judged, or empty.
func (e engine) events(t *testing.T, since time.Time) ([]dockerEvent, string) {
	t.Helper()
	if e.log != nil {
		return e.log.since(t, since)
	}
	// The engine takes instants to the nanosecond, so the window starts exactly when the
	// Intent was sent and the setup's own events stay out of it.
	out, err := e.history(since, time.Now().Add(time.Second), e.labelled())
	if err != nil {
		t.Fatal(err)
	}
	return out, ""
}

// history reads the events the engine keeps from from to until, those filter passes, or
// every caller's when filter is empty.
func (e engine) history(from, until time.Time, filter string) ([]dockerEvent, error) {
	path := fmt.Sprintf("/events?since=%d.%09d&until=%d.%09d", from.Unix(), from.Nanosecond(), until.Unix(), until.Nanosecond())
	if filter != "" {
		path += "&filters=" + filter
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://docker/v1.56"+path, nil)
	if err != nil {
		return nil, err
	}
	response, err := e.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		return nil, fmt.Errorf("GET /events: %d %s", response.StatusCode, body)
	}
	var out []dockerEvent
	decoder := json.NewDecoder(response.Body)
	for decoder.More() {
		var event dockerEvent
		if err := decoder.Decode(&event); err != nil {
			return nil, fmt.Errorf("an engine event: %w", err)
		}
		out = append(out, event)
	}
	return out, nil
}

// sweep removes every container, image and volume of the engine's instance, by its label and
// its name prefix, and nothing else: a kill scenario's sweep leaves the scenarios beside it.
func (e engine) sweep(t *testing.T) {
	t.Helper()
	e.sweepBy(t, e.labelled(), func(instance string) bool { return instance == e.instance })
}

// sweepFamily removes every object of every kill gate instance, as the sweep of each would:
// what an earlier run left, before any scenario of this one starts, and what this run left,
// at its end.
func (e engine) sweepFamily(t *testing.T) {
	t.Helper()
	e.sweepBy(t, labelFilter(instanceLabel), killFamily)
}

func (e engine) sweepBy(t *testing.T, filter string, ours func(instance string) bool) {
	t.Helper()
	for _, c := range e.containersBy(t, filter) {
		if owned(ours, c.Labels[instanceLabel], c.Names...) {
			if err := e.do(http.MethodDelete, "/containers/"+c.ID+"?force=true&v=true", nil); err != nil {
				t.Errorf("remove %v: %v", c.Names, err)
			}
		}
	}
	for _, i := range e.imagesBy(t, filter) {
		if ours(i.Labels[instanceLabel]) {
			if err := e.do(http.MethodDelete, "/images/"+i.ID, nil); err != nil {
				t.Errorf("remove %s: %v", i.ID, err)
			}
		}
	}
	for _, v := range e.volumesBy(t, filter) {
		if owned(ours, v.Labels[instanceLabel], v.Name) {
			if err := e.do(http.MethodDelete, "/volumes/"+url.PathEscape(v.Name), nil); err != nil {
				t.Errorf("remove %s: %v", v.Name, err)
			}
		}
	}
}

// dockerLiveLock is the file every live Docker gate holds for its whole run: the gates share
// killInstance's container names and label, and the kill gate's scenarios share the engine,
// so a second run waits for the first.
var dockerLiveLock = filepath.Join(os.TempDir(), "sw-docker-live-gate.lock")

// lockDockerLive takes the live Docker gates' exclusive lock.
func lockDockerLive(t *testing.T) {
	t.Helper()
	lockLive(t, dockerLiveLock)
}

// lockLive takes a live gate's exclusive lock at path, waiting while another run holds it,
// and releases it when the test ends. The kernel drops the lock if the process dies.
func lockLive(t *testing.T, path string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- a fixed name in the system temporary directory.
	if err != nil {
		t.Fatalf("the live gate's lock %s: %v", path, err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Logf("another live gate holds %s: waiting for it to end", path)
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatalf("the live gate's lock %s: %v", path, err)
		}
	}
	t.Cleanup(func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	})
}

// truth is what the engine shows about one machine over one run.
type truth struct {
	containers int
	status     string
	actions    map[string]int
	captures   int
	// unjudged is why the events cannot judge the row, or empty.
	unjudged string
}

func (e engine) truthOf(t *testing.T, machine string, since time.Time) truth {
	t.Helper()
	name := e.prefix() + machine
	out := truth{actions: map[string]int{}}
	for _, c := range e.containers(t) {
		for _, n := range c.Names {
			if n == "/"+name {
				out.containers++
				out.status = c.State
			}
		}
	}
	events, unjudged := e.events(t, since)
	out.unjudged = unjudged
	for _, event := range events {
		if event.Type == "container" && event.Actor.Attributes["name"] == name {
			out.actions[event.Action]++
		}
	}
	for _, i := range e.images(t) {
		if i.Labels["dev.fairlycertain.somewhere.resource"] == machine && i.Labels["dev.fairlycertain.somewhere.capture"] != "" {
			out.captures++
		}
	}
	return out
}

func (tr truth) String() string {
	keys := make([]string, 0, len(tr.actions))
	for k := range tr.actions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := []string{fmt.Sprintf("containers %d", tr.containers)}
	if tr.status != "" {
		parts = append(parts, tr.status)
	}
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, tr.actions[k]))
	}
	if tr.captures > 0 {
		parts = append(parts, fmt.Sprintf("captures %d", tr.captures))
	}
	return strings.Join(parts, ", ")
}

// world writes the harness's world for the next start.
func world(t *testing.T, h *gates.Harness, value map[string]any) {
	t.Helper()
	text, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.Home, worldFile), text, 0o600); err != nil {
		t.Fatal(err)
	}
}

// boundary is one boundary the harness recorded.
type boundary struct {
	Operation   string `json:"operation"`
	Capability  string `json:"capability"`
	Key         string `json:"key"`
	After       string `json:"after"`
	Seq         uint64 `json:"seq"`
	Transaction uint64 `json:"transaction"`
}

func boundariesPath(h *gates.Harness) string {
	return filepath.Join(filepath.Dir(h.Store), "harness-boundaries.jsonl")
}

func recorded(t *testing.T, h *gates.Harness) []boundary {
	t.Helper()
	data, err := os.ReadFile(boundariesPath(h))
	if err != nil {
		t.Fatal(err)
	}
	var out []boundary
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var b boundary
		if line != "" && json.Unmarshal([]byte(line), &b) == nil {
			out = append(out, b)
		}
	}
	return out
}

// killDriver drives one daemon over the run, with each capability's input schema read once.
type killDriver struct {
	t       *testing.T
	h       *gates.Harness
	engine  engine
	schemas map[string]string
	rows    []killRow
	// others is a line the record ends with: what the run found of resources it never touched.
	others string
	// sent is every Operation an Intent of the run was answered with.
	sent []string
	// metric names the run's scorecard lines, such as durability.docker_kill; none without.
	metric string
	// stop is the live gate's early end: every Intent checks it first, so a stopped gate ends
	// before its next step and runs its cleanups. None outside a live gate.
	stop *liveStop
	// breaches are those the daemons printed, of which judged are on a row; daemon is the
	// death of the row that started the running daemon, read how much of its standard error
	// is read, and current the row that runs.
	breaches        []killBreach
	judged, read    int
	daemon, current string
}

// standing answers the ownership View's standing of machine and whether it is the end the
// scenario leaves: confirmed, or for a delete no row at all.
func (d *killDriver) dockerStanding(s killScenario, machine string, from time.Time) (time.Duration, bool) {
	return awaitStanding(from, func() string { return d.ownership(machine) }, func(standing string) bool {
		if s.deletes() {
			return standing == "no row"
		}
		return strings.HasPrefix(standing, "confirmed ")
	})
}

// killRow is one kill's record: what died where, what the journal held, how Forge ended and
// what the engine shows.
type killRow struct {
	Scenario   string `json:"scenario"`
	Capability string `json:"capability"`
	Death      string `json:"death"`
	Journal    string `json:"journal"`
	Outcome    string `json:"outcome"`
	Ownership  string `json:"ownership"`
	Engine     string `json:"engine"`
	Verdict    string `json:"verdict"`
	// SettledMs and ConfirmedMs are the row's restart to observation (unit M1): from the
	// daemon's death, or with an answer lost from the Intent, to the Operation settled and to
	// the ownership View showing the machine's standing, -1 when it never showed it.
	SettledMs   int64 `json:"settled_ms,omitempty"`
	ConfirmedMs int64 `json:"confirmed_ms,omitempty"`
}

func (d *killDriver) schema(capability string) string {
	if s, ok := d.schemas[capability]; ok {
		return s
	}
	s := schemaIn(d.t, d.h, capability)
	d.schemas[capability] = s
	return s
}

// send posts the Intent and answers the Operation's ID, or none when the daemon died first.
func (d *killDriver) send(key, capability string, arguments map[string]any) (string, error) {
	d.stop.check()
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		d.t.Fatal(err)
	}
	status, data, err := d.h.Do(http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": capability,
		"schema": d.schema(capability), "authority": daemonID(d.t, d.h),
		"arguments": arguments, "payload_digest": digest,
	})
	if err != nil {
		return "", err
	}
	if status != http.StatusAccepted && status != http.StatusOK {
		return "", fmt.Errorf("%s: %d %s", capability, status, data)
	}
	id := operationID(d.t, data)
	d.sent = append(d.sent, id)
	return id, nil
}

// settle waits until the Operation settles and answers it.
func (d *killDriver) settle(id string) contract.Operation {
	var op contract.Operation
	if !wait.ForEvery(3*time.Minute, 50*time.Millisecond, func() bool {
		op = operationByID(d.t, d.h, id)
		return !unsettled(op.State)
	}) {
		d.t.Fatalf("%s did not settle in 3 minutes: %s", id, op.State)
	}
	return op
}

// run sends capability under key on a live daemon and waits for it to settle.
func (d *killDriver) run(key, capability string, arguments map[string]any) contract.Operation {
	id, err := d.send(key, capability, arguments)
	if err != nil {
		d.t.Fatalf("%s: %v", capability, err)
	}
	return d.settle(id)
}

func (d *killDriver) restart(value map[string]any) {
	world(d.t, d.h, value)
	d.collect()
	d.started(d.current)
	d.h.Restart()
}

// ownership is the ownership View's row for the machine, as text.
func (d *killDriver) ownership(machine string) string {
	// The default 16 KiB budget cuts confirmed rows once the run has made many machines.
	status, data, err := d.h.Do(http.MethodGet, "/v1/views/ownership?rows=1000&bytes=1048576", nil)
	var view struct {
		Rows []map[string]any `json:"rows"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &view) != nil {
		d.t.Fatalf("the ownership View: %d %v %s", status, err, data)
	}
	for _, row := range view.Rows {
		if fmt.Sprint(row["resource"]) == "docker/"+machine {
			owner, _ := row["owner"].(map[string]any)
			return fmt.Sprintf("%v owner %v", row["standing"], owner["operation"])
		}
	}
	return "no row"
}

// journalOf is the kinds of the effect's journal entries, in order, with each lookup's
// disposition, where the provider is asked: the Operation's own, or for a create its machine
// stage's and then its start's, the two children K1 phase 3 makes of it.
func (d *killDriver) journalOf(op contract.Operation) string {
	machine := childID(op, "machine")
	if machine == "" {
		return d.entriesOf(op.ID)
	}
	journal := d.entriesOf(machine)
	if start := childID(op, "start"); start != "" {
		journal += " | start: " + d.entriesOf(start)
	}
	return journal
}

// entriesOf is the kinds of the Operation id's journal entries, in order, with each lookup's
// disposition.
func (d *killDriver) entriesOf(id string) string {
	stream := openEvents(d.t, d.h, "/v1/operations/"+id+"/events")
	var kinds []string
	for {
		e := stream.next(d.t, 5*time.Second)
		var entry struct {
			Kind        string `json:"kind"`
			Disposition string `json:"disposition"`
		}
		if json.Unmarshal([]byte(e.data), &entry) != nil || entry.Kind == "" {
			continue
		}
		if entry.Disposition != "" {
			kinds = append(kinds, entry.Kind+"("+entry.Disposition+")")
		} else {
			kinds = append(kinds, entry.Kind)
		}
		if entry.Kind == "settled" {
			return strings.Join(kinds, " ")
		}
	}
}

// died is how the last process died, from its log: the harness's own SIGKILL names where.
func (d *killDriver) died(before int) string {
	data, err := os.ReadFile(d.h.Log)
	if err != nil || len(data) < before {
		return "no log"
	}
	for _, line := range strings.Split(string(data[before:]), "\n") {
		if strings.Contains(line, "harness.die") {
			return line
		}
	}
	return "no harness.die line"
}

func (d *killDriver) logSize() int {
	info, err := os.Stat(d.h.Log)
	if err != nil {
		return 0
	}
	return int(info.Size())
}

// killScenario is one capability the gate kills, with the state it starts from and what the
// engine must show once its Operation has settled.
type killScenario struct {
	name       string
	capability string
	// The capabilities whose boundaries count: the Operation's own and its children's.
	counted []string
	// The effect capabilities whose provider answers an answer death follows, one death each:
	// for a create, its machine stage's and its start's.
	answered []string
	// setup brings machine to the state the scenario starts from and answers the Intent's
	// arguments.
	setup func(d *killDriver, machine string) map[string]any
	// effect is the engine action the write makes once, and the container status after it;
	// a capture counts images instead.
	action string
	status string
	// also is every other engine action the write makes exactly once: a create's start, and
	// a forced delete's stop of a running machine.
	also []string
	// The engine requests inside the provider's call a death follows or an answer is lost
	// at. Each must reach the scenario's own end.
	engine []enginePoint
	// verify reads what else the scenario's end must show, once its Operation has settled,
	// and answers each problem it finds. Track D's revert, fork and retire have one.
	verify func(d *killDriver, machine string, op contract.Operation) []string
	// files are written under the daemon's home beside the configuration, such as track D's
	// pools.yaml, given the scenario's instance, and approvals replaces the harness's saved
	// approvals when set.
	files     func(instance string) map[string]string
	approvals string
	// boundaries is how many its dry run counted in the whole run of 14 November 2026
	// (5857d0c7), which orders and plans the run before any daemon starts. A live run counts
	// again and notes a difference. sample is which of them this pass runs.
	boundaries int
	sample     killSample
}

// options are the harness's for the scenario, serving instance.
func (s killScenario) options(instance string) gates.Options {
	files := map[string]string{worldFile: "{}"}
	if s.files != nil {
		for path, text := range s.files(instance) {
			files[path] = text
		}
	}
	o := gates.Options{Config: killConfigFor(instance), DockerBundle: true, Files: files}
	if s.approvals != "" {
		approvals := s.approvals
		o.Approvals = &approvals
	}
	return o
}

// poolApprovals lets the person run the machines family's writes and a pool's.
const poolApprovals = "- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n" +
	"- {principal: \"*@*\", action: \"pool.*\", resources: [\"*\"], scope: user}\n"

// fillPools is a pools.yaml with a pool of one member on instance for every machine name the
// scenario called name runs a kill on, each made from the machine of the pool's own name.
func fillPools(name, instance string) string {
	var b strings.Builder
	b.WriteString("pools:\n")
	add := func(suffix string) {
		pool := name + "-" + suffix
		fmt.Fprintf(&b, "  - {name: %s, instance: %s, source: docker/%s, size: 1}\n", pool, instance, pool)
	}
	add("dry")
	add("answer")
	for n := 0; n < 10; n++ {
		for _, kind := range []string{"answer", "engine", "lost", "process"} {
			add(fmt.Sprintf("%s-%d", kind, n))
		}
	}
	for n := 1; n <= 400; n++ {
		add(fmt.Sprint(n))
	}
	return b.String()
}

// enginePoint is one engine request inside a provider call. A death after its answer, and its
// answer lost, must each reach the scenario's own end. For a create, the container is made in
// the machine stage and started in the start child (K1 phase 3), so a death between the two
// leaves the machine stopped under the stage's attempt and the start child starts it.
type enginePoint struct {
	method, path string
}

// expectation is what the engine must show once a run has settled: the container's status,
// and how often each action happened. A succeeded Operation shows each count exactly; any
// other shows at most each.
type expectation struct {
	status string
	counts map[string]int
}

// expected is the scenario's own end: its action once and its status. A scenario with no
// container action, such as a retire, counts none.
func (s killScenario) expected() expectation {
	counts := map[string]int{}
	if s.action != "" {
		counts[s.action] = 1
	}
	for _, action := range s.also {
		counts[action] = 1
	}
	return expectation{status: s.status, counts: counts}
}

// deletes says whether the scenario ends the machine, so its verdict wants the container gone
// and the ownership row gone with it.
func (s killScenario) deletes() bool { return s.capability == "machine.delete.v1" }

func machineArg(machine string) map[string]any { return map[string]any{"machine": "docker/" + machine} }

func (d *killDriver) made(machine string) {
	if op := d.run("setup-create-"+machine, "machine.create.v1", machineArg(machine)); op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("setup: create %s ended %s: %s", machine, op.State, d.why(op))
	}
}

// why is the error each Operation in op's tree recorded, so a setup step that fails names
// what failed, not only its state.
func (d *killDriver) why(op contract.Operation) string {
	var errs []string
	var walk func(op contract.Operation, depth int)
	walk = func(op contract.Operation, depth int) {
		if op.Result != nil {
			if e, ok := (*op.Result)["error"]; ok {
				errs = append(errs, fmt.Sprintf("%s %s %s: %v", op.Capability, op.ID, op.State, e))
			}
		}
		if op.Children == nil || depth >= 3 {
			return
		}
		for _, child := range *op.Children {
			if child.ID != nil {
				walk(operationByID(d.t, d.h, *child.ID), depth+1)
			}
		}
	}
	walk(op, 0)
	if len(errs) == 0 {
		return "no error recorded"
	}
	return strings.Join(errs, "; ")
}

func (d *killDriver) stopped(machine string) {
	d.made(machine)
	if op := d.run("setup-stop-"+machine, "machine.stop.v1", machineArg(machine)); op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("setup: stop %s ended %s: %s", machine, op.State, d.why(op))
	}
}

// captured answers a sealed capture of a stopped machine, whose source is then deleted, so a
// restore depends on neither.
func (d *killDriver) captured(machine string) string {
	source := machine + "-src"
	d.stopped(source)
	op := d.run("setup-checkpoint-"+source, "machine.checkpoint.v1", machineArg(source))
	if op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("setup: checkpoint %s ended %s: %s", source, op.State, d.why(op))
	}
	seal := sealOf(d.t, d.h, op.ID)
	capture, _ := seal["capture"].(map[string]any)
	inner, _ := capture["capture"].(map[string]any)
	image, _ := inner["image"].(string)
	if image == "" {
		d.t.Fatalf("setup: the seal names no capture image: %v", seal)
	}
	if op := d.run("setup-delete-"+source, "machine.delete.v1", map[string]any{"machine": "docker/" + source, "force": true}); op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("setup: delete %s ended %s: %s", source, op.State, d.why(op))
	}
	return image
}

var killScenarios = []killScenario{
	{
		name: "create", boundaries: 32, capability: "machine.create.v1",
		counted:  []string{"machine.create.v1", "machine.stage.machine.v1", "machine.start.v1"},
		answered: []string{"machine.stage.machine.v1", "machine.start.v1"},
		setup:    func(_ *killDriver, machine string) map[string]any { return machineArg(machine) },
		action:   "create", status: "running", also: []string{"start"},
		engine: []enginePoint{
			{method: "POST", path: "/containers/create"},
			{method: "POST", path: "/start"},
		},
	},
	{
		name: "restore", boundaries: 32, capability: "machine.create.v1",
		counted:  []string{"machine.create.v1", "machine.stage.machine.v1", "machine.start.v1"},
		answered: []string{"machine.stage.machine.v1", "machine.start.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			return map[string]any{"machine": "docker/" + machine, "from": d.captured(machine)}
		},
		action: "create", status: "running", also: []string{"start"},
		engine: []enginePoint{
			{method: "POST", path: "/containers/create"},
			{method: "POST", path: "/start"},
		},
	},
	{
		name: "start", boundaries: 7, capability: "machine.start.v1",
		counted: []string{"machine.start.v1"}, answered: []string{"machine.start.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.stopped(machine)
			return machineArg(machine)
		},
		action: "start", status: "running",
		engine: []enginePoint{{method: "POST", path: "/start"}},
	},
	{
		name: "stop", boundaries: 7, capability: "machine.stop.v1",
		counted: []string{"machine.stop.v1"}, answered: []string{"machine.stop.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.made(machine)
			return machineArg(machine)
		},
		action: "stop", status: "exited",
		engine: []enginePoint{{method: "POST", path: "/stop"}},
	},
	{
		name: "checkpoint", boundaries: 7, capability: "machine.checkpoint.v1",
		counted: []string{"machine.checkpoint.v1"}, answered: []string{"machine.checkpoint.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.stopped(machine)
			return machineArg(machine)
		},
		action: "commit", status: "exited",
		engine: []enginePoint{{method: "POST", path: "/commit"}},
	},
	{
		name: "delete", boundaries: 7, capability: "machine.delete.v1",
		counted: []string{"machine.delete.v1"}, answered: []string{"machine.delete.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.stopped(machine)
			return machineArg(machine)
		},
		action: "destroy", status: "",
		engine: []enginePoint{{method: "DELETE", path: "/containers/"}},
	},
	{
		// A forced delete of a running machine (K1 phase 3, decision 5): the family stops it
		// through the lifecycle inside the delete's own effect, then the allocator deletes it.
		// The answer death follows the stop's answer, between the two steps, since both run
		// under the delete's context.
		name: "delete-running", boundaries: 7, capability: "machine.delete.v1",
		counted: []string{"machine.delete.v1"}, answered: []string{"machine.delete.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.made(machine)
			return map[string]any{"machine": "docker/" + machine, "force": true}
		},
		action: "destroy", status: "", also: []string{"stop"},
		engine: []enginePoint{
			{method: "POST", path: "/stop"},
			{method: "DELETE", path: "/containers/"},
		},
	},
	// Track D, D1: a revert of a stopped machine to its last seal. The revert stage makes a
	// container from the capture under a staging name, removes the old one and renames the
	// new one to the machine's name.
	{
		name: "revert", boundaries: 40, capability: "machine.revert.v1",
		counted:  []string{"machine.revert.v1", "machine.checkpoint.read.v1", "machine.stop.v1", "machine.stage.revert.v1"},
		answered: []string{"machine.stop.v1", "machine.stage.revert.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.stopped(machine)
			d.sealedCheckpoint("setup-checkpoint-"+machine, machine)
			return machineArg(machine)
		},
		action: "rename", status: "created", also: []string{"destroy"},
		engine: []enginePoint{
			{method: "POST", path: "/containers/create"},
			{method: "DELETE", path: "/containers/"},
			{method: "POST", path: "/rename"},
		},
		verify: (*killDriver).reverted,
	},
	// The same of a running machine: the revert stops it first and starts it again after.
	{
		name: "revert-running", boundaries: 51, capability: "machine.revert.v1",
		counted:  []string{"machine.revert.v1", "machine.checkpoint.read.v1", "machine.stop.v1", "machine.stage.revert.v1", "machine.start.v1"},
		answered: []string{"machine.stop.v1", "machine.stage.revert.v1", "machine.start.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.stopped(machine)
			d.sealedCheckpoint("setup-checkpoint-"+machine, machine)
			if op := d.run("setup-start-"+machine, "machine.start.v1", machineArg(machine)); op.State != contract.OperationStateSucceeded {
				d.t.Fatalf("setup: start %s ended %s: %s", machine, op.State, d.why(op))
			}
			return machineArg(machine)
		},
		action: "rename", status: "running", also: []string{"destroy", "stop", "start"},
		engine: []enginePoint{
			{method: "POST", path: "/stop"},
			{method: "POST", path: "/containers/create"},
			{method: "DELETE", path: "/containers/"},
			{method: "POST", path: "/rename"},
		},
		verify: (*killDriver).reverted,
	},
	// A fork of a stopped machine into two copies from its own checkpoint, which the fork
	// retires once both copies stand with their own identity.
	{
		name: "fork", boundaries: 156, capability: "machine.fork.v1",
		counted: []string{"machine.fork.v1", "machine.checkpoint.v1", "machine.checkpoint.read.v1", "machine.create.v1",
			"machine.stage.machine.v1", "machine.start.v1", "machine.stage.identity.v1", "machine.checkpoint.retire.v1", "machine.stage.retire.v1"},
		answered: []string{"machine.checkpoint.v1", "machine.stage.machine.v1", "machine.start.v1", "machine.stage.retire.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.stopped(machine)
			return map[string]any{"machine": "docker/" + machine, "copies": []string{machine + "-copy-a", machine + "-copy-b"}}
		},
		// The engine keeps a few hundred events for a read that starts in the past, and a fork's
		// kill run makes many, so its one commit is counted from the source's capture images.
		action: "", status: "exited",
		engine: []enginePoint{
			{method: "POST", path: "/commit"},
			{method: "POST", path: "-copy-a"},
			{method: "POST", path: "-copy-b"},
		},
		verify: (*killDriver).forked,
	},
	// A retire of an older seal: its capture's tag goes. The machine's last seal is refused
	// SW_CHECKPOINT_PINNED with nothing removed, which the setup checks each time.
	{
		name: "retire", boundaries: 29, capability: "machine.checkpoint.retire.v1",
		counted:  []string{"machine.checkpoint.retire.v1", "machine.checkpoint.read.v1", "machine.stage.retire.v1"},
		answered: []string{"machine.stage.retire.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.stopped(machine)
			older := d.sealedCheckpoint("setup-checkpoint-1-"+machine, machine)
			last := d.sealedCheckpoint("setup-checkpoint-2-"+machine, machine)
			before := d.tagged(machine)
			op := d.run("setup-retire-last-"+machine, "machine.checkpoint.retire.v1", map[string]any{"checkpoint": last})
			if !d.refusedWith(op, "SW_CHECKPOINT_PINNED") || d.tagged(machine) != before {
				d.t.Fatalf("setup: a retire of %s's last seal ended %s with %d tagged captures, not refused SW_CHECKPOINT_PINNED with %d", machine, op.State, d.tagged(machine), before)
			}
			return map[string]any{"checkpoint": older}
		},
		// The engine's untag event carries no labels, so the gate's label filter never sees it:
		// the verdict reads the captures' tags instead.
		action: "", status: "exited",
		engine: []enginePoint{{method: "DELETE", path: "/images/"}},
		verify: func(d *killDriver, machine string, op contract.Operation) []string {
			if op.State == contract.OperationStateSucceeded && d.tagged(machine) != 1 {
				return []string{fmt.Sprintf("retired with %d tagged captures, not the last seal's alone", d.tagged(machine))}
			}
			return nil
		},
	},
	// Track D, D3: a pool member's reset after its borrow, of a running member to the clean
	// checkpoint it was sealed with. The reset reads the member's grants (none here: the
	// gate configures no brokered access), then reverts it and starts it, so its engine
	// points are a running revert's.
	{
		name: "pool-reset", boundaries: 73, capability: "pool.reset.v1",
		counted: []string{"pool.reset.v1", "pool.grants.read.v1", "machine.revert.v1", "machine.checkpoint.read.v1", "machine.stop.v1",
			"machine.stage.revert.v1", "machine.start.v1"},
		answered: []string{"machine.stop.v1", "machine.stage.revert.v1", "machine.start.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.stopped(machine)
			seal := d.sealedCheckpoint("setup-checkpoint-"+machine, machine)
			if op := d.run("setup-start-"+machine, "machine.start.v1", machineArg(machine)); op.State != contract.OperationStateSucceeded {
				d.t.Fatalf("setup: start %s ended %s: %s", machine, op.State, d.why(op))
			}
			return map[string]any{"pool": "kill", "member": "docker/" + machine, "instance": d.engine.instance, "checkpoint": seal, "borrow": "kill-borrow-" + machine}
		},
		action: "rename", status: "running", also: []string{"destroy", "stop", "start"},
		engine: []enginePoint{
			{method: "POST", path: "/stop"},
			{method: "POST", path: "/containers/create"},
			{method: "DELETE", path: "/containers/"},
			{method: "POST", path: "/rename"},
		},
		verify:    (*killDriver).reverted,
		approvals: poolApprovals,
	},
	// A fill of a pool of one member from its stopped source: the fork checkpoints the source,
	// makes the member and retires its own checkpoint, then the fill stops the member, seals
	// its clean checkpoint and starts it. The verdict reads the source, which stays as it was.
	{
		name: "pool-fill", boundaries: 164, capability: "pool.fill.v1",
		counted: []string{"pool.fill.v1", "pool.fill.read.v1", "machine.fork.v1", "machine.checkpoint.v1", "machine.checkpoint.read.v1",
			"machine.create.v1", "machine.stage.machine.v1", "machine.start.v1", "machine.stage.identity.v1", "machine.checkpoint.retire.v1",
			"machine.stage.retire.v1", "machine.stop.v1"},
		answered: []string{"machine.checkpoint.v1", "machine.stage.machine.v1", "machine.start.v1", "machine.stage.retire.v1", "machine.stop.v1"},
		setup: func(d *killDriver, machine string) map[string]any {
			d.stopped(machine)
			return map[string]any{"pool": machine}
		},
		action: "", status: "exited",
		engine: []enginePoint{
			{method: "POST", path: "/commit"},
			{method: "POST", path: "/containers/create"},
			{method: "POST", path: "/stop"},
		},
		verify: (*killDriver).filled,
		files: func(instance string) map[string]string {
			return map[string]string{".config/somewhere/pools.yaml": fillPools("pool-fill", instance)}
		},
		approvals: poolApprovals,
	},
}

// filled checks a fill's end beyond the source's counts: the pool's one member stands once and
// runs, the fill names its clean checkpoint, which sealed it and whose capture is tagged, and
// no tagged capture of the source is left.
func (d *killDriver) filled(machine string, op contract.Operation) []string {
	var problems []string
	if op.State != contract.OperationStateSucceeded {
		return problems
	}
	member := machine + "-1"
	count, status := 0, ""
	for _, c := range d.engine.containers(d.t) {
		for _, n := range c.Names {
			if n == "/"+d.engine.prefix()+member {
				count++
				status = c.State
			}
		}
	}
	if count != 1 || status != "running" {
		problems = append(problems, fmt.Sprintf("%s: %d containers, %s", member, count, status))
	}
	var result struct {
		Fill struct {
			Members []struct {
				Machine    string `json:"machine"`
				Checkpoint string `json:"checkpoint"`
			} `json:"members"`
		} `json:"fill"`
	}
	if op.Result != nil {
		data, _ := json.Marshal(*op.Result)
		_ = json.Unmarshal(data, &result)
	}
	if len(result.Fill.Members) != 1 || result.Fill.Members[0].Machine != "docker/"+member || result.Fill.Members[0].Checkpoint == "" {
		problems = append(problems, fmt.Sprintf("the fill names %+v, not %s with its checkpoint", result.Fill.Members, member))
	}
	if n := d.tagged(member); n != 1 {
		problems = append(problems, fmt.Sprintf("%d tagged captures of the member, not its clean checkpoint's alone", n))
	}
	if n := d.tagged(machine); n != 0 {
		problems = append(problems, fmt.Sprintf("%d tagged captures of the source are left", n))
	}
	return problems
}

// tagged is how many of machine's captures still carry their tag.
func (d *killDriver) tagged(machine string) int {
	n := 0
	for _, i := range d.engine.images(d.t) {
		if i.Labels["dev.fairlycertain.somewhere.resource"] == machine && i.Labels["dev.fairlycertain.somewhere.capture"] != "" && i.tagged() {
			n++
		}
	}
	return n
}

// inspected is what the engine says of the container named name: its ID, image and labels,
// or an empty ID when there is none.
func (d *killDriver) inspected(name string) (id, image string, labels map[string]string) {
	var c struct {
		ID     string `json:"Id"`
		Image  string `json:"Image"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := d.engine.do(http.MethodGet, "/containers/"+name+"/json", &c); err != nil {
		d.t.Fatal(err)
	}
	return c.ID, c.Image, c.Config.Labels
}

// reverted checks a revert's end beyond the counts: no staged container is left, the
// machine's container is made from the capture the revert names, and an owner record names
// that container.
func (d *killDriver) reverted(machine string, op contract.Operation) []string {
	var problems []string
	for _, c := range d.engine.containers(d.t) {
		staged := c.Labels["dev.fairlycertain.somewhere.staging"]
		for _, n := range c.Names {
			if staged != "" && n == "/"+staged {
				problems = append(problems, "a staged container is left: "+staged)
			}
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return problems
	}
	id, image, _ := d.inspected(d.engine.prefix() + machine)
	var result struct {
		Revert struct {
			Capture string `json:"capture"`
		} `json:"revert"`
	}
	if op.Result != nil {
		data, _ := json.Marshal(*op.Result)
		_ = json.Unmarshal(data, &result)
	}
	if image != result.Revert.Capture {
		problems = append(problems, fmt.Sprintf("the container is made from %s, not the capture %s", image, result.Revert.Capture))
	}
	owned := false
	for _, v := range d.engine.volumes(d.t) {
		owned = owned || (v.Labels["dev.fairlycertain.somewhere.resource"] == machine && v.Labels["dev.fairlycertain.somewhere.container"] == id)
	}
	if !owned {
		problems = append(problems, "no owner record names the new container")
	}
	return problems
}

// forked checks a fork's end beyond the source's counts: each copy stands once and runs,
// each has its own machine ID, and no tagged capture of the source is left.
func (d *killDriver) forked(machine string, op contract.Operation) []string {
	var problems []string
	if op.State != contract.OperationStateSucceeded {
		return problems
	}
	for _, suffix := range []string{"-copy-a", "-copy-b"} {
		name := d.engine.prefix() + machine + suffix
		count, status := 0, ""
		for _, c := range d.engine.containers(d.t) {
			for _, n := range c.Names {
				if n == "/"+name {
					count++
					status = c.State
				}
			}
		}
		if count != 1 || status != "running" {
			problems = append(problems, fmt.Sprintf("%s: %d containers, %s", name, count, status))
		}
	}
	var result struct {
		Fork struct {
			Copies []struct {
				Identity struct {
					MachineID string `json:"machine_id"`
				} `json:"identity"`
			} `json:"copies"`
		} `json:"fork"`
	}
	if op.Result != nil {
		data, _ := json.Marshal(*op.Result)
		_ = json.Unmarshal(data, &result)
	}
	ids := map[string]bool{}
	for _, c := range result.Fork.Copies {
		if c.Identity.MachineID != "" {
			ids[c.Identity.MachineID] = true
		}
	}
	if len(ids) != 2 {
		problems = append(problems, fmt.Sprintf("the copies report %d distinct machine IDs: %+v", len(ids), result.Fork.Copies))
	}
	if n := d.tagged(machine); n != 0 {
		problems = append(problems, fmt.Sprintf("%d tagged captures of the source are left", n))
	}
	if tr := d.engine.truthOf(d.t, machine, time.Now()); tr.captures != 1 {
		problems = append(problems, fmt.Sprintf("%d capture images of the source, not one commit", tr.captures))
	}
	return problems
}

// judge compares Forge's outcome with the engine's truth: the write happened at most once,
// never twice, a succeeded Operation shows it happened, and nothing is lost.
func judge(s killScenario, want expectation, op contract.Operation, tr truth, ownership string) string {
	if tr.unjudged != "" {
		// Never a pass: an event the gate could not see could be a second effect.
		return "not judged: " + tr.unjudged
	}
	effects := tr.actions[s.action]
	var problems []string
	// The ownership View: a delete's owner releases the machine and its row goes; every
	// other write leaves it confirmed, or unknown and still owned.
	switch {
	case op.State == contract.OperationStateOutcomeUnknown && !strings.HasPrefix(ownership, "unknown "):
		problems = append(problems, "unknown and the ownership View shows "+ownership)
	case op.State == contract.OperationStateSucceeded && s.deletes() && ownership != "no row":
		problems = append(problems, "deleted and the ownership View shows "+ownership)
	case op.State == contract.OperationStateSucceeded && !s.deletes() && !strings.HasPrefix(ownership, "confirmed "):
		problems = append(problems, "succeeded and the ownership View shows "+ownership)
	}
	if effects > 1 {
		problems = append(problems, fmt.Sprintf("the engine shows %d %s", effects, s.action))
	}
	if s.name == "checkpoint" && tr.captures > 1 {
		problems = append(problems, fmt.Sprintf("%d capture images", tr.captures))
	}
	if s.deletes() {
		if tr.containers != 0 && op.State == contract.OperationStateSucceeded {
			problems = append(problems, "succeeded and the container stands")
		}
	} else if tr.containers != 1 {
		problems = append(problems, fmt.Sprintf("%d containers", tr.containers))
	}
	for action, count := range want.counts {
		if tr.actions[action] > count || (op.State == contract.OperationStateSucceeded && tr.actions[action] != count) {
			problems = append(problems, fmt.Sprintf("%s with %d %s, not %d", op.State, tr.actions[action], action, count))
		}
	}
	switch op.State {
	case contract.OperationStateSucceeded:
		if want.status != "" && tr.status != want.status {
			problems = append(problems, "succeeded and the container is "+tr.status)
		}
		if s.name == "checkpoint" && tr.captures != 1 {
			problems = append(problems, fmt.Sprintf("succeeded with %d captures", tr.captures))
		}
	case contract.OperationStateOutcomeUnknown:
		// Evidence only: unknown is an answer, and keeps the machine owned.
	default:
		if effects != 0 {
			problems = append(problems, fmt.Sprintf("%s and the engine shows %d %s", op.State, effects, s.action))
		}
	}
	if len(problems) == 0 {
		return "pass"
	}
	return "FAIL: " + strings.Join(problems, "; ")
}

// verdict is judge's, with what the scenario's own verify finds.
func (d *killDriver) verdict(s killScenario, want expectation, machine string, op contract.Operation, tr truth, ownership string) string {
	verdict := judge(s, want, op, tr, ownership)
	if s.verify == nil {
		return verdict
	}
	problems := s.verify(d, machine, op)
	if len(problems) == 0 {
		return verdict
	}
	if verdict == "pass" {
		return "FAIL: " + strings.Join(problems, "; ")
	}
	return verdict + "; " + strings.Join(problems, "; ")
}

// once runs one kill: setup, a start with the death armed, the Intent, the death, a plain
// start, recovery and the same key again. It answers false when the death was never
// reached, which ends the boundary count.
func (d *killDriver) once(s killScenario, want expectation, machine, death string, die map[string]any) bool {
	t := d.t
	arguments := s.setup(d, machine)
	before := d.logSize()
	d.restart(map[string]any{"die": die})
	since := time.Now()
	key := "kill-" + machine
	_, _ = d.send(key, s.capability, arguments)
	code, err := d.h.Wait(2 * time.Minute)
	died := time.Now()
	orphans := ""
	if err == nil {
		why := d.died(before)
		if !strings.Contains(why, "harness.die") || code != -1 {
			t.Errorf("%s %s: the daemon exited %d without the harness's death: %s", s.name, death, code, why)
		}
		// No process of the bundle outlives the daemon it served (K2 phase 3).
		if left := bundlesLeft(d.h.Home, 2*time.Second); len(left) != 0 {
			orphans = fmt.Sprintf("bundle processes outlived the daemon: %v", left)
		}
	}
	if err != nil {
		// The death was never reached: the Operation ran to its end. The daemon is started
		// again with no death armed, so the next scenario's setup does not reach it.
		d.restart(map[string]any{})
		op := d.settle(d.mustSend(key, s.capability, arguments))
		if op.State != contract.OperationStateSucceeded {
			t.Errorf("%s %s: the undisturbed run ended %s", s.name, death, op.State)
		}
		return false
	}
	d.restart(map[string]any{})
	op := d.settle(d.mustSend(key, s.capability, arguments))
	timing := recoveryTiming{settled: time.Since(died)}
	timing.confirmed, timing.observed = d.dockerStanding(s, machine, died)
	tr := d.engine.truthOf(t, machine, since)
	ownership := d.ownership(machine)
	row := killRow{
		Scenario: s.name, Capability: s.capability, Death: death,
		Journal: d.journalOf(op), Outcome: string(op.State),
		Ownership: ownership, Engine: tr.String(),
		Verdict: d.verdict(s, want, machine, op, tr, ownership),
	}
	if orphans != "" {
		row.Verdict = orphans + "; " + row.Verdict
	}
	timed(&row, timing)
	if row.Verdict != "pass" {
		t.Errorf("%s %s: %s (Forge %s, engine %s)", s.name, death, row.Verdict, op.State, tr)
	}
	d.rows = append(d.rows, row)
	return true
}

// bundlesLeft answers the processes of the Docker kind's bundle that run from home, waiting
// up to within for them to end: a bundle process the daemon started runs boxed from a copy
// under its home's state directory, so its command line names the home.
func bundlesLeft(home string, within time.Duration) []string {
	var left []string
	_ = wait.ForEvery(within, 100*time.Millisecond, func() bool {
		left = nil
		entries, _ := os.ReadDir("/proc")
		for _, entry := range entries {
			if _, err := strconv.Atoi(entry.Name()); err != nil {
				continue
			}
			cmdline, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
			if err != nil {
				continue
			}
			text := strings.ReplaceAll(string(cmdline), "\x00", " ")
			if strings.Contains(text, "sw-kind-docker") && strings.Contains(text, home) {
				left = append(left, entry.Name()+" "+text)
			}
		}
		return len(left) == 0
	})
	return left
}

// processKilled runs the scenario with the bundle's process killed, its whole group, once the
// engine has answered point, the daemon alive (K2 phase 3): the write's outcome is unknown, its
// lookup waits for the module host to start the process again, and the scenario's own end
// must follow, with one container.
func (d *killDriver) processKilled(s killScenario, machine, death string, point enginePoint) {
	arguments := s.setup(d, machine)
	before := d.logSize()
	d.restart(map[string]any{"die": map[string]any{"at": "process", "method": point.method, "path": point.path}})
	since := time.Now()
	op := d.run("process-"+machine, s.capability, arguments)
	timing := recoveryTiming{settled: time.Since(since)}
	timing.confirmed, timing.observed = d.dockerStanding(s, machine, since)
	tr := d.engine.truthOf(d.t, machine, since)
	ownership := d.ownership(machine)
	verdict := d.verdict(s, s.expected(), machine, op, tr, ownership)
	if !d.logged(before, "harness.process") {
		verdict = "the bundle's process was never killed; " + verdict
	}
	row := killRow{
		Scenario: s.name, Capability: s.capability,
		Death:   death,
		Journal: d.journalOf(op), Outcome: string(op.State),
		Ownership: ownership, Engine: tr.String(),
		Verdict: verdict,
	}
	timed(&row, timing)
	if row.Verdict != "pass" {
		d.t.Errorf("%s %s: %s (Forge %s, engine %s)", s.name, row.Death, row.Verdict, op.State, tr)
	}
	d.rows = append(d.rows, row)
	d.restart(map[string]any{})
}

// logged says whether the log written since before holds marker.
func (d *killDriver) logged(before int, marker string) bool {
	data, err := os.ReadFile(d.h.Log)
	if err != nil || len(data) < before {
		return false
	}
	return strings.Contains(string(data[before:]), marker)
}

// lost runs the scenario with one engine answer lost at the socket, the daemon alive: the
// kind answers an unknown outcome, the kernel asks its lookup, and the scenario's own end
// must follow.
func (d *killDriver) lost(s killScenario, machine, death string, point enginePoint) {
	arguments := s.setup(d, machine)
	d.restart(map[string]any{"lose": map[string]any{"method": point.method, "path": point.path}})
	since := time.Now()
	op := d.run("lost-"+machine, s.capability, arguments)
	timing := recoveryTiming{settled: time.Since(since)}
	timing.confirmed, timing.observed = d.dockerStanding(s, machine, since)
	tr := d.engine.truthOf(d.t, machine, since)
	ownership := d.ownership(machine)
	row := killRow{
		Scenario: s.name, Capability: s.capability,
		Death:   death,
		Journal: d.journalOf(op), Outcome: string(op.State),
		Ownership: ownership, Engine: tr.String(),
		Verdict: d.verdict(s, s.expected(), machine, op, tr, ownership),
	}
	timed(&row, timing)
	if row.Verdict != "pass" {
		d.t.Errorf("%s %s: %s (Forge %s, engine %s)", s.name, row.Death, row.Verdict, op.State, tr)
	}
	d.rows = append(d.rows, row)
	d.restart(map[string]any{})
}

func (d *killDriver) mustSend(key, capability string, arguments map[string]any) string {
	id, err := d.send(key, capability, arguments)
	if err != nil {
		d.t.Fatalf("the same key again: %v", err)
	}
	return id
}

// dry runs the scenario undisturbed with every boundary recorded, and answers how many
// boundaries of its counted capabilities its Operation reaches.
func (d *killDriver) dry(s killScenario) int {
	machine := s.name + "-dry"
	arguments := s.setup(d, machine)
	_ = os.Remove(boundariesPath(d.h))
	d.restart(map[string]any{"record_boundaries": true})
	op := d.run("dry-"+machine, s.capability, arguments)
	if op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("the dry run of %s ended %s: %s", s.name, op.State, d.why(op))
	}
	count := 0
	for _, b := range recorded(d.t, d.h) {
		for _, c := range s.counted {
			if b.Capability == c {
				count++
				d.t.Logf("%s boundary %d: %s after %s (seq %d, transaction %d)", s.name, count, b.Capability, b.After, b.Seq, b.Transaction)
			}
		}
	}
	return count
}

func TestTheDockerKindSurvivesARealKillAtEveryBoundary(t *testing.T) {
	if os.Getenv("SOMEWHERE_DOCKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_DOCKER_LIVE=1 runs the live kill gate against this host's Docker engine")
	}
	stop := startLiveStop(t)
	lockDockerLive(t)
	e := newEngine()
	ownEngine(t, stop, e)
	plan, tested := planKillRun(t, e)
	results := make([]killResult, len(plan.scenarios))
	// The record is written however the run ends, after every scenario's subtest and before
	// the engine is swept, and a cut whose every scenario has now passed whole closes.
	t.Cleanup(func() {
		plan.record(t, results, stop)
		if closed, err := closeCut(plan.passes, tested); err != nil {
			t.Errorf("the cut marker: %v", err)
		} else if closed {
			t.Log("every scenario has passed whole with these binaries: the cut is closed, and the next run samples")
		}
	})
	plan.each(t, results, func(t *testing.T, p killPlanned[killScenario], result *killResult) {
		t.Helper()
		runKillScenario(t, stop.forTest(t), e, plan, p, result)
	})
}

// runKillScenario runs one scenario's kills on a daemon and an engine scope of its own, and
// leaves its rows in result as each is judged, so a scenario that ends early keeps what it
// judged. Once every row passes it writes the scenario's pass record.
func runKillScenario(t *testing.T, stop *liveStop, base engine, plan dockerPlan, p killPlanned[killScenario], result *killResult) {
	t.Helper()
	s := p.scenario
	stop.check()
	result.started = true
	if err := startScenario(plan.passes, s); err != nil {
		t.Fatalf("the pass record of %s: %v", s.name, err)
	}
	instance := scenarioInstance(s.name)
	e := base.scoped(instance)
	// Registered first, so it runs last: the scenario's own objects go once its daemon is
	// dead, whether it finished or ended on a failure.
	t.Cleanup(func() { e.sweep(t) })
	e.log = e.follow(t)
	h := gates.Start(t, s.options(instance))
	d := &killDriver{t: t, h: h, engine: e, schemas: map[string]string{}, metric: "durability.docker_kill", stop: stop, daemon: "the dry run", current: "the dry run"}
	t.Cleanup(func() {
		// A breach read only now fails the row whose daemon printed it, and takes away a pass
		// record this run wrote.
		judged := d.judged
		d.collect()
		if d.judgeBreaches(s); d.judged > judged {
			if err := dropPass(plan.passes, s.name, plan.run); err != nil {
				t.Errorf("the pass record of %s: %v", s.name, err)
			}
		}
		result.rows = d.rows
		if t.Failed() {
			d.h.Keep()
		}
	})
	total := d.dry(s)
	t.Logf("%s: %d boundaries", s.name, total)
	if total != s.boundaries {
		result.notes = fmt.Sprintf("its dry run counted %d boundaries, and the plan %d (killScenario.boundaries). ", total, s.boundaries)
	}
	steps := d.steps(s, total)
	if s.sample.every != 0 {
		result.notes += fmt.Sprintf("Sampled: %d of %d boundaries, remainder %d of %d; this pass does not stand for a cut.",
			len(s.sample.boundaries(total)), total, s.sample.remainder, s.sample.every)
	}
	for i, step := range steps {
		steps[i].run = func() {
			stop.check()
			d.current = step.death
			step.run()
			d.judgeBreaches(s)
		}
	}
	result.stopped, result.notRun = runRows(steps, t.Failed)
	// The last daemon is read before the record: a breach it printed keeps the pass away.
	d.collect()
	d.judgeBreaches(s)
	e.sweep(t)
	result.rows, result.complete, result.stopped = d.rows, result.stopped == "", endedAt(d.rows, result.stopped)
	judgedDocker(t, plan, p, d, result.notes)
}

// steps are the scenario's rows in order: a kill at each boundary its sample runs of the dry
// run's total, after each listed answer, and three at each engine point.
func (d *killDriver) steps(s killScenario, total int) []killStep {
	var steps []killStep
	for _, n := range s.sample.boundaries(total) {
		death := fmt.Sprintf("boundary %d of %d", n, total)
		steps = append(steps, killStep{death, func() {
			if !d.once(s, s.expected(), fmt.Sprintf("%s-%d", s.name, n), death, map[string]any{"at": "boundary", "capabilities": s.counted, "nth": n}) {
				d.t.Errorf("%s: boundary %d of the dry run's %d was never reached", s.name, n, total)
			}
		}})
	}
	for i, capability := range s.answered {
		machine, death := s.name+"-answer", "after the answer, before the receipt"
		if len(s.answered) > 1 {
			machine = fmt.Sprintf("%s-answer-%d", s.name, i)
			death = "after the " + capability + " answer, before its receipt"
		}
		steps = append(steps, killStep{death, func() {
			d.once(s, s.expected(), machine, death, map[string]any{"at": "answer", "capability": capability})
		}})
	}
	for i, point := range s.engine {
		what := point.method + " " + point.path
		answered, lost, process := "after the engine answered "+what, "none: the answer to "+what+" lost", "the bundle's process, after the engine answered "+what
		steps = append(steps, killStep{answered, func() {
			if !d.once(s, s.expected(), fmt.Sprintf("%s-engine-%d", s.name, i), answered, map[string]any{"at": "engine_answer", "method": point.method, "path": point.path}) {
				d.t.Errorf("%s: the engine never answered %s", s.name, what)
			}
		}}, killStep{lost, func() { d.lost(s, fmt.Sprintf("%s-lost-%d", s.name, i), lost, point) }},
			killStep{process, func() { d.processKilled(s, fmt.Sprintf("%s-process-%d", s.name, i), process, point) }})
	}
	return steps
}

// ownEngine sweeps the gate's leftovers from an earlier run, its daemons first, then has the
// gate own every object on the engine of every kill gate instance: killInstance's and each
// kill scenario's, by label and name prefix. The cleanup sweeps them, a stopped gate
// included, and fails on any left.
func ownEngine(t *testing.T, stop *liveStop, e engine) {
	t.Helper()
	endOrphans(t)
	e.sweepFamily(t)
	stop.own("every container, image and volume labelled "+killInstance+" or "+killInstance+"-<scenario> and named with its instance's prefix", func() bool {
		e.sweepFamily(t)
		if left := e.leftInFamily(t); len(left) != 0 {
			t.Errorf("left on the engine: %v", left)
			return false
		}
		return true
	})
}

// endOrphans kills each forged-harness an earlier run left serving a kill gate instance, and
// removes its home. A go test that reaches its -timeout exits without its cleanups, so the
// daemon it started last lives on under init with its Docker bundle, and acts on the engine
// beside the next run's daemons: the 180-minute timeout of 14 November left one that served
// forge-docker-test-kill through the next full run. Every live Docker gate takes the lock
// before this, so a harness serving such an instance that is not this process's child is a
// leftover: the kill gate's scenarios run beside each other, but all of them are this
// process's children, and this runs before the first starts. Without /proc (macOS) there is nothing to read and nothing is done.
func endOrphans(t *testing.T) {
	t.Helper()
	binary := os.Getenv("SOMEWHERE_SWD_HARNESS")
	entries, err := os.ReadDir("/proc")
	if binary == "" || err != nil {
		return
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline")) // #nosec G304 -- a process's command line under /proc.
		if err != nil {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		if args[0] != binary || parentOf(pid) == os.Getpid() {
			continue
		}
		config := ""
		for i, arg := range args[:len(args)-1] {
			if arg == "--config" {
				config = args[i+1]
			}
		}
		text, err := os.ReadFile(config) // #nosec G304 -- the configuration a leftover harness was started with.
		if err != nil || !servesKillFamily(string(text)) {
			continue
		}
		t.Logf("an earlier run left forged-harness %d serving a kill gate instance (%s): killing it", pid, config)
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			t.Fatalf("kill the leftover forged-harness %d: %v", pid, err)
		}
		_ = wait.ForEvery(10*time.Second, 50*time.Millisecond, func() bool {
			_, err := os.Stat(filepath.Join("/proc", entry.Name()))
			return err != nil
		})
	}
	removeLeftHomes(t)
}

// removeLeftHomes removes every harness home under the temporary directory whose
// configuration serves a kill gate instance. A run that reaches its -timeout, or is killed,
// runs none of its cleanups, and its homes, about 320 MB each, stayed in /tmp until a run
// filled the user's quota there (F187). Every live Docker gate holds the lock and its
// leftover daemons are ended before this, so each such home is a leftover; a home an earlier
// run kept for diagnosis goes with them.
func removeLeftHomes(t *testing.T) {
	t.Helper()
	homes, _ := filepath.Glob(filepath.Join(os.TempDir(), "fg*"))
	for _, home := range homes {
		text, err := os.ReadFile(filepath.Join(home, ".config", "somewhere", "forge.yaml")) // #nosec G304 -- a harness home under the temporary directory.
		if err != nil || !servesKillFamily(string(text)) {
			continue
		}
		t.Logf("an earlier run left the daemon home %s: removing it", home)
		if err := os.RemoveAll(home); err != nil {
			t.Errorf("remove the leftover home %s: %v", home, err)
		}
	}
}

// parentOf is the parent process ID /proc/<pid>/stat names, or 0.
func parentOf(pid int) int {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)) // #nosec G304 -- a process's status under /proc.
	if err != nil {
		return 0
	}
	// The name in parentheses may hold spaces; the state and the parent follow its last ')'.
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	if len(fields) < 2 {
		return 0
	}
	parent, _ := strconv.Atoi(fields[1])
	return parent
}

// rowsTable is the kill rows as the record's table, with how many of them failed. column
// names the provider's own truth.
func rowsTable(rows []killRow, column string) (string, int) {
	var table strings.Builder
	fmt.Fprintf(&table, "| Scenario | Death | Journal after recovery | Forge | Ownership | %s | Settled | Standing shown | Verdict |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n", column)
	failed := 0
	for _, r := range rows {
		if r.Verdict != "pass" {
			failed++
		}
		fmt.Fprintf(&table, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", r.Scenario, r.Death, r.Journal, r.Outcome, r.Ownership, r.Engine, ms(r.SettledMs), ms(r.ConfirmedMs), r.Verdict)
	}
	return table.String(), failed
}
