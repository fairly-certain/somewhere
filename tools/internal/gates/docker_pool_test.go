package gates_test

// Pools on the live engine (checkpoints-grants-pools.md, "Phase D3: pools"): a forged-harness
// with one Docker instance, access.yaml naming a local HTTPS stand-in for GitLab, and
// pools.yaml naming a pool of two members made from a seed machine. The rows are the design's
// gate, as the Docker kind can show it:
//
//   - a delegated agent run borrows a warm member within seconds, and the member runs and
//     answers a command (the stack itself needs a managed guest);
//   - two runs never hold one member, before and after a daemon restart;
//   - the run is granted GitLab for its member and clones through the broker, then returns it;
//   - the member is reset: its grant revoked, its files back at its clean checkpoint, and a
//     request from it refused;
//   - a second run borrows the reset member and finds the same starting state as the first;
//   - a run whose delegation ends returns its member with no client connected and nothing
//     waiting on the Lease.
//
// It runs only with SOMEWHERE_DOCKER_LIVE=1, from make live-docker-pool, under the live
// Docker gates' lock, and touches only containers, images and volumes labelled with its own
// instance, and the guest image the brokered access gate builds.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

const (
	poolInstance = "forge-docker-test-pool"
	poolPrefix   = "forge-docker-test-pool-"
	poolLabel    = "dev.fairlycertain.somewhere.instance=" + poolInstance
)

const poolGateApprovals = `- {principal: "*@*", action: "machine.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "access.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "pool.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "kernel.delegation.grant.*", resources: ["*"], scope: user}
- {principal: "agent:*", action: "pool.*", resources: ["*"], scope: user}
- {principal: "agent:*", action: "access.*", resources: ["*"], scope: user}
`

const poolCeiling = `layer: ceiling
version: 1
statements:
  - {id: pool-run, when: {action: ["pool.borrow.v1", "pool.return.v1", "access.grant.v1"]}, effect: allow}
`

// sweepPool removes every container, image and volume the gate's instance labelled.
func sweepPool(t *testing.T, e engine) {
	t.Helper()
	filter := url.QueryEscape(`{"label":["` + poolLabel + `"]}`)
	var containers []dockerContainer
	if err := e.do(http.MethodGet, "/containers/json?all=true&filters="+filter, &containers); err != nil {
		t.Fatal(err)
	}
	for _, c := range containers {
		_ = e.do(http.MethodDelete, "/containers/"+c.ID+"?force=true&v=true", nil)
	}
	var images []dockerImage
	if err := e.do(http.MethodGet, "/images/json?filters="+filter, &images); err != nil {
		t.Fatal(err)
	}
	for _, i := range images {
		_ = e.do(http.MethodDelete, "/images/"+i.ID+"?force=true", nil)
	}
	var volumes struct {
		Volumes []dockerVolume `json:"Volumes"`
	}
	if err := e.do(http.MethodGet, "/volumes?filters="+filter, &volumes); err != nil {
		t.Fatal(err)
	}
	for _, v := range volumes.Volumes {
		_ = e.do(http.MethodDelete, "/volumes/"+v.Name+"?force=true", nil)
	}
}

// inPool runs a shell command in the pool gate's machine and answers its output and whether
// it exited zero.
func inPool(t *testing.T, machine, script string) (string, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "exec", poolPrefix+machine, "sh", "-c", script).CombinedOutput() // #nosec G204 -- the gate's own container.
	return string(out), err == nil
}

// poolMembers is the pool View's member rows of the pool, by machine.
func poolMembers(t *testing.T, h *gates.Harness) map[string]map[string]any {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/pool", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("the pool View: %d %v", status, err)
	}
	var view struct {
		Rows []struct {
			Current map[string]any `json:"current"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatal(err)
	}
	members := map[string]map[string]any{}
	for _, row := range view.Rows {
		if row.Current["kind"] == "member" {
			machine, _ := row.Current["machine"].(string)
			members[machine] = row.Current
		}
	}
	return members
}

// untilMember waits until the member's row says state, and answers how long it took.
func untilMember(t *testing.T, h *gates.Harness, machine, state string, limit time.Duration) (time.Duration, bool) {
	t.Helper()
	start := time.Now()
	ok := wait.ForEvery(limit, 100*time.Millisecond, func() bool { return poolMembers(t, h)[machine]["state"] == state })
	return time.Since(start), ok
}

// startingState is what a run finds in a member: a digest of its home's files and its
// machine ID.
const startingState = "cd /root && find . -type f | sort | xargs -r md5sum | md5sum; cat /etc/machine-id 2>/dev/null"

func TestAgentRunsBorrowAndReturnWarmPoolMachinesOnTheLiveEngine(t *testing.T) {
	if os.Getenv("SOMEWHERE_DOCKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_DOCKER_LIVE=1 runs pools against this host's Docker engine")
	}
	stop := startLiveStop(t)
	lockDockerLive(t)
	e := newEngine()
	sweepPool(t, e)
	stop.own("every container, image and volume labelled "+poolInstance, func() bool {
		sweepPool(t, e)
		return true
	})
	var rows, measures []string
	finished := false
	t.Cleanup(func() {
		table := "| Row | What happened | Verdict |\n| --- | --- | --- |\n" + strings.Join(rows, "\n") + "\n\n" + strings.Join(measures, "\n") + "\n"
		if ended := unfinished(stop, finished); ended != "" {
			table += fmt.Sprintf("\nNot run: the gate %s after the rows above.\n", ended)
		}
		t.Logf("pools on the live engine:\n%s", table)
		if path := os.Getenv("SOMEWHERE_DOCKER_POOL_RECORD"); path != "" {
			if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
				t.Errorf("write the record: %v", err)
			}
		}
	})
	row := func(name, what string, ok bool) {
		verdict := "pass"
		if !ok {
			verdict = "FAIL"
			t.Errorf("%s: %s", name, what)
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | %s |", name, strings.ReplaceAll(what, "|", "/"), verdict))
	}

	tokens := brokerTokens{gitlab: randomToken(t, "glpat-d3-"), basicAPI: randomToken(t, "basicAPI-d3-"), proget: randomToken(t, "proget-d3-"), model: randomToken(t, "sk-d3-")}
	t.Setenv("SOMEWHERE_D3_GITLAB", tokens.gitlab)
	server := startStandIn(t, tokens)
	image := guestImage(t)
	config := `fleet:
  local_name: gate
instances:
  - id: ` + poolInstance + `
    kind: docker
    configuration:
      image: ` + image + `
      prefix: ` + poolPrefix + `
      command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"]
      stop_grace_seconds: 2
`
	access := fmt.Sprintf("roots: ca.pem\ndestinations:\n  - {name: gitlab, base: %s/gitlab, account: SOMEWHERE_D3_GITLAB, credential: {basic: {user: oauth2}}, methods: [GET, POST], paths: [/]}\n", server.url)
	pools := "pools:\n  - {name: eval, instance: " + poolInstance + ", source: docker/seed, size: 2}\n"
	approvals := poolGateApprovals
	h := gates.Start(t, gates.Options{
		Config: config, DockerBundle: true, Approvals: &approvals,
		Files: map[string]string{
			".config/somewhere/ca.pem":                 string(server.ca),
			".config/somewhere/ceilings/pool-run.yaml": poolCeiling,
			".config/somewhere/access.yaml":            access,
			".config/somewhere/pools.yaml":             pools,
			worldFile:                                  "{}",
		},
	})
	d := &killDriver{t: t, h: h, engine: e, schemas: map[string]string{}, stop: stop}
	intents := t.TempDir()
	grant := func(run, expires string) string {
		r := forge(h, intents, "agent", "grant", "--ceiling", "pool-run", "--expires", expires, "--run", "agent:claude/"+run)
		var granted struct {
			Delegation struct {
				GrantedBy string `json:"granted_by"`
			} `json:"delegation"`
		}
		if r.err != nil || json.Unmarshal([]byte(r.stdout), &granted) != nil || granted.Delegation.GrantedBy == "" {
			t.Fatalf("forge agent grant %s: %v\n%s%s", run, r.err, r.stdout, r.stderr)
		}
		return granted.Delegation.GrantedBy
	}
	var borrowTimes []time.Duration
	borrow := func(delegation string, args ...string) (map[string]any, ran) {
		start := time.Now()
		r := forge(h, intents, append([]string{"pool", "borrow", "eval", "--delegation", delegation, "-o", "json"}, args...)...)
		var borrowed map[string]any
		if r.err == nil && json.Unmarshal([]byte(r.stdout), &borrowed) == nil {
			borrowTimes = append(borrowTimes, time.Since(start))
		}
		return borrowed, r
	}

	// The seed holds the clean state every member starts from.
	if op := d.run("create-seed", "machine.create.v1", machineArg("seed")); op.State != "succeeded" {
		t.Fatalf("create the seed: %s", op.State)
	}
	if _, ok := inPool(t, "seed", "echo clean >/root/clean"); !ok {
		t.Fatal("the seed's clean file was not written")
	}
	if op := d.run("stop-seed", "machine.stop.v1", machineArg("seed")); op.State != "succeeded" {
		t.Fatalf("stop the seed: %s", op.State)
	}
	start := time.Now()
	r := forge(h, intents, "pool", "fill", "eval", "--key", "fill-eval")
	filled := time.Since(start)
	members := poolMembers(t, h)
	row("forge pool fill makes two warm members, each with a clean checkpoint of its own",
		fmt.Sprintf("%s in %s; members %d", strings.TrimSpace(r.stdout), filled.Round(time.Millisecond), len(members)),
		r.err == nil && len(members) == 2 && members["docker/eval-1"]["checkpoint"] != members["docker/eval-2"]["checkpoint"])
	measures = append(measures, fmt.Sprintf("A fill of two members from a stopped seed took %s.", filled.Round(time.Millisecond)))
	if _, ok := untilMember(t, h, "docker/eval-1", "free", 2*time.Minute); !ok {
		t.Fatalf("eval-1 never stood free: %v", poolMembers(t, h))
	}

	// Row 1: a run borrows a warm member within seconds, and it runs and answers.
	runA := grant("run-a", "1h")
	a, r := borrow(runA, "--member", "docker/eval-1")
	borrowA, _ := a["borrow"].(string)
	clean, answered := inPool(t, "eval-1", startingState+"; cat /root/clean")
	row("an agent run borrows a warm machine within seconds, and it runs and answers",
		fmt.Sprintf("%v in %s; the member answers: %s", a, borrowTimes[0].Round(time.Millisecond), strings.Join(strings.Fields(clean), " ")),
		r.err == nil && borrowA != "" && borrowTimes[0] < 10*time.Second && answered && strings.Contains(clean, "clean"))

	// Row 2: two runs never hold one member, before and after a daemon restart.
	runB := grant("run-b", "1h")
	_, r = borrow(runB, "--member", "docker/eval-1")
	refused := strings.Join(strings.Fields(r.stdout+" "+r.stderr+" "+fmt.Sprint(r.err)), " ")
	d.restart(map[string]any{})
	_, again := borrow(runB, "--member", "docker/eval-1", "--key", "run-b-after-restart")
	refusedAgain := strings.Join(strings.Fields(again.stdout+" "+again.stderr+" "+fmt.Sprint(again.err)), " ")
	other, r2 := borrow(runB)
	row("two runs never hold the same machine, including across a daemon restart",
		fmt.Sprintf("before: %s; after the restart: %s; run-b took %v instead", refused, refusedAgain, other["member"]),
		r.err != nil && again.err != nil && r2.err == nil && other["member"] == "docker/eval-2")
	if borrowB, _ := other["borrow"].(string); borrowB != "" {
		if r := forge(h, intents, "pool", "return", borrowB, "--delegation", runB); r.err != nil {
			t.Errorf("run-b's return: %v %s", r.err, r.stderr)
		}
	}

	// Row 3: the run is granted GitLab for its member, clones through the broker and leaves
	// state behind, then returns the member.
	r = forge(h, intents, "mcp", "call", "access.grant.v1", `{"machine": "docker/eval-1", "destination": "gitlab"}`, "--key", "run-a-gitlab", "--delegation", runA)
	inPool(t, "eval-1", "sw-guestd --forward-broker "+brokerSocket+" >/dev/null 2>&1 &")
	awaitListening(t, forwarderListen, func() string { out, _ := inPool(t, "eval-1", "cat /proc/net/tcp"); return out })
	out, cloned := inPool(t, "eval-1", "git clone -q http://127.0.0.1:7700/gitlab/group/repo.git /root/repo && cat /root/repo/README && echo dirty >/root/run-state")
	row("the run uses a brokered destination from its member",
		fmt.Sprintf("grant: %v; clone: %s", r.err, strings.TrimSpace(out)), r.err == nil && cloned && strings.Contains(out, "brokered"))
	start = time.Now()
	r = forge(h, intents, "pool", "return", borrowA, "--delegation", runA)
	returned := time.Since(start)
	resetIn, free := untilMember(t, h, "docker/eval-1", "free", 3*time.Minute)
	measures = append(measures, fmt.Sprintf("From the return to the member free again, revoked and reverted: %s (the return itself %s).", (returned+resetIn).Round(time.Millisecond), returned.Round(time.Millisecond)))

	// Row 4: the member is reset: its grant revoked, its files back at its clean checkpoint, and
	// a request from it refused.
	channel := channelOf(t, h, "eval-1")
	code, body := status(t, socketClient(channel), http.MethodGet, "/gitlab/api/v4/user")
	_, data, _ := h.Do(http.MethodGet, "/v1/views/access", nil)
	revoked := strings.Contains(string(data), `"grant:machine:docker/eval-1/gitlab"`) && strings.Contains(string(data), `"revoked"`)
	after, _ := inPool(t, "eval-1", startingState+"; ls /root")
	row("the run ends and the machine resets to its clean checkpoint, with the run's grant revoked",
		fmt.Sprintf("return %v; free after %s; a request from it: %d %s; grant revoked: %v; /root now: %s", r.err, resetIn.Round(time.Millisecond), code, strings.TrimSpace(body), revoked, strings.Join(strings.Fields(after), " ")),
		r.err == nil && free && code == http.StatusForbidden && strings.Contains(body, "SW_ACCESS_NOT_GRANTED") && revoked &&
			!strings.Contains(after, "run-state") && !strings.Contains(after, "repo"))

	// Row 5: a second run borrows the reset member and finds the same starting state.
	runC := grant("run-c", "1h")
	c, r := borrow(runC, "--member", "docker/eval-1")
	reused, _ := inPool(t, "eval-1", startingState+"; cat /root/clean")
	row("a second run borrows the reset machine and finds the first run's starting state",
		fmt.Sprintf("%v; first: %s; second: %s", c["member"], strings.Join(strings.Fields(clean), " "), strings.Join(strings.Fields(reused), " ")),
		r.err == nil && c["member"] == "docker/eval-1" && reused == clean)
	if borrowC, _ := c["borrow"].(string); borrowC != "" {
		_ = forge(h, intents, "pool", "return", borrowC, "--delegation", runC)
	}
	if _, ok := untilMember(t, h, "docker/eval-2", "free", 3*time.Minute); !ok {
		t.Fatalf("eval-2 never stood free again: %v", poolMembers(t, h))
	}

	// Row 6: a run whose delegation ends returns its member with no client connected and
	// nothing waiting on the Lease.
	runD := grant("run-d", "20s")
	dd, r := borrow(runD, "--member", "docker/eval-2")
	borrowD, _ := dd["borrow"].(string)
	start = time.Now()
	_, back := untilMember(t, h, "docker/eval-2", "resetting", 2*time.Minute)
	ended := time.Since(start)
	freeAgain, freed := untilMember(t, h, "docker/eval-2", "free", 3*time.Minute)
	_, opData, _ := h.Do(http.MethodGet, "/v1/operations/"+borrowD, nil)
	var borrowOp struct {
		State  string         `json:"state"`
		Result map[string]any `json:"result"`
	}
	_ = json.Unmarshal(opData, &borrowOp)
	row("an expired delegation returns its machine without a person acting",
		fmt.Sprintf("borrow %s lent: %v; it ended %s %v %s after the borrow, and the member stood free %s later", borrowD, r.err == nil, borrowOp.State, borrowOp.Result["error"], ended.Round(time.Second), freeAgain.Round(time.Millisecond)),
		r.err == nil && borrowD != "" && back && freed && borrowOp.State == "failed")
	measures = append(measures, fmt.Sprintf("forge pool borrow, to the member lent, over %d borrows: p50 %s, max %s.", len(borrowTimes), quantile(borrowTimes, 0.5), quantile(borrowTimes, 1)))
	measures = append(measures, fmt.Sprintf("The stand-in served gitlab %d requests.", server.count("gitlab")))
	finished = true
}
