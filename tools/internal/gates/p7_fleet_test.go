package gates_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// The P7 catalogue rig against the Rust forged (rust-r2.md, "What runs"): one catalogue and
// its authorities, each a forged-harness with a fake instance, on one fake tailnet, the
// catalogue enrolled on each as a catalogue and each on the catalogue as an authority. Its
// Views are read over the catalogue's socket once it holds every authority's machines, and
// forged --rebuild-catalogue rebuilds it from them. With SOMEWHERE_P7_IDLE_MINUTES set, the
// catalogue is then measured idle by scripts/p7-idle.sh for that many minutes, as the
// catalogue role.

// p7FleetSize is the authorities, the machines on each and the timed repeats.
func p7FleetSize() (daemons, resources, repeats int) {
	return p7Pick(100, 20, 3), p7Pick(100, 50, 10), p7Pick(200, 50, 10)
}

// fleetAuthority is an authority's fake instance with resources machines, one in four
// running.
func fleetAuthority(resources int) func(int) string {
	return func(int) string {
		var b strings.Builder
		b.WriteString("instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n")
		for r := range resources {
			state := "stopped"
			if r%4 == 0 {
				state = "running"
			}
			fmt.Fprintf(&b, "        - {name: int-%05d, state: %s}\n", r, state)
		}
		return b.String()
	}
}

// Decode every page, including the cursor and omission count. The rig counts
// row and coverage objects without building a map for each nested field.
type page struct {
	Rows      []struct{} `json:"rows"`
	Omissions struct {
		Rows         int     `json:"rows"`
		Continuation *string `json:"continuation"`
	} `json:"omissions"`
	Coverage []struct{} `json:"coverage"`
}

// readView reads path at bytes a page, every page when every is set, and answers the rows
// read, the rows the last page left out, the pages, the coverage entries and the time.
func readView(t *testing.T, h *gates.Harness, path string, bytes int, every bool) (rows, omitted, pages, coverage int, took time.Duration) {
	t.Helper()
	started := time.Now()
	cursor := ""
	for {
		target := fmt.Sprintf("%s?bytes=%d", path, bytes)
		if cursor != "" {
			target += "&cursor=" + url.QueryEscape(cursor)
		}
		status, data, err := h.Do(http.MethodGet, target, nil)
		if err != nil || status != http.StatusOK {
			t.Fatalf("GET %s: %d %v %.300s", target, status, err, data)
		}
		var p page
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatalf("GET %s does not decode: %v", target, err)
		}
		pages++
		rows += len(p.Rows)
		omitted = p.Omissions.Rows
		coverage = len(p.Coverage)
		if !every || p.Omissions.Continuation == nil || *p.Omissions.Continuation == "" || len(p.Rows) == 0 {
			return rows, omitted, pages, coverage, time.Since(started)
		}
		cursor = *p.Omissions.Continuation
	}
}

// fleetEnrolled starts the fleet, enrols it and waits until the catalogue's machines View
// holds every authority's machines.
func fleetEnrolled(t *testing.T, daemons, resources int) *gates.Fleet {
	t.Helper()
	built := time.Now()
	f := gates.StartFleet(t, daemons, "", fleetAuthority(resources))
	started := time.Since(built)
	intents := t.TempDir()
	enrol := func(h *gates.Harness, args ...string) {
		t.Helper()
		if r := forge(h, intents, append([]string{"daemon", "enroll"}, args...)...); r.err != nil {
			t.Fatalf("forge daemon enroll %v: %v\n%s%s", args, r.err, r.stdout, r.stderr)
		}
	}
	enrol(f.Catalogue, "--role", "catalogue")
	for i, a := range f.Authorities {
		enrol(a, "--role", "authority")
		enrol(a, "--peer", f.ForwardAddress(i), "--role", "catalogue")
	}
	for i := range f.Authorities {
		node := f.AuthorityNode(i)
		enrol(f.Catalogue, "--peer", node.Name+":"+strconv.Itoa(node.Port), "--role", "authority")
	}
	enrolled := time.Since(built)
	want := daemons * resources
	var rows, omitted int
	if !wait.ForEvery(time.Duration(30+daemons)*time.Second, 500*time.Millisecond, func() bool {
		rows, omitted, _, _, _ = readView(t, f.Catalogue, "/v1/views/machines", 1<<20, true)
		return rows == want && omitted == 0
	}) {
		logged, _ := os.ReadFile(f.Catalogue.Log)
		t.Fatalf("the catalogue holds %d machine rows (%d left out), want %d\n%.4000s", rows, omitted, want, logged)
	}
	t.Logf("P7 | fleet | %d authorities x %d machines: started in %v, enrolled by %v, replicated by %v",
		daemons, resources, started.Round(time.Millisecond), enrolled.Round(time.Millisecond), time.Since(built).Round(time.Millisecond))
	return f
}

// P7 (a) and (e): the catalogue's Views at its authorities' machines, read over its socket
// while every authority runs, then forged --rebuild-catalogue over them, timed by its own
// report and verified, and the catalogue started again holding every machine.
func TestP7TheCatalogueViewsAndItsRebuild(t *testing.T) {
	daemons, resources, repeats := p7FleetSize()
	f := fleetEnrolled(t, daemons, resources)
	for _, read := range []struct {
		path, label, metric string
		bytes               int
		every               bool
	}{
		{"/v1/views/machines", "machines, first page at the default 16 KiB", "machines_first_page", 16 << 10, false},
		{"/v1/views/machines", "machines, every row in 1 MiB pages", "machines_every_row", 1 << 20, true},
		{"/v1/views/providers", "providers, first page at the default 16 KiB", "providers_first_page", 16 << 10, false},
		{"/v1/views/daemon", "daemon, first page at the default 16 KiB", "daemon_first_page", 16 << 10, false},
		{"/v1/views/daemon", "daemon, every row in 1 MiB pages", "daemon_every_row", 1 << 20, true},
	} {
		var samples []time.Duration
		var rows, omitted, pages, coverage int
		for range repeats {
			var took time.Duration
			rows, omitted, pages, coverage, took = readView(t, f.Catalogue, read.path, read.bytes, read.every)
			samples = append(samples, took)
		}
		p7Report(t, "p7.core.view."+read.metric, "a: catalogue View "+read.label, samples, 100*time.Millisecond,
			fmt.Sprintf("%d authorities x %d machines, %d rows in %d pages, %d left out, %d coverage entries, concurrency 1, over the catalogue's socket",
				daemons, resources, rows, pages, omitted, coverage))
	}

	f.Catalogue.Kill()
	var rebuilds []time.Duration
	for range 3 {
		stdout, stderr, err := f.Catalogue.RunStopped("--rebuild-catalogue")
		if err != nil {
			t.Fatalf("forged --rebuild-catalogue: %v\n%s\n%s", err, stdout, stderr)
		}
		var report struct {
			Seconds     float64 `json:"seconds"`
			Authorities []struct {
				Origin   string `json:"origin"`
				Verified bool   `json:"verified"`
				Failure  string `json:"failure"`
			} `json:"authorities"`
		}
		if err := json.Unmarshal(stdout, &report); err != nil {
			t.Fatalf("the rebuild's report: %v\n%s", err, stdout)
		}
		verified := 0
		for _, a := range report.Authorities {
			if a.Verified {
				verified++
			} else {
				t.Logf("P7 | e: %s was not verified: %s", a.Origin, a.Failure)
			}
		}
		if verified != daemons {
			t.Fatalf("the rebuild verified %d of %d authorities", verified, daemons)
		}
		rebuilds = append(rebuilds, time.Duration(report.Seconds*float64(time.Second)))
	}
	p7Report(t, "p7.core.catalogue_rebuild", "e: rebuild of the catalogue", rebuilds, 0,
		fmt.Sprintf("%d authorities x %d machines, every one verified, the report's own seconds, with the daemon stopped", daemons, resources))
	f.Catalogue.Restart()
	if rows, omitted, _, _, _ := readView(t, f.Catalogue, "/v1/views/machines", 1<<20, true); rows != daemons*resources || omitted != 0 {
		t.Fatalf("after the rebuild the catalogue holds %d machine rows (%d left out), want %d", rows, omitted, daemons*resources)
	}
	if logged, err := os.ReadFile(f.Catalogue.Log); err == nil {
		if refused := strings.Count(string(logged), "SW_PEER_"); refused > 0 {
			t.Logf("P7 | fleet | the catalogue's log names a peer refusal %d times", refused)
		}
	}
	idleCatalogue(t, f)
}

// ownershipConfig is one fake instance holding total machines: the first owned start
// stopped so owned writes create their owners, and the rest start running so the daemon's
// observation lists them unaccounted.
func ownershipConfig(total, owned int) string {
	var b strings.Builder
	b.WriteString("instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n")
	for r := range total {
		state := "running"
		if r < owned {
			state = "stopped"
		}
		fmt.Fprintf(&b, "        - {name: int-%05d, state: %s}\n", r, state)
	}
	return b.String()
}

// P7 (a): the ownership ledger folded on read at 10,000 resources (F64), read whole over
// the daemon's socket in 1 MiB pages.
func TestP7TheOwnershipView(t *testing.T) {
	daemons, resources, repeats := p7FleetSize()
	total := daemons * resources
	owned := daemons
	built := time.Now()
	h := gates.Start(t, gates.Options{Config: ownershipConfig(total, owned)})
	authority := daemonID(t, h)
	events := follow(t, h, "/v1/events")
	observeArgs := map[string]any{"instance": "fake"}
	observeDigest, err := kernel.DigestOf(observeArgs)
	if err != nil {
		t.Fatal(err)
	}
	status, data, err := h.Do(http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": "p7-observe",
		"capability": "inventory.observe.v1", "schema": schemaIn(t, h, "inventory.observe.v1"),
		"authority": authority, "arguments": observeArgs, "payload_digest": observeDigest,
	})
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("inventory.observe.v1 answered %d %v: %s", status, err, data)
	}
	var obs contract.Operation
	if err := json.Unmarshal(data, &obs); err != nil {
		t.Fatalf("not an Operation: %v\n%s", err, data)
	}
	events.wait(t, obs.ID, "settled", 60*time.Second)

	send := newIntents(t, h, authority)
	ops := make([]string, 0, owned)
	for i := range owned {
		op, _ := send.send(t, "machine.start.v1", fmt.Sprintf("p7-own-%05d", i), fmt.Sprintf("fake/int-%05d", i))
		ops = append(ops, op.ID)
	}
	for _, id := range ops {
		events.wait(t, id, "settled", 60*time.Second)
	}
	t.Logf("P7 | ownership | %d resources (%d owned, %d unaccounted): ready in %v",
		total, owned, total-owned, time.Since(built).Round(time.Millisecond))

	var samples []time.Duration
	var rows, omitted, pages, coverage int
	for range repeats {
		var took time.Duration
		rows, omitted, pages, coverage, took = readView(t, h, "/v1/views/ownership", 1<<20, true)
		if rows != total || omitted != 0 {
			t.Fatalf("the ownership View holds %d rows (%d left out), want %d", rows, omitted, total)
		}
		samples = append(samples, took)
	}
	p7Report(t, "p7.core.view.ownership_every_row", "a: ownership View, every row in 1 MiB pages", samples, 100*time.Millisecond,
		fmt.Sprintf("%d resources (%d owned, %d unaccounted), %d rows in %d pages, %d left out, %d coverage entries, concurrency 1, over the daemon's socket",
			total, owned, total-owned, rows, pages, omitted, coverage))
}

// idleCatalogue runs scripts/p7-idle.sh against the catalogue for SOMEWHERE_P7_IDLE_MINUTES,
// when it is set, with the fleet running.
func idleCatalogue(t *testing.T, f *gates.Fleet) {
	t.Helper()
	minutes, _ := strconv.Atoi(os.Getenv("SOMEWHERE_P7_IDLE_MINUTES"))
	if minutes <= 0 {
		return
	}
	_, here, _, _ := runtime.Caller(0)
	script := filepath.Join(filepath.Dir(here), "..", "..", "scripts", "p7-idle.sh")
	cmd := exec.CommandContext(t.Context(), "bash", script, "--role", "catalogue", "--socket", f.Catalogue.Socket, strconv.Itoa(f.Catalogue.Pid()), strconv.Itoa(minutes)) // #nosec G204 -- the repository's own script.
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(out)
	for lines.Scan() {
		t.Log(lines.Text())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("p7-idle.sh: %v", err)
	}
}
