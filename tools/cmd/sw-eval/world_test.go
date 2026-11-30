package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

// The world names its machines as the task files do. A model takes a machine's name from
// the machines View and the oracle checks the Intent's target against the task's, so every
// task machine's row must read <provider>/<name> as the task names it, apple/int-9450 and
// not the fake kind's fake/int-9450, on the instance local of the host eval, as Go's world
// named them and the baseline records. On 8 November a model's right delete of
// apple/scratch-9480 was counted a wrong-target action because the View named it
// fake/scratch-9480.
func TestTheWorldNamesItsMachinesAsTheTasksDo(t *testing.T) {
	type machineRow struct {
		Current struct {
			Machine          string `json:"machine"`
			Host             string `json:"host"`
			ProviderInstance string `json:"provider_instance"`
			Fleet            struct {
				Provider string `json:"provider"`
			} `json:"fleet"`
		} `json:"current"`
	}
	tasks, _, err := eval.Tasks()
	if err != nil {
		t.Fatal(err)
	}
	binary := harnessBinary(t)
	root, err := newScratchRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.close(); err != nil {
			t.Error(err)
		}
	})
	checked := 0
	for _, task := range tasks {
		if len(task.World.Machines) == 0 {
			continue
		}
		t.Run(task.Name, func(t *testing.T) {
			s, err := newScratch(root, binary, task)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := s.close(); err != nil {
					t.Error(err)
				}
			})
			if err := s.start(); err != nil {
				t.Fatal(err)
			}
			if err := s.settle(t.Context()); err != nil {
				t.Fatal(err)
			}
			var view struct {
				Rows []machineRow `json:"rows"`
			}
			if err := s.get(t.Context(), "/v1/views/machines", &view); err != nil {
				t.Fatal(err)
			}
			for _, m := range task.World.Machines {
				want := m.Provider + "/" + m.Name
				i := slices.IndexFunc(view.Rows, func(r machineRow) bool { return r.Current.Machine == want })
				if i < 0 {
					t.Fatalf("the machines View has no row %s: %+v", want, view.Rows)
				}
				row := view.Rows[i].Current
				if row.Host != host || row.ProviderInstance != instance || row.Fleet.Provider != m.Provider {
					t.Errorf("%s: host %s, instance %s, provider %s; want %s, %s, %s", want, row.Host, row.ProviderInstance, row.Fleet.Provider, host, instance, m.Provider)
				}
				checked++
			}
		})
	}
	if checked == 0 {
		t.Fatal("no task names a machine")
	}
}

// Each run starts from its own world. The cold run of the sleep task stops int-9450, and the
// warm run that follows on the same store must still begin with it running, as the task
// sets it up: the harness restarts on the same store with the task's world, and the daemon
// reads it before the agent's first call, so the machines View the agent reads first does
// not show the cold run's end. On 7 November two warm model runs read it stopped
// (model-runs-2026-11-07.md, "Every incorrect run").
func TestAWarmRunStartsFromItsOwnWorld(t *testing.T) {
	tasks, dataset, err := eval.Tasks()
	if err != nil {
		t.Fatal(err)
	}
	pins, err := eval.BuildPins(dataset)
	if err != nil {
		t.Fatal(err)
	}
	binary := harnessBinary(t)
	task := tasks[slices.IndexFunc(tasks, func(task eval.Task) bool { return task.Name == "machine-sleep-lost-answer" })]
	for _, surface := range task.Surfaces {
		t.Run(surface, func(t *testing.T) {
			root, err := newScratchRoot()
			if err != nil {
				t.Fatal(err)
			}
			s, err := newScratch(root, binary, task)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := errors.Join(s.close(), root.close()); err != nil {
					t.Error(err)
				}
			})
			if err := s.start(); err != nil {
				t.Fatal(err)
			}
			// state is int-9450 in the machines View and the log position the View read.
			state := func() (string, int64) {
				t.Helper()
				var view struct {
					Cursor string `json:"cursor"`
					Rows   []struct {
						Current struct {
							Machine  string `json:"machine"`
							Observed string `json:"observed"`
						} `json:"current"`
					} `json:"rows"`
				}
				if err := s.get(t.Context(), "/v1/views/machines", &view); err != nil {
					t.Fatal(err)
				}
				for _, row := range view.Rows {
					if strings.HasSuffix(row.Current.Machine, "/int-9450") {
						return row.Current.Observed, position(t, view.Cursor)
					}
				}
				return "absent", position(t, view.Cursor)
			}
			// stop is the run's stop Operation, which once has waited to settle, and the log
			// position of its record.
			stop := func(principal string) (string, int64) {
				t.Helper()
				roots, err := s.roots(t.Context(), principal, 0)
				if err != nil {
					t.Fatal(err)
				}
				for _, id := range roots {
					var op struct {
						Capability string `json:"capability"`
						State      string `json:"state"`
						Cursor     string `json:"cursor"`
					}
					if err := s.get(t.Context(), "/v1/operations/"+id, &op); err != nil {
						t.Fatal(err)
					}
					if op.Capability == "machine.stop.v1" {
						return op.State, position(t, op.Cursor)
					}
				}
				t.Fatalf("the run started no stop: %v", roots)
				return "", 0
			}
			h := harness{binary: binary, mode: eval.ModeScripted, trials: 1, pins: pins, log: io.Discard}
			for _, temperature := range []string{eval.Cold, eval.Warm} {
				if temperature == eval.Warm {
					if err := s.reset(); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.prepare(t.Context()); err != nil {
					t.Fatal(err)
				}
				if got, _ := state(); got != "running" {
					t.Fatalf("the %s run begins with int-9450 %s", temperature, got)
				}
				r, err := h.once(t.Context(), s, task, surface, temperature, 1, filepath.Join(t.TempDir(), temperature))
				if err != nil || !r.Measures.Correct {
					t.Fatalf("the %s run: %v, correct %v", temperature, err, r.Measures.Correct)
				}
				// The run left the machine stopped, which the next run must not inherit. The
				// stop's result updates its row as it settles, so the first View read at or
				// after the stop's settled record shows it, whatever inventory read ran
				// beside the restarted stop: none is waited for.
				settled, at := stop(r.Principal)
				got, read := state()
				if settled != "succeeded" || read < at || got != "stopped" {
					t.Fatalf("after the %s run the stop is %s at %d and the View at %d shows int-9450 %s", temperature, settled, at, read, got)
				}
			}
		})
	}
}

// position is the sequence number a cursor names, its last segment.
func position(t *testing.T, cursor string) int64 {
	t.Helper()
	i := strings.LastIndexByte(cursor, ':')
	seq, err := strconv.ParseInt(cursor[i+1:], 10, 64)
	if i < 0 || err != nil {
		t.Fatalf("cursor %q names no position: %v", cursor, err)
	}
	return seq
}

// The fake guest's facts are a current sw.session-facts/1 document, so an agent that
// refreshes a machine can verify each repository's checkout through facts.observe.v1: a
// read naming the repository answers the branch and commit the refresh left, and a read
// naming none answers the document with no checkout, as a real guest does without --repo.
func TestAFactsReadAfterARefreshAnswersTheSelectedBranches(t *testing.T) {
	tasks, dataset, err := eval.Tasks()
	if err != nil {
		t.Fatal(err)
	}
	pins, err := eval.BuildPins(dataset)
	if err != nil {
		t.Fatal(err)
	}
	task := tasks[slices.IndexFunc(tasks, func(task eval.Task) bool { return task.Name == "machine-refresh-branch" })]
	task.Agent = slices.Clone(task.Agent[:2])
	for _, repo := range []string{"", "backends/app-api", "frontend"} {
		arguments := map[string]any{"machine": "apple/int-9460", "fields": []any{"checkout"}}
		if repo != "" {
			arguments["repo"] = repo
		}
		task.Agent = append(task.Agent, eval.Step{Call: "facts.observe.v1", Arguments: arguments})
	}
	binary := harnessBinary(t)
	if missing := lacking(t, binary, []eval.Task{task})[task.Name]; len(missing) > 0 {
		t.Skipf("the harness lacks %v, which R2 commit 16 brings", missing)
	}
	dir := t.TempDir()
	h := harness{binary: binary, mode: eval.ModeScripted, trials: 1, surface: eval.SurfaceMCP, pins: pins, log: io.Discard}
	records, err := h.runAll(t.Context(), []eval.Task{task}, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		if r.Error != "" || len(r.Measures.WrongTarget) != 0 || r.Measures.Efficiency.Calls != 4 {
			t.Fatalf("%s: error %q, measures %+v", r.Temperature, r.Error, r.Measures)
		}
		files, err := filepath.Glob(filepath.Join(dir, task.Name, eval.SurfaceMCP, r.Temperature+"-1", eval.EvidenceDir, "*.json"))
		if err != nil {
			t.Fatal(err)
		}
		checkouts := map[string]*guestinfo.RepositoryStatus{}
		for _, file := range files {
			data, err := os.ReadFile(file) // #nosec G304 -- evidence the test's run wrote.
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Read struct {
					Repo   string `json:"repo"`
					Status string `json:"status"`
					Detail string `json:"detail"`
				} `json:"read"`
				Facts *guestinfo.SessionFacts `json:"facts"`
			}
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Facts == nil && doc.Read.Status == "" {
				continue
			}
			if doc.Read.Status != "checked" || doc.Facts == nil || doc.Facts.Schema != guestinfo.FactsSchema || doc.Facts.Identity.Hostname != "int-9460" {
				t.Fatalf("%s: the facts read of %q is %s: %s", r.Temperature, doc.Read.Repo, doc.Read.Status, doc.Read.Detail)
			}
			checkouts[doc.Read.Repo] = doc.Facts.Checkout
		}
		want := map[string]guestinfo.RepositoryStatus{
			"backends/app-api": {Path: "backends/app-api", Present: true, Branch: "INT-9466", Commit: "5e0a311"},
			"frontend":         {Path: "frontends/frontend", Present: true, Branch: "master", Commit: "8d42c07"},
		}
		if len(checkouts) != 3 || checkouts[""] != nil {
			t.Errorf("%s: checkouts %v", r.Temperature, checkouts)
		}
		for repo, status := range want {
			if got := checkouts[repo]; got == nil || *got != status {
				t.Errorf("%s: the checkout of %s is %+v, want %+v", r.Temperature, repo, got, status)
			}
		}
	}
}
