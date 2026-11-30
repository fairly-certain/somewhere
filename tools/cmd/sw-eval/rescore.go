package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

// rescoreCommand computes every stored run's measures again under this build's oracle, from
// the run's own files: its record, its hook's report, its exports and evidence and the
// earlier runs' under earlier/. Each run's new measures go to rescored.json beside its
// record.json, which keeps what the run scored when it ran. Unlike report --recompute, which
// checks that a record still recomputes and refuses a task file changed since, rescore is
// for an oracle that changed: it scores each run under the task file as it is now, here or
// under --tasks. It prints the report of the new measures and, by model, the correct and
// quality counts before and after.
func rescoreCommand(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("forge-eval rescore", flag.ContinueOnError)
	state := flags.String("state", "", "The state or run directory whose records to score again")
	from := flags.String("tasks", "", "Read the task files from this directory, not the ones this build embeds")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *state == "" || flags.NArg() > 0 {
		return errors.New("usage: forge-eval rescore --state <dir> [--tasks <dir>]")
	}
	tasks, dataset, err := eval.Tasks()
	if *from != "" {
		tasks, dataset, err = eval.Load(os.DirFS(*from), ".")
	}
	if err != nil {
		return err
	}
	// A run still recording into the directory holds its lock, and its records are not all
	// written yet.
	held, err := lock(filepath.Join(*state, stateLock))
	if errors.Is(err, errLocked) {
		return fmt.Errorf("a forge-eval run is recording into %s; rescore it when the run ends: %w", *state, err)
	}
	if err != nil {
		return err
	}
	defer func() { _ = held.Close() }()
	records, dirs, err := eval.ReadRecords(*state)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return fmt.Errorf("no records under %s", *state)
	}
	before := slices.Clone(records)
	now, oracle := time.Now().UTC(), versionString()
	var errs []error
	for i := range records {
		r := &records[i]
		j := slices.IndexFunc(tasks, func(t eval.Task) bool { return t.Name == r.Task })
		if j < 0 {
			errs = append(errs, fmt.Errorf("%s: no task %s", dirs[i], r.Task))
			continue
		}
		instructions, err := rescoreFriction(r, dirs[i])
		if err == nil {
			err = r.Score(dirs[i], tasks[j], instructions)
		}
		if err == nil {
			err = eval.Rescored{Rescored: now, Oracle: oracle, Dataset: dataset, Task: tasks[j].Digest, Friction: r.Friction, Measures: r.Measures}.Write(dirs[i])
		}
		if err != nil {
			// A run that cannot be scored again keeps its record's measures in the report.
			records[i] = before[i]
			errs = append(errs, fmt.Errorf("%s: %w", dirs[i], err))
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d runs rescored under %s\n\n", len(records)-len(errs), *state)
	if err := eval.Report(stdout, eval.Summarise(records)); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout)
	if err := compareByModel(stdout, before, records); err != nil {
		return err
	}
	return errors.Join(errs...)
}

// rescoreFriction gives the record the friction its hook reported, from hook-report.json
// when the run kept it, before forge-eval derived anything, and otherwise a copy of the
// record's own: either way Score derives the rest again, and the record read from disk is
// never changed. It returns the size of the server/discover instructions the run was
// served, which only the run could ask its daemon for, as the record's friction kept it.
func rescoreFriction(r *eval.Record, dir string) (int, error) {
	if r.Friction == nil {
		return 0, nil
	}
	instructions := 0
	if r.Friction.Context != nil {
		instructions = r.Friction.Context.Instructions
	}
	f := *r.Friction
	r.Friction = &f
	data, err := os.ReadFile(filepath.Join(dir, eval.HookReportFile)) // #nosec G304 -- the report under a run directory.
	if errors.Is(err, os.ErrNotExist) {
		return instructions, nil
	}
	if err != nil {
		return 0, err
	}
	var report eval.HookReport
	if err := json.Unmarshal(data, &report); err != nil {
		return 0, fmt.Errorf("%s: %w", eval.HookReportFile, err)
	}
	if report.Friction != nil {
		r.Friction = report.Friction
	}
	return instructions, nil
}

// compareByModel writes, for each model the records pin, how many runs were correct and of
// full quality before and after.
func compareByModel(w io.Writer, before, after []eval.Record) error {
	// Runs, then correct and quality before, then after.
	models := map[string]*[5]int{}
	count := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	for i := range before {
		c, ok := models[before[i].Pins.Model]
		if !ok {
			c = &[5]int{}
			models[before[i].Pins.Model] = c
		}
		b, a := before[i].Measures, after[i].Measures
		c[0]++
		c[1], c[2] = c[1]+count(b.Correct), c[2]+count(b.Quality)
		c[3], c[4] = c[3]+count(a.Correct), c[4]+count(a.Quality)
	}
	for _, model := range slices.Sorted(maps.Keys(models)) {
		c := models[model]
		if _, err := fmt.Fprintf(w, "%s: correct %d/%d -> %d/%d, quality %d/%d -> %d/%d\n",
			model, c[1], c[0], c[3], c[0], c[2], c[0], c[4], c[0]); err != nil {
			return err
		}
	}
	return nil
}
