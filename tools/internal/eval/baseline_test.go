package eval

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The committed baseline (docs/proposals/forge/core-platform/evidence/eval-baseline-2026-11-04.md)
// is what the gate and later slices compare against: every record names this build's
// dataset and task digests, the first trial of each task, surface and temperature keeps its
// exports and evidence, and its measures are computed again from those files alone and
// match the record. Every task meets its oracle in every run. A changed task file or measure fails here until the
// baseline is run again with forge-eval run --all.
func TestTheBaselineIsRecomputedFromItsExportsAlone(t *testing.T) {
	tasks, dataset, err := Tasks()
	if err != nil {
		t.Fatal(err)
	}
	records, dirs, err := ReadRecords(filepath.Join("testdata", "baseline"))
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 4*3*len(tasks) {
		t.Fatalf("%d baseline records for %d tasks", len(records), len(tasks))
	}
	recomputed := 0
	for i, r := range records {
		j := slices.IndexFunc(tasks, func(task Task) bool { return task.Name == r.Task })
		if j < 0 || r.Pins.Dataset != dataset || r.Pins.Task != tasks[j].Digest {
			t.Fatalf("%s was recorded for another dataset or task file: rerun the baseline", dirs[i])
		}
		if !r.Measures.Correct || !r.Measures.Quality {
			t.Errorf("%s: a baseline run missed its oracle", dirs[i])
		}
		if _, err := os.Stat(filepath.Join(dirs[i], ExportsDir)); err != nil {
			continue
		}
		m, err := Measure(dirs[i], tasks[j], r.Principal)
		if err != nil {
			t.Fatal(err)
		}
		if !m.Equal(r.Measures) {
			t.Errorf("%s: the measures from its exports differ from its record", dirs[i])
		}
		recomputed++
	}
	if recomputed != 4*len(tasks) {
		t.Errorf("%d baseline runs recomputed, not the first trial of each of %d", recomputed, 4*len(tasks))
	}
}
