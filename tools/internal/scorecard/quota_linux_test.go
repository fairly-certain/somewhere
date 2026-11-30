package scorecard

import (
	"os"
	"path/filepath"
	"testing"
)

// The quota is the tightest cpu.max on the process's cgroup and every cgroup above it: the
// runner's service sets 400000 100000 (CPUQuota=400%), a scope inside it may set none.
func TestCgroupQuotaReadsTheTightestCPUMaxAboveTheProcess(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write := func(dir, cpuMax string) {
		t.Helper()
		path := filepath.Join(root, dir)
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "cpu.max"), []byte(cpuMax+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("user.slice", "max 100000")
	write("user.slice/app.slice", "800000 100000")
	write("user.slice/app.slice/runner.service", "400000 100000")
	write("user.slice/app.slice/runner.service/job.scope", "max 100000")
	write("user.slice/app.slice/other.service", "max 100000")
	for membership, want := range map[string]float64{
		"0::/user.slice/app.slice/runner.service/job.scope\n": 4,
		"0::/user.slice/app.slice/runner.service":             4,
		"0::/user.slice/app.slice/other.service\n":            8,
		"0::/user.slice\n":               0,
		"12:cpu:/user.slice/app.slice\n": 0,
		"":                               0,
	} {
		if got := cgroupQuota(root, membership); got != want {
			t.Errorf("%q: %g, want %g", membership, got, want)
		}
	}
}
