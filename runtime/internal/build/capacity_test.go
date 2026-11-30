package build

import (
	"os"
	"path/filepath"
	"testing"
)

func capacityInputs(t *testing.T, inputs map[string]string) (string, string) {
	t.Helper()
	root := t.TempDir()
	for name, contents := range inputs {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "cgroup"), 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "proc"), filepath.Join(root, "cgroup")
}

func TestCapacityHonoursEveryAncestorAndFractionalCPUQuota(t *testing.T) {
	proc, cgroup := capacityInputs(t, map[string]string{
		"proc/meminfo":                    "MemTotal: 16384 kB\nMemAvailable: 8192 kB\nSwapFree: 99999999 kB\n",
		"proc/self/cgroup":                "0::/jobs/test\n",
		"cgroup/jobs/test/memory.max":     "10485760\n",
		"cgroup/jobs/test/memory.current": "2097152\n",
		"cgroup/jobs/test/cpu.max":        "max 100000\n",
		"cgroup/jobs/memory.max":          "10485760\n",
		"cgroup/jobs/memory.current":      "9437184\n",
		"cgroup/jobs/cpu.max":             "50000 100000\n",
		"cgroup/cpu.max":                  "200000 100000\n",
	})
	capacity, err := capacityAt(proc, cgroup, 4)
	if err != nil {
		t.Fatal(err)
	}
	if capacity.AvailableBytes != 1024*1024 || capacity.GuestAvailableBytes != 8*1024*1024 || capacity.AffinityCPUs != 4 || capacity.EffectiveCPUs != 0.5 {
		t.Fatalf("capacity=%+v", capacity)
	}
	if len(capacity.Ancestors) != 3 || capacity.Ancestors[1].Path != "jobs" || capacity.Ancestors[2].Path != "." {
		t.Fatalf("ancestor trace=%+v", capacity.Ancestors)
	}
}

func TestCapacityUsesGuestMemoryWhenControllersAreUnlimited(t *testing.T) {
	proc, cgroup := capacityInputs(t, map[string]string{
		"proc/meminfo":     "MemTotal: 16384 kB\nMemAvailable: 8192 kB\n",
		"proc/self/cgroup": "0::/\n",
	})
	capacity, err := capacityAt(proc, cgroup, 6)
	if err != nil || capacity.AvailableBytes != 8*1024*1024 || capacity.EffectiveCPUs != 6 || len(capacity.Ancestors) != 1 {
		t.Fatalf("capacity=%+v err=%v", capacity, err)
	}
}

func TestCapacityPreservesZeroHeadroom(t *testing.T) {
	for _, available := range []string{"0", "8192"} {
		t.Run(available, func(t *testing.T) {
			proc, cgroup := capacityInputs(t, map[string]string{
				"proc/meminfo":          "MemTotal: 16384 kB\nMemAvailable: " + available + " kB\nSwapFree: 99999999 kB\n",
				"proc/self/cgroup":      "0::/\n",
				"cgroup/memory.max":     "1000000\n",
				"cgroup/memory.current": "2000000\n",
			})
			capacity, err := capacityAt(proc, cgroup, 1)
			if err != nil || capacity.AvailableBytes != 0 {
				t.Fatalf("capacity=%+v err=%v", capacity, err)
			}
		})
	}
}

func TestUnknownCapacityCannotSupplyAnAdmissionMeasurement(t *testing.T) {
	for name, change := range map[string]map[string]string{
		"missing guest available memory": {"proc/meminfo": "MemTotal: 16384 kB\n"},
		"inconsistent guest memory":      {"proc/meminfo": "MemTotal: 1024 kB\nMemAvailable: 8192 kB\n"},
		"unknown membership":             {"proc/self/cgroup": "2:memory:/jobs\n"},
		"membership escape":              {"proc/self/cgroup": "0::/../../outside\n"},
		"missing finite usage":           {"cgroup/memory.max": "1000000\n"},
		"invalid CPU period":             {"cgroup/cpu.max": "max 0\n"},
		"invalid CPU quota":              {"cgroup/cpu.max": "invalid 100000\n"},
	} {
		t.Run(name, func(t *testing.T) {
			inputs := map[string]string{
				"proc/meminfo":     "MemTotal: 16384 kB\nMemAvailable: 8192 kB\n",
				"proc/self/cgroup": "0::/\n",
			}
			for path, contents := range change {
				inputs[path] = contents
			}
			proc, cgroup := capacityInputs(t, inputs)
			if capacity, err := capacityAt(proc, cgroup, 4); err == nil {
				t.Fatalf("unknown measurement was accepted: %+v", capacity)
			}
		})
	}
}
