package scorecard

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CPUQuota is the tightest CPU quota, in CPUs, on this process's cgroup or any cgroup above
// it, as cgroup v2's cpu.max sets it: 4 under systemd's CPUQuota=400%. It is zero when no
// cgroup sets one, or the cgroups cannot be read.
func CPUQuota() float64 {
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0
	}
	return cgroupQuota("/sys/fs/cgroup", string(membership))
}

// cgroupQuota reads cpu.max in the cgroup that membership, the text of /proc/self/cgroup,
// names under root, and in each cgroup above it up to root, and answers the tightest quota.
func cgroupQuota(root, membership string) float64 {
	var path string
	for line := range strings.SplitSeq(membership, "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			path = rest
		}
	}
	if path == "" {
		return 0
	}
	tightest := 0.0
	for dir := filepath.Join(root, filepath.Clean("/"+path)); strings.HasPrefix(dir, root); dir = filepath.Dir(dir) {
		if quota := cpuMax(filepath.Join(dir, "cpu.max")); quota > 0 && (tightest == 0 || quota < tightest) {
			tightest = quota
		}
		if dir == root {
			break
		}
	}
	return tightest
}

// cpuMax is the quota a cpu.max file sets in CPUs, "400000 100000" being 4, and zero for
// "max", for none or for a file it cannot read.
func cpuMax(path string) float64 {
	data, err := os.ReadFile(path) // #nosec G304 -- a cgroup's cpu.max under /sys/fs/cgroup.
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return 0
	}
	quota, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	period, err := strconv.ParseFloat(fields[1], 64)
	if err != nil || period <= 0 {
		return 0
	}
	return quota / period
}
