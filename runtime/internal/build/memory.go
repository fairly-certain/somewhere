package build

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// MachineMemoryMiB is the memory this guest may use: the cgroup limit the
// provider set (Apple container, Firecracker) or, where the VM has no limit
// below its RAM, MemTotal.
func MachineMemoryMiB() int {
	if data, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		if value, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); err == nil && value > 0 {
			return int(value / (1024 * 1024))
		}
	}
	return memTotalMiB()
}

func memTotalMiB() int {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kib, _ := strconv.Atoi(fields[1])
			return kib / 1024
		}
	}
	return 0
}

// Ceiling is the memory a build may use on a machine: the machine's memory
// minus the headroom the OS, PostgreSQL, memcached and caches need. The
// headroom defaults to 1 GiB on machines up to 6 GiB and 2 GiB above that.
func Ceiling(machineMiB, headroomMiB int) int {
	if machineMiB <= 0 {
		return 0
	}
	if headroomMiB <= 0 {
		headroomMiB = DefaultHeadroomMiB(machineMiB)
	}
	return max(machineMiB-headroomMiB, 512)
}

// DefaultHeadroomMiB is what the machine keeps for everything but the build.
func DefaultHeadroomMiB(machineMiB int) int {
	if machineMiB <= 6144 {
		return 1024
	}
	return 2048
}

// SlotsFor is how many builds may run at once: one, or two on machines of
// about 12 GiB and up. The threshold sits below 12 GiB because a 12 GiB VM
// reports a MemTotal of about 11.7 GiB (the kernel keeps the rest), which
// left a measured 12 GiB Incus machine with one slot.
func SlotsFor(machineMiB int) int {
	if machineMiB >= 11*1024 {
		return 2
	}
	return 1
}

var enforceOnce = sync.OnceValue(func() bool {
	for _, name := range []string{"sudo", "systemd-run", "systemctl", "choom"} {
		if _, err := exec.LookPath(name); err != nil {
			return false
		}
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return false
	}
	// sudo -n fails fast when a password would be needed.
	return exec.Command("sudo", "-n", "true").Run() == nil //nolint:forbidigo // debt(process): probes sudo -n for a passwordless sudo
})

// canEnforce reports whether this guest can run builds in memory-limited
// scopes: cgroup v2, systemd, choom and passwordless sudo, since container and VM
// execs have no user session bus for systemd-run --user.
func canEnforce() bool { return enforceOnce() }
