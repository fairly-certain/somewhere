// Package capacity reports host pressure without changing VM limits or waking guests.
package capacity

import (
	"context"
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Reader supplies capacity for the selected host provider.
type Reader interface {
	HostResources(context.Context) (Report, error)
}

type storageResourceReporter interface {
	StorageResources(context.Context, runner.Runner) (guestinfo.StorageResources, error)
}

type runtimeResourceReporter interface {
	RuntimeResources(context.Context, runner.Runner) (guestinfo.RuntimeResources, error)
}

type Report struct {
	Runtime      *guestinfo.RuntimeResources `json:"runtime,omitempty"`
	RuntimeError string                      `json:"runtime_error,omitempty"`
	TotalMiB     int                         `json:"total_mib"`
	AvailableMiB int                         `json:"available_mib"`
	StorageTotal uint64                      `json:"storage_total,omitempty"`
	StorageUsed  uint64                      `json:"storage_used,omitempty"`
	Warning      string                      `json:"warning,omitempty"`
}

// Read reports this host's memory, with the provider's storage and runtime totals when it
// reports them. Memory is read the host operating system's way: free -m on Linux, and
// sysctl hw.memsize with vm_stat on macOS, so an Apple host's facts carry its memory as a
// Linux host's do. Any other system has no memory reading and returns an error.
func Read(ctx context.Context, r runner.Runner, provider any) (Report, error) {
	return read(ctx, r, provider, runtime.GOOS)
}

func read(ctx context.Context, r runner.Runner, provider any, goos string) (Report, error) {
	result := Report{}
	var err error
	switch goos {
	case "linux":
		result.TotalMiB, result.AvailableMiB, err = linuxMemory(ctx, r)
	case "darwin":
		result.TotalMiB, result.AvailableMiB, err = darwinMemory(ctx, r)
	default:
		err = fmt.Errorf("no host memory reading on %s", goos)
	}
	if err != nil {
		return result, err
	}
	if result.TotalMiB <= 0 {
		return result, fmt.Errorf("host memory response unavailable")
	}
	if result.AvailableMiB < result.TotalMiB/10 {
		result.Warning = "Host memory is under pressure; sleep unused machines before waking more."
	}
	if reporter, ok := provider.(storageResourceReporter); ok {
		storage, readErr := reporter.StorageResources(ctx, r)
		if readErr != nil {
			result.Warning = strings.TrimSpace(result.Warning + " Storage usage unavailable: " + readErr.Error())
		} else {
			result.StorageTotal, result.StorageUsed = storage.TotalBytes, storage.UsedBytes
		}
	}
	if reporter, ok := provider.(runtimeResourceReporter); ok {
		totals, readErr := reporter.RuntimeResources(ctx, r)
		if readErr != nil {
			result.RuntimeError = readErr.Error()
		} else {
			result.Runtime = &totals
		}
	}
	return result, nil
}

// linuxMemory is the total and available MiB free -m reports.
func linuxMemory(ctx context.Context, r runner.Runner) (total, available int, err error) {
	reply, err := r.Run(ctx, runner.Command{Name: "free", Args: []string{"-m"}})
	if err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(string(reply.Stdout), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 || fields[0] != "Mem:" {
			continue
		}
		total, _ = strconv.Atoi(fields[1])
		available, _ = strconv.Atoi(fields[6])
	}
	return total, available, nil
}

// vmStatPage is vm_stat's page size, and vmStatCount one of its page counts.
var (
	vmStatPage  = regexp.MustCompile(`page size of (\d+) bytes`)
	vmStatCount = regexp.MustCompile(`^Pages (free|inactive|speculative):\s+(\d+)\.?$`)
)

// darwinMemory is the total MiB sysctl hw.memsize reports and the available MiB vm_stat
// reports: the free, inactive and speculative pages, which macOS hands out without
// swapping, as free -m's available column counts reclaimable memory.
func darwinMemory(ctx context.Context, r runner.Runner) (total, available int, err error) {
	reply, err := r.Run(ctx, runner.Command{Name: "sysctl", Args: []string{"-n", "hw.memsize"}})
	if err != nil {
		return 0, 0, err
	}
	bytes, err := strconv.ParseInt(strings.TrimSpace(string(reply.Stdout)), 10, 64)
	if err != nil || bytes <= 0 {
		return 0, 0, fmt.Errorf("sysctl hw.memsize answered %q", strings.TrimSpace(string(reply.Stdout)))
	}
	reply, err = r.Run(ctx, runner.Command{Name: "vm_stat"})
	if err != nil {
		return 0, 0, err
	}
	page, pages := int64(0), int64(0)
	for _, line := range strings.Split(string(reply.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if m := vmStatPage.FindStringSubmatch(line); m != nil {
			page, _ = strconv.ParseInt(m[1], 10, 64)
		}
		if m := vmStatCount.FindStringSubmatch(line); m != nil {
			n, _ := strconv.ParseInt(m[2], 10, 64)
			pages += n
		}
	}
	if page <= 0 {
		return 0, 0, fmt.Errorf("vm_stat named no page size")
	}
	return int(bytes >> 20), int(pages * page >> 20), nil
}

func (r Report) WakeWarning(requiredMiB int) string {
	if requiredMiB > 0 && r.AvailableMiB < requiredMiB+2048 {
		return fmt.Sprintf("This VM is configured for %d MiB, but the host has %d MiB available. Sleep unused VMs first; waking several may cause memory pressure.", requiredMiB, r.AvailableMiB)
	}
	if r.RuntimeError != "" {
		return "Runtime resource observations are unavailable; check the host runtime before waking more machines."
	}
	return r.Warning
}
