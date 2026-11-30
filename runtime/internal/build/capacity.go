package build

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Capacity is a current guest measurement. Swap never contributes to headroom.
type Capacity struct {
	SchemaVersion       int                `json:"schemaVersion" yaml:"schemaVersion"`
	AvailableBytes      int64              `json:"availableBytes" yaml:"availableBytes"`
	GuestAvailableBytes int64              `json:"guestAvailableBytes" yaml:"guestAvailableBytes"`
	GuestTotalBytes     int64              `json:"guestTotalBytes" yaml:"guestTotalBytes"`
	AffinityCPUs        int                `json:"affinityCPUs" yaml:"affinityCPUs"`
	EffectiveCPUs       float64            `json:"effectiveCPUs" yaml:"effectiveCPUs"`
	Ancestors           []CapacityAncestor `json:"ancestors" yaml:"ancestors"`
}

// CapacityAncestor records each visible cgroup restriction, including unlimited nodes.
type CapacityAncestor struct {
	Path          string   `json:"path" yaml:"path"`
	MaximumBytes  *int64   `json:"maximumBytes" yaml:"maximumBytes"`
	CurrentBytes  *int64   `json:"currentBytes" yaml:"currentBytes"`
	HeadroomBytes *int64   `json:"headroomBytes" yaml:"headroomBytes"`
	CPUQuota      *float64 `json:"cpuQuota" yaml:"cpuQuota"`
}

// ProbeCapacity reads effective Linux limits inside the guest that runs the work.
func ProbeCapacity() (Capacity, error) {
	affinity, err := kernelAffinityCount()
	if err != nil {
		return Capacity{}, err
	}
	return capacityAt("/proc", "/sys/fs/cgroup", affinity)
}

func capacityAt(procRoot, cgroupRoot string, affinity int) (Capacity, error) {
	result := Capacity{SchemaVersion: 1, AffinityCPUs: affinity, EffectiveCPUs: float64(affinity)}
	if affinity <= 0 {
		return result, fmt.Errorf("kernel CPU affinity is unavailable")
	}
	values, err := readCapacityFields(filepath.Join(procRoot, "meminfo"))
	if err != nil {
		return result, err
	}
	for key, destination := range map[string]*int64{"MemAvailable": &result.GuestAvailableBytes, "MemTotal": &result.GuestTotalBytes} {
		fields := strings.Fields(values[key])
		if len(fields) != 2 || fields[1] != "kB" {
			return result, fmt.Errorf("guest memory measurement %s is unavailable", key)
		}
		value, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || value < 0 || (key == "MemTotal" && value == 0) || value > 1<<50 {
			return result, fmt.Errorf("guest memory measurement %s is invalid", key)
		}
		*destination = value * 1024
	}
	if result.GuestAvailableBytes > result.GuestTotalBytes {
		return result, fmt.Errorf("guest available memory exceeds its total")
	}
	result.AvailableBytes = result.GuestAvailableBytes
	membership, err := os.ReadFile(filepath.Join(procRoot, "self/cgroup"))
	if err != nil {
		return result, err
	}
	relative := ""
	for line := range strings.SplitSeq(string(membership), "\n") {
		if suffix, ok := strings.CutPrefix(line, "0::/"); ok {
			relative = filepath.Clean(suffix)
			break
		}
	}
	if relative == "" || filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, "../") {
		return result, fmt.Errorf("readable cgroup v2 membership is required")
	}
	for {
		path := filepath.Join(cgroupRoot, relative)
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			return result, fmt.Errorf("guest cgroup membership is unavailable")
		}
		ancestor, err := readCapacityAncestor(path, relative)
		if err != nil {
			return result, err
		}
		if ancestor.HeadroomBytes != nil {
			result.AvailableBytes = min(result.AvailableBytes, *ancestor.HeadroomBytes)
		}
		if ancestor.CPUQuota != nil {
			result.EffectiveCPUs = min(result.EffectiveCPUs, *ancestor.CPUQuota)
		}
		result.Ancestors = append(result.Ancestors, ancestor)
		if relative == "." {
			break
		}
		relative = filepath.Dir(relative)
	}
	return result, nil
}

func readCapacityFields(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	values := make(map[string]string)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if key, value, ok := strings.Cut(scanner.Text(), ":"); ok {
			values[key] = strings.TrimSpace(value)
		}
	}
	return values, scanner.Err()
}

func optionalCapacityValue(path string) (string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		// A disabled controller has no limit here; ancestors still apply.
		return "", nil
	}
	return strings.TrimSpace(string(data)), err
}

func readCapacityAncestor(path, relative string) (CapacityAncestor, error) {
	result := CapacityAncestor{Path: relative}
	maximum, err := optionalCapacityValue(filepath.Join(path, "memory.max"))
	if err != nil {
		return result, err
	}
	current, err := optionalCapacityValue(filepath.Join(path, "memory.current"))
	if err != nil {
		return result, err
	}
	if current != "" {
		value, err := strconv.ParseInt(current, 10, 64)
		if err != nil || value < 0 {
			return result, fmt.Errorf("invalid cgroup memory usage")
		}
		result.CurrentBytes = &value
	}
	if maximum != "" && maximum != "max" {
		value, err := strconv.ParseInt(maximum, 10, 64)
		if err != nil || value <= 0 || result.CurrentBytes == nil {
			return result, fmt.Errorf("finite cgroup memory requires a valid limit and current usage")
		}
		result.MaximumBytes = &value
		headroom := max(value-*result.CurrentBytes, 0)
		result.HeadroomBytes = &headroom
	}
	quota, err := optionalCapacityValue(filepath.Join(path, "cpu.max"))
	if err != nil {
		return result, err
	}
	if quota != "" {
		fields := strings.Fields(quota)
		if len(fields) != 2 {
			return result, fmt.Errorf("invalid cgroup CPU quota")
		}
		period, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || period <= 0 {
			return result, fmt.Errorf("invalid cgroup CPU period")
		}
		if fields[0] != "max" {
			limit, err := strconv.ParseInt(fields[0], 10, 64)
			if err != nil || limit <= 0 {
				return result, fmt.Errorf("invalid finite cgroup CPU quota")
			}
			cpus := float64(limit) / float64(period)
			result.CPUQuota = &cpus
		}
	}
	return result, nil
}
