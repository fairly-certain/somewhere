//go:build !linux

package scorecard

// CPUQuota is zero where no cgroup sets a CPU quota.
func CPUQuota() float64 { return 0 }
