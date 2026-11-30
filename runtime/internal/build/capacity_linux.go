package build

import "golang.org/x/sys/unix"

func kernelAffinityCount() (int, error) {
	var cpus unix.CPUSet
	if err := unix.SchedGetaffinity(0, &cpus); err != nil {
		return 0, err
	}
	return cpus.Count(), nil
}
