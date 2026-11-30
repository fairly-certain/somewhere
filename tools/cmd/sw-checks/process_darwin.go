package main

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// stepAttributes is nil on the Mac, which has no Pdeathsig: a step dies with make's process
// group, which it shares, as it did before the steps ran in groups. A SIGKILL to forge-checks
// alone leaves its running steps behind, as a SIGKILL to the serial runner did.
func stepAttributes() *syscall.SysProcAttr { return nil }

// parents maps each running process to its parent, from the kernel's process table.
func parents() map[int]int {
	out := map[int]int{}
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return out
	}
	for _, p := range procs {
		out[int(p.Proc.P_pid)] = int(p.Eproc.Ppid)
	}
	return out
}
