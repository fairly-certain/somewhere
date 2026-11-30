package main

import (
	"syscall"
	"testing"
)

// On Linux a SIGKILL to forge-checks alone ends each running step (Pdeathsig). The step's
// children are in make's process group and end with it.
func TestAKillOfForgeChecksAloneEndsTheStep(t *testing.T) {
	helper, shell, _ := startHelper(t)
	if err := syscall.Kill(helper.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	gone(t, shell)
}
