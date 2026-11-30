package cli

import (
	"testing"
)

// forge aws sync names one machine or --all, and an ambiguous target reaches neither the
// daemon nor a machine.
func TestAWSSyncCLIRequiresOneTarget(t *testing.T) {
	for _, args := range [][]string{{"aws", "sync"}, {"aws", "sync", "int-1001", "--all"}} {
		if _, _, err := executeMachine(t, &fakeMachine{}, "", args...); err == nil || reason(err) != "SW_AWS_TARGET_REQUIRED" {
			t.Fatalf("%v: %v", args, err)
		}
	}
}
