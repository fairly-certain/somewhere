package machined

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This boundary uses real directory ownership, including the transition made
// by jailer, without creating a VM, a device node or shared runtime state.
func TestRootNativeJailFollowsJailerOwnership(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to exercise distinct filesystem owners")
	}
	directory := t.TempDir()
	id, machine := strings.Repeat("a", 32), strings.Repeat("b", 32)
	jail := filepath.Join(directory, "j", "firecracker", id, "root")
	attempt := LaunchAttempt{ID: id, MachineID: machine, Mode: canaryMode, HostBootID: "00000000-0000-0000-0000-000000000000", Plan: LaunchReview{ReviewID: id, MachineID: machine, JailRoot: jail, APISocket: filepath.Join(jail, "a.sock"), VSockSocket: filepath.Join(jail, "v.sock"), UnitName: "forge-vm-" + machine + "-" + id + ".service", Root: RootDisk{MachineID: machine}, Identity: HostIdentity{MachineID: machine, UID: 65534, GID: 65534}}}
	native := nativeLauncher{directory: directory}
	opened, err := native.openJail(attempt, true, jailBeforeLaunch)
	if err != nil {
		t.Fatal("prelaunch jail preparation refused", err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}

	refuse := func(phase jailPhase) {
		t.Helper()
		opened, err := native.openJail(attempt, false, phase)
		if err == nil {
			_ = opened.Close()
			t.Fatal("jail with an invalid lifecycle owner was accepted")
		}
	}
	refuse(jailAfterLaunch)
	if err := os.Chown(jail, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	opened, err = native.openJail(attempt, false, jailAfterLaunch)
	if err != nil {
		t.Fatal("exact running jailer ownership refused", err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}

	refuse(jailBeforeLaunch)
	for _, outer := range []string{filepath.Dir(jail), filepath.Dir(filepath.Dir(jail)), filepath.Join(directory, "j")} {
		if err := os.Chown(outer, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		refuse(jailAfterLaunch)
		if err := os.Chown(outer, 0, os.Getegid()); err != nil {
			t.Fatal(err)
		}
	}
	for _, owner := range [][2]int{{65533, 65534}, {65534, 65533}, {0, 0}} {
		if err := os.Chown(jail, owner[0], owner[1]); err != nil {
			t.Fatal(err)
		}
		refuse(jailAfterLaunch)
	}
	if err := os.Chown(jail, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(jail, 0o770); err != nil {
		t.Fatal(err)
	}
	refuse(jailAfterLaunch)
}
