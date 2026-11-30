package machined

import (
	"strings"
	"testing"
)

func TestNetworkServiceUnitObservationsRefuseOverridesAndWaitForJobs(t *testing.T) {
	t.Parallel()
	name := "forge-net-" + strings.Repeat("a", 32) + ".service"
	base := "LoadState=loaded\nActiveState=active\nMainPID=1234\nInvocationID=" + strings.Repeat("b", 32) + "\nControlGroup=/system.slice/" + name + "\nFragmentPath=/run/systemd/system/" + name + "\nDropInPaths=\nJob=\n"
	ready, err := parseNetworkServiceUnit([]byte(base), nil, name)
	if err != nil || !ready.active || ready.pending || ready.pid != 1234 {
		t.Fatal(ready, err)
	}
	queued, err := parseNetworkServiceUnit([]byte(strings.ReplaceAll(base, "Job=\n", "Job=42\n")), nil, name)
	if err != nil || !queued.pending {
		t.Fatal("queued job advertised readiness", queued, err)
	}
	for _, changed := range []string{strings.ReplaceAll(base, "DropInPaths=\n", "DropInPaths=/etc/systemd/system/service.d/override.conf\n"), strings.ReplaceAll(base, "FragmentPath=/run/", "FragmentPath=/etc/"), strings.ReplaceAll(base, "MainPID=1234", "MainPID=0"), strings.ReplaceAll(base, "Job=\n", ""), base + "MainPID=4567\n", strings.ReplaceAll(base, "ControlGroup=/system.slice/", "ControlGroup=/foreign/")} {
		if _, err := parseNetworkServiceUnit([]byte(changed), nil, name); err == nil {
			t.Fatal("accepted ambiguous or foreign process identity", changed)
		}
	}
}
