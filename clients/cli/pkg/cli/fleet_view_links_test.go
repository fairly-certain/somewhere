package cli

import (
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
)

// A machine another host owns keeps no <machine>.localhost link here: only the
// owner's forged serves it. This host's machines keep theirs, and a link that
// is not a .localhost one passes through.
func TestFleetSnapshotBlanksLocalhostLinksOfOtherHostsMachines(t *testing.T) {
	links := func(name, host string) dashboard.FleetMachine {
		return dashboard.FleetMachine{Name: name, State: "running", FrontendURL: "http://" + name + "." + host + ":30000/", MISURL: "http://" + name + "." + host + ":8080/mis/"}
	}
	var mine, theirs, theirsSW, direct viewMachine
	mine.Source, mine.Fleet = "local", links("int-1", "sw.localhost")
	theirs.Source, theirs.Fleet = "dmn_other/local", links("int-2", "localhost")
	theirsSW.Source, theirsSW.Fleet = "dmn_other/local", links("int-4", "sw.localhost")
	direct.Source, direct.Fleet = "dmn_other/local", links("int-3", "forge.test")
	view := machinesView{rows: []viewMachine{mine, theirs, theirsSW, direct}, order: []string{"local", "dmn_other/local"}}
	snapshot := view.snapshot("this", "v1", time.Now())
	got := map[string]dashboard.FleetMachine{}
	for _, host := range snapshot.Hosts {
		for _, machine := range host.Machines {
			got[machine.Name] = machine
		}
	}
	if got["int-1"].FrontendURL != "http://int-1.sw.localhost:30000/" || got["int-1"].MISURL != "http://int-1.sw.localhost:8080/mis/" {
		t.Fatalf("this host's machine lost its links: %+v", got["int-1"])
	}
	if got["int-2"].FrontendURL != "" || got["int-2"].MISURL != "" {
		t.Fatalf("another host's .localhost links were kept: %+v", got["int-2"])
	}
	if got["int-4"].FrontendURL != "" || got["int-4"].MISURL != "" {
		t.Fatalf("another host's .sw.localhost links were kept: %+v", got["int-4"])
	}
	if got["int-3"].FrontendURL != "http://int-3.forge.test:30000/" {
		t.Fatalf("another host's direct link was dropped: %+v", got["int-3"])
	}
}

func TestMachinesViewResolveMatchesProviderInstance(t *testing.T) {
	small := viewMachine{
		Source:           "boat-app-small",
		Host:             "maybe",
		Machine:          "boat/quick-check",
		ProviderInstance: "boat-app-small",
		Fleet:            dashboard.FleetMachine{Name: "quick-check", Provider: "boat"},
	}
	full := viewMachine{
		Source:           "boat-app-full",
		Host:             "maybe",
		Machine:          "boat/int-9313",
		ProviderInstance: "boat-app-full",
		Fleet:            dashboard.FleetMachine{Name: "int-9313", Provider: "boat"},
	}
	view := machinesView{
		rows:  []viewMachine{small, full},
		order: []string{"boat-app-small", "boat-app-full"},
	}
	for _, query := range []string{"quick-check", "boat/quick-check", "boat-app-small/quick-check"} {
		row, err := view.resolve(query, "", "maybe")
		if err != nil {
			t.Fatalf("resolve(%q): %v", query, err)
		}
		if row.ProviderInstance != "boat-app-small" || row.Fleet.Name != "quick-check" {
			t.Fatalf("resolve(%q) = %+v", query, row)
		}
	}
	row, err := view.resolve("boat-app-full/9313", "", "maybe")
	if err != nil {
		t.Fatalf("resolve ticket under provider instance: %v", err)
	}
	if row.Machine != "boat/int-9313" {
		t.Fatalf("resolve(boat-app-full/9313) = %+v", row)
	}
}
