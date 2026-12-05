package cli

import (
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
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

func TestMachinesViewResolvePrefersLocalForSharedCloudMachine(t *testing.T) {
	localBoat := viewMachine{
		Owner:            "dmn_local",
		Source:           "boat",
		Host:             "linux-workstation",
		Machine:          "boat/my-sandbox",
		ProviderInstance: "boat",
		ExternalID:       "bx_123",
		Fleet:            dashboard.FleetMachine{Name: "my-sandbox", Provider: "boat"},
	}
	peerBoat := viewMachine{
		Owner:            "dmn_01M8W66JHC0PKSDS59VTH2D95J",
		Source:           "dmn_01M8W66JHC0PKSDS59VTH2D95J/boat",
		Host:             "michels-macbook-pro",
		Machine:          "boat/my-sandbox",
		ProviderInstance: "boat",
		ExternalID:       "bx_123",
		Fleet:            dashboard.FleetMachine{Name: "my-sandbox", Provider: "boat"},
	}
	localDaytona := viewMachine{
		Owner:            "dmn_local",
		Source:           "daytona",
		Host:             "linux-workstation",
		Machine:          "daytona/eval-1",
		ProviderInstance: "daytona",
		ExternalID:       "dy_eval1",
		Fleet:            dashboard.FleetMachine{Name: "eval-1", Provider: "daytona"},
	}
	peerDaytona := viewMachine{
		Owner:            "dmn_01M8W66JHC0PKSDS59VTH2D95J",
		Source:           "dmn_01M8W66JHC0PKSDS59VTH2D95J/daytona",
		Host:             "michels-macbook-pro",
		Machine:          "daytona/eval-1",
		ProviderInstance: "daytona",
		ExternalID:       "dy_eval1",
		Fleet:            dashboard.FleetMachine{Name: "eval-1", Provider: "daytona"},
	}
	emptyIDLocal := viewMachine{
		Owner:            "dmn_local",
		Source:           "daytona",
		Host:             "linux-workstation",
		Machine:          "daytona/no-ext-id",
		ProviderInstance: "daytona",
		Fleet:            dashboard.FleetMachine{Name: "no-ext-id", Provider: "daytona"},
	}
	emptyIDPeer := viewMachine{
		Owner:            "dmn_01M8W66JHC0PKSDS59VTH2D95J",
		Source:           "dmn_01M8W66JHC0PKSDS59VTH2D95J/daytona",
		Host:             "michels-macbook-pro",
		Machine:          "daytona/no-ext-id",
		ProviderInstance: "daytona",
		Fleet:            dashboard.FleetMachine{Name: "no-ext-id", Provider: "daytona"},
	}
	partialIDLocal := viewMachine{
		Owner:            "dmn_local",
		Source:           "boat",
		Host:             "linux-workstation",
		Machine:          "boat/half-id",
		ProviderInstance: "boat",
		ExternalID:       "bx_half1",
		Fleet:            dashboard.FleetMachine{Name: "half-id", Provider: "boat"},
	}
	partialIDPeer := viewMachine{
		Owner:            "dmn_01M8W66JHC0PKSDS59VTH2D95J",
		Source:           "dmn_01M8W66JHC0PKSDS59VTH2D95J/boat",
		Host:             "michels-macbook-pro",
		Machine:          "boat/half-id",
		ProviderInstance: "boat",
		Fleet:            dashboard.FleetMachine{Name: "half-id", Provider: "boat"},
	}
	localVM := viewMachine{
		Owner:            "dmn_local",
		Source:           "local",
		Host:             "linux-workstation",
		Machine:          "firecracker/dev",
		ProviderInstance: "local",
		Fleet:            dashboard.FleetMachine{Name: "dev", Provider: "firecracker"},
	}
	peerVM := viewMachine{
		Owner:            "dmn_01M8W66JHC0PKSDS59VTH2D95J",
		Source:           "dmn_01M8W66JHC0PKSDS59VTH2D95J/local",
		Host:             "michels-macbook-pro",
		Machine:          "apple/dev",
		ProviderInstance: "local",
		Fleet:            dashboard.FleetMachine{Name: "dev", Provider: "apple"},
	}
	diffAcctLocal := viewMachine{
		Owner:            "dmn_local",
		Source:           "boat",
		Host:             "linux-workstation",
		Machine:          "boat/same-name",
		ProviderInstance: "boat",
		ExternalID:       "bx_acct1",
		Fleet:            dashboard.FleetMachine{Name: "same-name", Provider: "boat"},
	}
	diffAcctPeer := viewMachine{
		Owner:            "dmn_01M8W66JHC0PKSDS59VTH2D95J",
		Source:           "dmn_01M8W66JHC0PKSDS59VTH2D95J/boat",
		Host:             "michels-macbook-pro",
		Machine:          "boat/same-name",
		ProviderInstance: "boat",
		ExternalID:       "bx_acct2",
		Fleet:            dashboard.FleetMachine{Name: "same-name", Provider: "boat"},
	}

	view := machinesView{
		rows: []viewMachine{
			peerBoat, localBoat,
			peerDaytona, localDaytona,
			emptyIDLocal, emptyIDPeer,
			partialIDLocal, partialIDPeer,
			localVM, peerVM,
			diffAcctLocal, diffAcctPeer,
		},
		order: []string{
			"dmn_01M8W66JHC0PKSDS59VTH2D95J/boat", "boat",
			"dmn_01M8W66JHC0PKSDS59VTH2D95J/daytona", "daytona",
			"local", "dmn_01M8W66JHC0PKSDS59VTH2D95J/local",
		},
	}

	for _, query := range []string{"boat/my-sandbox", "my-sandbox"} {
		row, err := view.resolve(query, "", "linux-workstation")
		if err != nil {
			t.Fatalf("resolve(%q) without --host failed: %v", query, err)
		}
		if row.Source != "boat" {
			t.Fatalf("resolve(%q) picked %q, want local source \"boat\"", query, row.Source)
		}
	}
	row, err := view.resolve("daytona/eval-1", "", "linux-workstation")
	if err != nil || row.Source != "daytona" {
		t.Fatalf("resolve(daytona/eval-1) = (%+v, %v), want local daytona", row, err)
	}
	// Explicit --host selects the federated peer copy.
	peerRow, err := view.resolve("boat/my-sandbox", "michels-macbook-pro", "linux-workstation")
	if err != nil || peerRow.Source != "dmn_01M8W66JHC0PKSDS59VTH2D95J/boat" {
		t.Fatalf("resolve with explicit --host = (%+v, %v), want peer row", peerRow, err)
	}
	// Distinct local/peer host VMs remain ambiguous without --host.
	if _, err := view.resolve("dev", "", "linux-workstation"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
		t.Fatalf("resolve(dev) across Firecracker and Apple = %v, want SW_MACHINE_AMBIGUOUS", err)
	}
	// Distinct cloud accounts (conflicting ExternalIDs) remain ambiguous without --host.
	if _, err := view.resolve("boat/same-name", "", "linux-workstation"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
		t.Fatalf("resolve(boat/same-name) with distinct external IDs = %v, want SW_MACHINE_AMBIGUOUS", err)
	}
	// Missing/empty ExternalIDs fail closed with SW_MACHINE_AMBIGUOUS (never falsely collapse).
	if _, err := view.resolve("daytona/no-ext-id", "", "linux-workstation"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
		t.Fatalf("resolve(daytona/no-ext-id) with empty external IDs = %v, want SW_MACHINE_AMBIGUOUS", err)
	}
	if _, err := view.resolve("boat/half-id", "", "linux-workstation"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
		t.Fatalf("resolve(boat/half-id) with one empty external ID = %v, want SW_MACHINE_AMBIGUOUS", err)
	}
	// Guard kind != "local" in isRemoteCloudMachine.
	if isRemoteCloudMachine(viewMachine{Machine: "bare", ProviderInstance: "local"}) {
		t.Fatal("isRemoteCloudMachine must return false for provider_instance=\"local\"")
	}
}

func TestMachinesViewResolveSharedRemoteCloudPeerReachabilityAndFailClosed(t *testing.T) {
	peerA := "dmn_01PEERAAAAAAAAAAAAAAAAAAAAAA"
	peerB := "dmn_01PEERBBBBBBBBBBBBBBBBBBBBBB"

	makePeerRow := func(owner, host, freshness string) viewMachine {
		return viewMachine{
			Owner:            owner,
			Source:           owner + "/boat",
			OwnerFreshness:   freshness,
			Host:             host,
			Machine:          "boat/shared-app",
			ProviderInstance: "boat",
			ExternalID:       "bx_shared_1",
			Fleet:            dashboard.FleetMachine{Name: "shared-app", Provider: "boat"},
		}
	}

	t.Run("one reachable peer and one stale peer selects reachable peer", func(t *testing.T) {
		view := machinesView{
			rows:  []viewMachine{makePeerRow(peerA, "mac-a", "stale"), makePeerRow(peerB, "mac-b", "current")},
			order: []string{peerA + "/boat", peerB + "/boat"},
			coverage: map[string]contract.CoverageEntry{
				peerA + "/boat": {Source: peerA + "/boat", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessStale},
				peerB + "/boat": {Source: peerB + "/boat", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
			},
			authorities: map[string]contract.CoverageEntry{
				peerA: {Source: peerA, Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessStale},
				peerB: {Source: peerB, Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
			},
		}
		row, err := view.resolve("boat/shared-app", "", "linux-workstation")
		if err != nil {
			t.Fatalf("expected reachable peer to resolve, got %v", err)
		}
		if row.Owner != peerB {
			t.Fatalf("got owner %q, want %q", row.Owner, peerB)
		}
	})

	t.Run("peer with unreachable authority is excluded in favor of healthy peer", func(t *testing.T) {
		view := machinesView{
			rows:  []viewMachine{makePeerRow(peerA, "mac-a", "current"), makePeerRow(peerB, "mac-b", "current")},
			order: []string{peerA + "/boat", peerB + "/boat"},
			coverage: map[string]contract.CoverageEntry{
				peerA + "/boat": {Source: peerA + "/boat", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
				peerB + "/boat": {Source: peerB + "/boat", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
			},
			authorities: map[string]contract.CoverageEntry{
				peerA: {Source: peerA, Status: contract.CoverageEntryStatusUnavailable, Freshness: contract.CoverageEntryFreshnessStale},
				peerB: {Source: peerB, Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
			},
		}
		row, err := view.resolve("boat/shared-app", "", "linux-workstation")
		if err != nil || row.Owner != peerB {
			t.Fatalf("resolve = (%+v, %v), want peerB", row, err)
		}
	})

	t.Run("multiple reachable peers fail closed with SW_MACHINE_AMBIGUOUS", func(t *testing.T) {
		view := machinesView{
			rows:  []viewMachine{makePeerRow(peerA, "mac-a", "current"), makePeerRow(peerB, "mac-b", "current")},
			order: []string{peerA + "/boat", peerB + "/boat"},
			coverage: map[string]contract.CoverageEntry{
				peerA + "/boat": {Source: peerA + "/boat", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
				peerB + "/boat": {Source: peerB + "/boat", Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
			},
			authorities: map[string]contract.CoverageEntry{
				peerA: {Source: peerA, Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
				peerB: {Source: peerB, Status: contract.CoverageEntryStatusChecked, Freshness: contract.CoverageEntryFreshnessCurrent},
			},
		}
		if _, err := view.resolve("boat/shared-app", "", "linux-workstation"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
			t.Fatalf("expected SW_MACHINE_AMBIGUOUS for multiple reachable peers, got %v", err)
		}
	})

	t.Run("zero reachable peers fail closed with SW_MACHINE_AMBIGUOUS", func(t *testing.T) {
		view := machinesView{
			rows:  []viewMachine{makePeerRow(peerA, "mac-a", "stale"), makePeerRow(peerB, "mac-b", "stale")},
			order: []string{peerA + "/boat", peerB + "/boat"},
		}
		if _, err := view.resolve("boat/shared-app", "", "linux-workstation"); errorCode(err) != "SW_MACHINE_AMBIGUOUS" {
			t.Fatalf("expected SW_MACHINE_AMBIGUOUS for zero reachable peers, got %v", err)
		}
	})
}

func TestMachinesViewHostOfResolvesPeerDisplayName(t *testing.T) {
	peerID := "dmn_01M8W66JHC0PKSDS59VTH2D95J"
	view := machinesView{
		peerNames: map[string]string{
			peerID: "michels-macbook-pro",
		},
		rows: []viewMachine{
			{Source: peerID + "/boat", Host: peerID},
			{Source: peerID + "/daytona", Host: shortDaemon(peerID)},
			{Source: peerID + "/named", Host: "mac-studio"},
		},
		hosts: map[string]dashboard.FleetHost{
			peerID + "/hosts-ulid": {Name: peerID},
		},
		order: []string{
			peerID + "/empty",
			peerID + "/boat",
			peerID + "/daytona",
			peerID + "/named",
			peerID + "/hosts-ulid",
		},
	}

	if got := view.hostOf(peerID+"/empty", "linux"); got != "michels-macbook-pro" {
		t.Errorf("hostOf(empty peer) = %q, want michels-macbook-pro", got)
	}
	if got := view.hostOf(peerID+"/boat", "linux"); got != "michels-macbook-pro" {
		t.Errorf("hostOf(raw ULID host) = %q, want michels-macbook-pro", got)
	}
	if got := view.hostOf(peerID+"/daytona", "linux"); got != "michels-macbook-pro" {
		t.Errorf("hostOf(shortDaemon host) = %q, want michels-macbook-pro", got)
	}
	if got := view.hostOf(peerID+"/hosts-ulid", "linux"); got != "michels-macbook-pro" {
		t.Errorf("hostOf(hosts View raw ULID) = %q, want michels-macbook-pro", got)
	}
	if got := view.hostOf(peerID+"/named", "linux"); got != "mac-studio" {
		t.Errorf("hostOf(explicit hostname) = %q, want mac-studio", got)
	}
}
