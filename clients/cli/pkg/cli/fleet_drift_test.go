package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/spf13/cobra"
)

// TestFleetSaysDriftOnce pins the FORGE column: a stopped machine whose
// remembered companion drifted reads "(drift, synced …)" once, and a running
// machine probed live with drift gets the bare "(drift)" marker.
func TestFleetSaysDriftOnce(t *testing.T) {
	verified := time.Now().Add(-6 * time.Hour).Format(time.RFC3339)
	snapshot := dashboard.FleetSnapshot{Hosts: []dashboard.FleetHost{{Name: "mac", Local: true, Machines: []dashboard.FleetMachine{
		{Name: "seed", State: "stopped", SwVersion: "v0.22.4", ForgeVerifiedAt: verified, SwDrift: true, VersionStatus: "drift"},
		{Name: "live", State: "running", SwVersion: "v0.22.4", VersionStatus: "drift"},
	}}}}
	var out bytes.Buffer
	command := &cobra.Command{}
	command.SetOut(&out)
	if err := renderFleet(command, &globalOptions{}, snapshot, nil); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Count(text, "drift") != 2 || !strings.Contains(text, "v0.22.4 (drift, synced 6h ago)") || !strings.Contains(text, "v0.22.4 (drift)") {
		t.Fatalf("fleet:\n%s", text)
	}
}
