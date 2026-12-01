package firecracker

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func TestSSHPreparationUsesReviewedApplicationIdentity(t *testing.T) {
	for _, scenario := range []string{"ready", "reassigned", "different user", "different root", "identity mismatch", "unknown", "not ready", "retired", "technical"} {
		t.Run(scenario, func(t *testing.T) {
			c := declaredClone()
			c.Stage = "ready"
			disk := machined.RootDisk{ID: strings.Repeat("1", 32), MachineID: c.Machine.ID, GUID: "123", Stage: "ready"}
			c.Root = &disk
			c.Identity = &machined.GuestInstanceIdentity{Binding: machined.GuestInstanceBinding{MachineID: c.Machine.ID, RootID: disk.ID, RootGUID: disk.GUID, Name: c.Machine.Spec.Name}}
			observed := disk
			o := machined.MachineObservation{Machine: c.Machine, RootDisk: &observed, State: "running", ControlReady: true}
			expected := backend.Instance{ID: c.Machine.ID, Name: c.Machine.Spec.Name, Username: c.Machine.GuestUser}
			switch scenario {
			case "reassigned":
				expected.ID = strings.Repeat("2", 32)
			case "different user":
				expected.Username = "other"
			case "different root":
				observed.GUID = "456"
			case "identity mismatch":
				c.Identity.Binding.RootGUID = "456"
			case "unknown":
				o.State = "unknown"
			case "not ready":
				o.ControlReady = false
			case "retired":
				o.Retirement = &machined.MachineRetirement{Machine: c.Machine}
			case "technical":
				c.PublicationID = ""
			}
			executed := false
			r := &adapterRunner{replies: map[string]any{"observations": machined.MachineObservations{Machines: []machined.MachineObservation{o}}, "generation-clones": []machined.GenerationClone{c}}}
			r.mutation = func(q runner.Command) (any, error) {
				executed = true
				if q.Args[2] != "exec" || !slices.Contains(q.Args, c.Machine.ID) || !strings.HasSuffix(strings.Join(q.Args, " "), "sudo -n /usr/bin/systemctl enable --now ssh.service") || q.Stdin != nil {
					return nil, errors.New("unexpected SSH guest action")
				}
				return nil, nil
			}
			err := testProvider().PrepareSSH(t.Context(), r, expected)
			if scenario == "ready" {
				if err != nil || !executed {
					t.Fatal("checked service preparation failed", err)
				}
			} else if err == nil || executed {
				t.Fatal("unchecked target reached SSH service mutation", scenario, err)
			}
		})
	}
}

func TestBrowserLinksUseLocalhostAndSSHKeepsTheForgeZone(t *testing.T) {
	b := New(Options{})
	if got := b.URLHost("int-9327"); got != "int-9327.sw.localhost" {
		t.Fatalf("URLHost=%q", got)
	}
	if got := b.SSHHost("int-9327"); got != "int-9327.forge.test" {
		t.Fatalf("SSHHost=%q", got)
	}
}
