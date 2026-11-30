package firecracker

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func TestImportedSeedCreatesAndListsOnlyExplicitGenerationClones(t *testing.T) {
	for _, purpose := range []string{"", machined.GenerationClonePurpose} {
		t.Run("source-purpose-"+purpose, func(t *testing.T) {
			g := machined.DiskGeneration{ID: strings.Repeat("9", 32), Stage: "ready"}
			g.Machine.Spec.Purpose = purpose
			b := testProvider()
			b.options.ImportedBaseGenerations = []string{g.ID}
			r := &adapterRunner{replies: map[string]any{"observations": machined.MachineObservations{}, "generation-clones": []machined.GenerationClone{}, "application-base": machined.ApplicationBaseHead{}, "disk-generations": []machined.DiskGeneration{g}, "network": machined.NetworkInventory{Topology: &machined.NetworkTopology{Stage: "topology-ready", Gateway: b.HostAlias()}}}}
			var created machined.GenerationClone
			r.mutation = func(q runner.Command) (any, error) {
				if q.Args[2] != "clone-disk-generation" || !slices.Contains(q.Args, g.ID) || arg(q, "--cpus") != "5" || arg(q, "--memory-mib") != "1536" || !validID(arg(q, "--request-id")) {
					return nil, fmt.Errorf("wrong imported seed clone: %v", q.Args)
				}
				created = declaredClone()
				created.CandidateID = ""
				created.PublicationID = ""
				created.Stage = "ready"
				created.Source = g
				created.Request.GenerationID = g.ID
				created.Request.RequestID = arg(q, "--request-id")
				return created, nil
			}
			result, err := b.EnsureCreated(t.Context(), r, backend.CreationRequest{Name: "int-9054", Source: Base, CPUs: 5, MemoryMiB: 1536})
			if err != nil || result.Recovered || result.MemoryMiB != 1536 {
				t.Fatal(result, err)
			}
			other := created
			other.ID = strings.Repeat("7", 32)
			other.Source.ID = strings.Repeat("6", 32)
			other.Request.GenerationID = other.Source.ID
			other.Machine.ID = strings.Repeat("5", 32)
			other.Machine.Spec.Name = "unselected"
			obs := declaredObservation(created, "stopped")
			obs.Machines = append(obs.Machines, machined.MachineObservation{Machine: other.Machine, State: "stopped"})
			r.replies["generation-clones"] = []machined.GenerationClone{created, other}
			r.replies["observations"] = obs
			check := b.publicationCheck(t.Context(), r)
			if check.Level != "ok" || !strings.Contains(check.Message, g.ID) {
				t.Fatal("doctor missed the explicitly imported seed", check)
			}
			items, err := b.List(t.Context(), r)
			if err != nil || len(items) != 2 || items[0].Name != Base || items[0].ID != g.ID || items[1].ID != created.Machine.ID || items[1].CloneSource.GenerationID != g.ID || items[1].CloneSource.PublicationID != "" {
				t.Fatal(items, err)
			}
		})
	}
}

func TestImportedSeedRetryKeepsItsOriginalGenerationAndResources(t *testing.T) {
	c := declaredClone()
	c.PublicationID = ""
	c.CandidateID = ""
	c.Source = machined.DiskGeneration{ID: strings.Repeat("9", 32), Stage: "ready"}
	c.Request.GenerationID = c.Source.ID
	b := testProvider()
	b.options.ImportedBaseGenerations = []string{strings.Repeat("8", 32), c.Source.ID}
	r := &adapterRunner{replies: map[string]any{"generation-clones": []machined.GenerationClone{c}, "observations": declaredObservation(c, "stopped")}}
	r.mutation = func(q runner.Command) (any, error) {
		if q.Args[2] != "clone-disk-generation" || !slices.Contains(q.Args, c.Source.ID) || arg(q, "--request-id") != c.Request.RequestID || arg(q, "--cpus") != "5" || arg(q, "--memory-mib") != "1536" {
			return nil, fmt.Errorf("retry replaced its retained request: %v", q.Args)
		}
		ready := c
		ready.Stage = "ready"
		return ready, nil
	}
	result, err := b.EnsureCreated(t.Context(), r, backend.CreationRequest{Name: c.Request.Name, CPUs: 16, MemoryMiB: 24576})
	if err != nil || !result.Recovered || result.MemoryMiB != 1536 {
		t.Fatal(result, err)
	}
}
