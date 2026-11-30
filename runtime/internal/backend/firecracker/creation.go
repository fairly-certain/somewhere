package firecracker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func (b Backend) EnsureCreated(ctx context.Context, r runner.Runner, q backend.CreationRequest) (backend.CreationReceipt, error) {
	if q.Name == Base {
		return backend.CreationReceipt{}, backend.Reserved(q.Name)
	}
	if q.Source != "" && q.Source != Base {
		return backend.CreationReceipt{}, fmt.Errorf("firecracker application machines clone the published %q only", Base)
	}
	if b.options.HostAddress == "" {
		return backend.CreationReceipt{}, errors.New("configure firecracker.host_address from the checked runtime network gateway")
	}
	// Resolve a retained target before reading a newer head or new defaults.
	var clones []machined.GenerationClone
	if err := b.read(ctx, r, "generation-clones", &clones); err != nil {
		return backend.CreationReceipt{}, err
	}
	var observations machined.MachineObservations
	if err := b.read(ctx, r, "observations", &observations); err != nil {
		return backend.CreationReceipt{}, err
	}
	retained := map[string]machined.MachineObservation{}
	var active *machined.Machine
	for _, o := range observations.Machines {
		retained[o.Machine.ID] = o
		if o.Machine.Spec.Name == q.Name && o.Retirement == nil {
			if active != nil {
				return backend.CreationReceipt{}, errors.New("application target name has conflicting active definitions")
			}
			m := o.Machine
			active = &m
		}
	}
	var selected *machined.GenerationClone
	for i := range clones {
		c := &clones[i]
		if c.Machine.Spec.Name != q.Name {
			continue
		}
		o, found := retained[c.Machine.ID]
		if !found || o.Machine != c.Machine {
			return backend.CreationReceipt{}, errors.New("application creation observation is unavailable or changed")
		}
		if o.Retirement != nil {
			continue
		}
		if selected != nil || !b.managesClone(*c) {
			return backend.CreationReceipt{}, errors.New("target name is not uniquely owned by a published application clone")
		}
		selected = c
	}
	if selected == nil && active != nil && active.Spec.Purpose == "" && slices.Contains(b.options.ImportedMachineIDs, active.ID) {
		if q.Existing != nil && q.Existing.ID != active.ID {
			return backend.CreationReceipt{}, errors.New("imported target identity changed during creation")
		}
		return backend.CreationReceipt{MemoryMiB: int(active.Spec.MemoryMiB)}, nil
	}
	var request machined.PublicationCloneRequest
	recovered := false
	if selected != nil {
		if q.Existing != nil && q.Existing.ID != selected.Machine.ID {
			return backend.CreationReceipt{}, errors.New("application target identity changed during creation")
		}
		if selected.PublicationID == "" {
			return b.cloneImportedBase(ctx, r, selected.Request, selected.Stage != "ready")
		}
		request = machined.PublicationCloneRequest{PublicationID: selected.PublicationID, RequestID: selected.Request.RequestID, Name: q.Name, CPUs: selected.Request.CPUs, MemoryMiB: selected.Request.MemoryMiB}
		recovered = selected.Stage != "ready"
		if !recovered {
			// The mutation endpoint checks destruction even on a ready replay.
			return b.clone(ctx, r, request, false)
		}
	} else {
		if q.Existing != nil || active != nil {
			return backend.CreationReceipt{}, errors.New("existing target has no recoverable published creation journal")
		}
		cpus, memory := q.CPUs, q.MemoryMiB
		if cpus == 0 {
			cpus = b.options.CPUs
		}
		if memory == 0 {
			memory = b.options.MemoryMiB
		}
		if cpus < 1 || cpus > 32 || memory < 128 || memory > 1048576 {
			return backend.CreationReceipt{}, errors.New("firecracker creation requires 1..32 CPUs and 128..1048576 MiB RAM")
		}
		if err := b.readyNetwork(ctx, r); err != nil {
			return backend.CreationReceipt{}, err
		}
		var head machined.ApplicationBaseHead
		if err := b.read(ctx, r, "application-base", &head); err != nil {
			return backend.CreationReceipt{}, err
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return backend.CreationReceipt{}, err
		}
		if head.Publication == nil {
			g, err := b.importedBase(ctx, r)
			if err != nil {
				return backend.CreationReceipt{}, err
			}
			return b.cloneImportedBase(ctx, r, machined.GenerationCloneRequest{GenerationID: g.ID, RequestID: hex.EncodeToString(id[:]), Name: q.Name, CPUs: uint32(cpus), MemoryMiB: uint32(memory)}, false)
		}
		request = machined.PublicationCloneRequest{PublicationID: head.Publication.ID, RequestID: hex.EncodeToString(id[:]), Name: q.Name, CPUs: uint32(cpus), MemoryMiB: uint32(memory)}
	}
	return b.clone(ctx, r, request, recovered)
}
func (b Backend) clone(ctx context.Context, r runner.Runner, q machined.PublicationCloneRequest, recovered bool) (backend.CreationReceipt, error) {
	var result machined.GenerationClone
	err := b.read(ctx, r, "clone-application-base", &result, q.PublicationID, "--request-id", q.RequestID, "--name", q.Name, "--cpus", strconv.FormatUint(uint64(q.CPUs), 10), "--memory-mib", strconv.FormatUint(uint64(q.MemoryMiB), 10))
	if err != nil {
		return backend.CreationReceipt{}, err
	}
	if !validID(result.ID) || result.Stage != "ready" || result.PublicationID != q.PublicationID || result.Request.RequestID != q.RequestID || result.Request.Name != q.Name || result.Request.CPUs != q.CPUs || result.Request.MemoryMiB != q.MemoryMiB {
		return backend.CreationReceipt{}, errors.New("runtime returned a different application clone")
	}
	return backend.CreationReceipt{Recovered: recovered, MemoryMiB: int(q.MemoryMiB)}, nil
}
func (b Backend) Create(ctx context.Context, r runner.Runner, name string) error {
	_, err := b.EnsureCreated(ctx, r, backend.CreationRequest{Name: name, Source: Base})
	return err
}
func (b Backend) Clone(ctx context.Context, r runner.Runner, source, name string) error {
	_, err := b.EnsureCreated(ctx, r, backend.CreationRequest{Name: name, Source: source})
	return err
}
