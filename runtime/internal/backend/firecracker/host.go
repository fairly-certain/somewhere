package firecracker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// HostChecks preserves independent facts without guest contact or repair.
// The runner owns the host boundary, including when invoked through SSH.
func (b Backend) HostChecks(ctx context.Context, r runner.Runner) []backend.HostCheck {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	membership, err := machined.ReadAdminMembership(ctx, r)
	active := membership.Active()
	checks := []backend.HostCheck{hostEvidence("session", err, active, "Active sw-admin membership is required; after setup, start a fresh login if membership is missing from this process. "+membership.Detail())}
	if err != nil || !active {
		checks[0].BlocksInventory = true
		return checks
	}
	checks[0].Message = "This process has active sw-admin membership: " + membership.Detail()
	var status machined.Status
	if err := b.read(ctx, r, "status", &status); err != nil {
		check := hostEvidence("runtime", err, false, "")
		check.BlocksInventory = true
		return append(checks, check)
	}
	if status.Protocol != machined.ProtocolVersion {
		check := hostEvidence("runtime", nil, false, fmt.Sprintf("Runtime protocol %d differs from required %d; registry %d.", status.Protocol, machined.ProtocolVersion, status.RegistrySchema))
		check.BlocksInventory = true
		return append(checks, check)
	}
	missing := status.MissingApplicationCapabilities()
	message := fmt.Sprintf("Runtime protocol %d, registry %d, socket %s. Native guest and application qualification are separate.", status.Protocol, status.RegistrySchema, b.options.Socket)
	if len(missing) > 0 {
		message = fmt.Sprintf("Runtime protocol %d, registry %d; missing application capabilities: %s. Review a qualified service update.", status.Protocol, status.RegistrySchema, strings.Join(missing, ", "))
	}
	check := hostEvidence("runtime", nil, len(missing) == 0, message)
	check.BlocksInventory = !status.SupportsApplicationInventory()
	checks = append(checks, check)
	for _, section := range []struct {
		name, capability string
		read             func(context.Context, runner.Runner) backend.HostCheck
	}{
		{"storage", "owned-storage", b.storageCheck},
		{"artifacts", "artifact-store", b.artifactsCheck},
		{"network", "network-topology", b.networkCheck},
		{"publication", "application-base-publication", b.publicationCheck},
		{"generations", "disk-generation-liveness", b.generationsCheck},
	} {
		if !slices.Contains(status.Capabilities, section.capability) {
			checks = append(checks, hostEvidence(section.name, nil, false, "Installed runtime does not advertise "+section.capability+"; this endpoint was not queried."))
			continue
		}
		checks = append(checks, section.read(ctx, r))
	}
	return checks
}

func hostEvidence(name string, err error, ready bool, message string) backend.HostCheck {
	level := "fail"
	if ready {
		level = "ok"
	}
	if err != nil {
		level, message = "unknown", "Observation unavailable: "+err.Error()
	}
	return backend.HostCheck{Name: "firecracker-" + name, Level: level, Message: message}
}

func (b Backend) storageCheck(ctx context.Context, r runner.Runner) backend.HostCheck {
	var status machined.StorageStatus
	err := b.read(ctx, r, "storage", &status, "status")
	if err == nil && status.ErrorCode == "pool-observation-failed" {
		err = errors.New("owned pool observation failed")
	}
	if err == nil && status.Store != nil && status.Store.Stage == "ready" && status.Store.GUID != "" && status.Observation == nil && status.ErrorCode == "" {
		err = errors.New("ready owned pool has no current observation")
	}
	message := "Owned pool requires a ready store and a matching ONLINE observation."
	if status.ErrorCode != "" {
		message += " Runtime observation code: " + status.ErrorCode + "."
	}
	if status.PoolOnline() {
		if status.Observation.AutoTrim == "off" {
			pool := status.Store.ZFSName()
			reclaimable := ""
			if status.Observation.ReclaimableBytes >= 1<<30 {
				reclaimable = fmt.Sprintf(" (~%d GiB reclaimable on host)", status.Observation.ReclaimableBytes>>30)
			}
			return backend.HostCheck{
				Name:    "firecracker-storage",
				Level:   "warn",
				Message: "Owned pool " + status.Store.GUID + " is ONLINE, but ZFS autotrim is off" + reclaimable + ". Enable it and reclaim dead blocks with: sudo zpool set autotrim=on " + pool + " && sudo zpool trim " + pool,
			}
		}
		message = "Owned pool " + status.Store.GUID + " is ONLINE. A safe conversion peak-storage budget remains separate."
	}
	return hostEvidence("storage", err, status.PoolOnline(), message)
}

func (b Backend) artifactsCheck(ctx context.Context, r runner.Runner) backend.HostCheck {
	var artifacts []machined.Artifact
	err := b.read(ctx, r, "artifacts", &artifacts)
	ready := b.options.Artifacts.Imported(artifacts)
	message := "Configure image, kernel and VMM digests matching imported receipts for " + b.options.Arch + "."
	if ready {
		message = "Selected image, kernel and VMM have matching imported receipts. Native bytes and successful boot are checked separately."
	}
	return hostEvidence("artifacts", err, ready, message)
}

func (b Backend) networkCheck(ctx context.Context, r runner.Runner) backend.HostCheck {
	boot, err := r.Run(ctx, runner.Command{Name: "cat", Args: []string{"/proc/sys/kernel/random/boot_id"}})
	if err == nil && strings.TrimSpace(string(boot.Stdout)) == "" {
		err = errors.New("host boot identity is empty")
	}
	if err != nil {
		return hostEvidence("network", err, false, "")
	}
	var network machined.NetworkInventory
	err = b.read(ctx, r, "network", &network, "status")
	ready := network.ConfiguredForBoot(b.options.HostAddress, strings.TrimSpace(string(boot.Stdout)))
	message := "Retained bridge, DHCP/DNS, firewall and resolver setup must match this host boot and configured gateway."
	if ready {
		message = "Retained network setup matches this boot and gateway. Live service ownership, packet forwarding and DNS are checked separately."
	}
	return hostEvidence("network", err, ready, message)
}

// generationsCheck reports whether the published base's source and every
// configured imported generation can still be cloned, by ID with what is lost.
func (b Backend) generationsCheck(ctx context.Context, r runner.Runner) backend.HostCheck {
	var items []machined.GenerationLiveness
	if err := b.read(ctx, r, "generation-liveness", &items); err != nil {
		return hostEvidence("generations", err, false, "")
	}
	selected := machined.SelectedGenerations(items, b.options.ImportedBaseGenerations)
	if len(selected) == 0 {
		return backend.HostCheck{Name: "firecracker-generations", Level: "warn", Message: "No published application base and no configured imported generation to check."}
	}
	var problems, live []string
	for _, g := range selected {
		if problem := g.Problem(); problem != "" {
			problems = append(problems, problem)
		} else {
			live = append(live, g.GenerationID)
		}
	}
	if len(problems) > 0 {
		return hostEvidence("generations", nil, false, strings.Join(problems, ". ")+". Clones from these generations will fail; retire them, refresh the base, or select a live generation.")
	}
	return hostEvidence("generations", nil, true, fmt.Sprintf("Selected generations are ready and their storage exists: %s.", strings.Join(live, ", ")))
}

func (b Backend) publicationCheck(ctx context.Context, r runner.Runner) backend.HostCheck {
	var head machined.ApplicationBaseHead
	err := b.read(ctx, r, "application-base", &head)
	message := "No published application base. Explicit base refresh must prepare and verify its local database before publication."
	if head.Publication != nil {
		message = "Published application base " + head.Publication.ID + ". Actual SQL, application and recovery qualification remain separate."
	}
	if err == nil && head.Publication == nil && len(b.options.ImportedBaseGenerations) > 0 {
		g, readErr := b.importedBase(ctx, r)
		return hostEvidence("publication", readErr, readErr == nil, "Imported seed generation "+g.ID+". This is an explicit seed import, not a public build certificate.")
	}
	return hostEvidence("publication", err, head.Publication != nil, message)
}
