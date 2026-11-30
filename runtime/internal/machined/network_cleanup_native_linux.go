package machined

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/jsimonetti/rtnetlink"
)

func (n nativeNetwork) InspectTapAbsent(ctx context.Context, lease NetworkLease) error {
	links, err := n.links(ctx)
	if err != nil {
		return err
	}
	boot, err := currentHostBootID()
	if err != nil {
		return err
	}
	for _, link := range links {
		// A renamed original link also prevents release. Index authority applies
		// only in the original host epoch; indices may be reused after reboot.
		if link.Name == lease.Tap || link.Alias == "forge:"+lease.NetworkID+":"+lease.ID {
			return ErrNetworkConflict
		}
		if boot == lease.HostBootID && lease.TapIndex != 0 && link.Index == lease.TapIndex {
			return ErrNetworkConflict
		}
	}
	return nil
}

func (n nativeNetwork) RemoveTap(ctx context.Context, topology NetworkTopology, lease NetworkLease) error {
	if err := n.InspectTapAbsent(ctx, lease); err == nil {
		return nil
	}
	if err := validateLease(topology, lease); err != nil {
		return err
	}
	// Fully configured leases require the entire configuration. Interrupted
	// preparations may have an unmarked TAP, but must still match its persistent
	// numeric owner, expected bridge and retained index when one was published.
	configured := lease.Stage == "topology-ready"
	tap, err := n.ownedTap(ctx, topology, lease, configured)
	if errors.Is(err, os.ErrNotExist) {
		return n.InspectTapAbsent(ctx, lease)
	}
	if err != nil {
		return err
	}
	if lease.TapIndex == 0 || tap.Index != lease.TapIndex {
		return ErrNetworkConflict
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	connection, err := rtnetlink.Dial(nil)
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if err := connection.SetReadDeadline(deadline); err != nil {
		return err
	}
	// Send RTM_DELLINK for the reviewed ifindex, never resolve the name again
	// inside a deletion command and risk deleting a replacement interface.
	if err := connection.Link.Delete(tap.Index); err != nil {
		return err
	}
	return n.InspectTapAbsent(ctx, lease)
}
