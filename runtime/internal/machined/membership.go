package machined

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// AdminMembership is what a membership check read: the sw-admin group's
// row from the group database and this process's supplementary group IDs.
// Membership is read by ID, because `id -nG` exits non-zero when any
// unrelated group ID has no name, although the IDs it holds are complete.
type AdminMembership struct {
	// GID is the group's ID; empty when the group database has no sw-admin.
	GID string
	// Members are the accounts the group database lists for sw-admin.
	Members []string
	// Groups are the group IDs this process holds.
	Groups []string
}

// ReadAdminMembership reads the group's ID with `getent group` and this
// process's group IDs with `id -G`. A group that `getent` cannot find is
// unconfigured, not an observation failure; a failed `id -G` is.
func ReadAdminMembership(ctx context.Context, r runner.Runner) (AdminMembership, error) {
	var m AdminMembership
	configured, err := r.Run(ctx, runner.Command{Name: "getent", Args: []string{"group", AdminGroup}})
	if row := strings.Split(strings.TrimSpace(string(configured.Stdout)), ":"); err == nil && len(row) >= 3 && row[0] == AdminGroup {
		m.GID = row[2]
		if len(row) >= 4 && row[3] != "" {
			m.Members = strings.Split(row[3], ",")
		}
	}
	ids, err := r.Run(ctx, runner.Command{Name: "id", Args: []string{"-G"}})
	if err != nil {
		return m, fmt.Errorf("read this process's group IDs: %w", err)
	}
	m.Groups = strings.Fields(string(ids.Stdout))
	return m, nil
}

// Active reports whether this process holds the configured group's ID.
func (m AdminMembership) Active() bool {
	return m.GID != "" && slices.Contains(m.Groups, m.GID)
}

// Detail names what was read, for a readiness or setup step.
func (m AdminMembership) Detail() string {
	if m.GID == "" {
		return fmt.Sprintf("The group database has no %s group; this process holds group IDs %s.", AdminGroup, strings.Join(m.Groups, " "))
	}
	held := "does not hold"
	if m.Active() {
		held = "holds"
	}
	return fmt.Sprintf("%s is GID %s; this process %s it among group IDs %s.", AdminGroup, m.GID, held, strings.Join(m.Groups, " "))
}
