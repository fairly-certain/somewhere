package machined

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type nativeIdentities struct {
	runner    runner.Runner
	directory string
}

func (n nativeIdentities) lookup(ctx context.Context, database, key string) (string, bool, error) {
	result, err := n.runner.Run(ctx, runner.Command{Name: "/usr/bin/getent", Args: []string{database, key}, Env: map[string]string{"LC_ALL": "C"}})
	if err != nil {
		if result.ExitCode == 2 && ctx.Err() == nil {
			return "", false, nil
		}
		return "", false, fmt.Errorf("account lookup failed: %w", err)
	}
	value := strings.TrimSuffix(string(result.Stdout), "\n")
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return "", false, errors.New("account lookup returned ambiguous records")
	}
	return value, true, nil
}

func identityMarker(identity HostIdentity) string { return "Forge machine " + identity.MachineID }

func validIdentityName(identity HostIdentity) bool {
	return importIDPattern.MatchString(identity.MachineID) && identity.Name == "forge-vm-"+identity.MachineID[:16]
}

func (n nativeIdentities) Inspect(ctx context.Context, identity HostIdentity) (uint32, uint32, bool, error) {
	if !validIdentityName(identity) {
		return 0, 0, false, ErrHostIdentity
	}
	line, exists, err := n.lookup(ctx, "passwd", identity.Name)
	if err != nil || !exists {
		return 0, 0, exists, err
	}
	fields := strings.Split(line, ":")
	if len(fields) != 7 || fields[0] != identity.Name || fields[1] != "x" || fields[4] != identityMarker(identity) || fields[5] != "/nonexistent" || fields[6] != "/usr/sbin/nologin" {
		return 0, 0, true, ErrHostIdentity
	}
	uid, uidErr := strconv.ParseUint(fields[2], 10, 32)
	gid, gidErr := strconv.ParseUint(fields[3], 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 || uid == 0xffffffff || gid == 0xffffffff {
		return 0, 0, true, ErrHostIdentity
	}
	group, found, err := n.lookup(ctx, "group", identity.Name)
	if err != nil {
		return 0, 0, true, err
	}
	if !found || group != identity.Name+":x:"+fields[3]+":" {
		return 0, 0, true, ErrHostIdentity
	}
	// Numeric lookup must resolve to the same record, not an alias account.
	for _, item := range []struct{ database, key, want string }{{"passwd", fields[2], line}, {"group", fields[3], group}} {
		value, found, err := n.lookup(ctx, item.database, item.key)
		if err != nil {
			return 0, 0, true, err
		}
		if !found || value != item.want {
			return 0, 0, true, ErrHostIdentity
		}
	}
	result, err := n.runner.Run(ctx, runner.Command{Name: "/usr/bin/id", Args: []string{"-G", "--", identity.Name}, Env: map[string]string{"LC_ALL": "C"}})
	if err != nil || strings.TrimSpace(string(result.Stdout)) != fields[3] {
		return 0, 0, true, ErrHostIdentity
	}
	return uint32(uid), uint32(gid), true, nil
}

func (n nativeIdentities) enumerate(ctx context.Context, database string) (string, error) {
	result, err := n.runner.Run(ctx, runner.Command{Name: "/usr/bin/getent", Args: []string{database}, Env: map[string]string{"LC_ALL": "C"}})
	if err != nil {
		return "", ErrHostIdentity
	}
	return string(result.Stdout), nil
}
func (n nativeIdentities) Create(ctx context.Context, identity HostIdentity) error {
	if !validIdentityName(identity) || identity.Stage != "planned" || identity.UID == 0 || identity.GID == 0 || identity.UID == 0xffffffff || identity.GID == 0xffffffff {
		return ErrHostIdentity
	}
	if _, exists, err := n.lookup(ctx, "passwd", identity.Name); err != nil || exists {
		return errors.Join(ErrHostIdentity, err)
	}
	catalogue, err := n.catalogue(ctx)
	if err != nil {
		return err
	}
	for _, user := range catalogue.users {
		if user.uid == identity.UID || user.gid == identity.GID {
			return ErrHostIdentity
		}
	}
	wantedGroup := identity.Name + ":x:" + strconv.FormatUint(uint64(identity.GID), 10) + ":"
	group, exists, err := n.lookup(ctx, "group", identity.Name)
	if err != nil {
		return err
	}
	if exists {
		if group != wantedGroup {
			return ErrHostIdentity
		}
		numeric, found, err := n.lookup(ctx, "group", strconv.FormatUint(uint64(identity.GID), 10))
		if err != nil || !found || numeric != wantedGroup {
			return errors.Join(ErrHostIdentity, err)
		}
	}
	for _, entry := range catalogue.groups {
		if slices.Contains(entry.members, identity.Name) {
			return ErrHostIdentity
		}
		if entry.gid == identity.GID && (!exists || entry.name != identity.Name || len(entry.members) != 0) {
			return ErrHostIdentity
		}
	}
	live, err := liveHostIdentityIDs(ctx)
	if err != nil {
		return err
	}
	owned, err := managedHostIdentityIDs(ctx, n.directory)
	if err != nil {
		return err
	}
	if slices.Contains(live.UIDs, identity.UID) || slices.Contains(live.GIDs, identity.GID) || slices.Contains(owned.UIDs, identity.UID) || slices.Contains(owned.GIDs, identity.GID) {
		return ErrHostIdentity
	}
	if !exists {
		if _, err := n.runner.Run(ctx, runner.Command{Name: "/usr/sbin/groupadd", Args: []string{"--system", "--gid", strconv.FormatUint(uint64(identity.GID), 10), "--", identity.Name}, Env: map[string]string{"LC_ALL": "C"}}); err != nil {
			return ErrHostIdentity
		}
	}
	shadow, found, err := n.lookup(ctx, "gshadow", identity.Name)
	if err != nil || !found {
		return errors.Join(ErrHostIdentity, err)
	}
	fields := strings.Split(shadow, ":")
	if len(fields) != 4 || fields[0] != identity.Name || fields[1] != "!" && fields[1] != "*" || fields[2] != "" || fields[3] != "" {
		return ErrHostIdentity
	}
	_, err = n.runner.Run(ctx, runner.Command{Name: "/usr/sbin/useradd", Args: []string{"--system", "--no-user-group", "--uid", strconv.FormatUint(uint64(identity.UID), 10), "--gid", strconv.FormatUint(uint64(identity.GID), 10), "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--password", "!", "--comment", identityMarker(identity), "--", identity.Name}, Env: map[string]string{"LC_ALL": "C"}})
	if err != nil {
		return errors.New("cannot create the reserved machine account; retain numeric allocation and matching group for retry") //nolint:gocritic // debt(cause): drops the useradd error
	}
	return nil
}
