package machined

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
)

type identityIDRange struct{ min, max uint32 }
type systemIdentityRanges struct{ uid, gid identityIDRange }
type nssIdentityRecord struct {
	name     string
	uid, gid uint32
	members  []string
}
type nssIdentityCatalogue struct{ users, groups []nssIdentityRecord }

// Honour the host's configured system ranges. Defaults follow the shadow
// utilities; explicit IDs still get reserved before groupadd/useradd effects.
func parseSystemIdentityRanges(data []byte) (systemIdentityRanges, error) {
	values := map[string]uint32{"SYS_UID_MIN": 100, "SYS_GID_MIN": 100, "UID_MIN": 1000, "GID_MIN": 1000}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := fields[0]
		switch key {
		case "SYS_UID_MIN", "SYS_UID_MAX", "SYS_GID_MIN", "SYS_GID_MAX", "UID_MIN", "GID_MIN":
		default:
			continue
		}
		if len(fields) != 2 || seen[key] {
			return systemIdentityRanges{}, ErrHostIdentity
		}
		value, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil || value == 0 || value == 0xffffffff {
			return systemIdentityRanges{}, ErrHostIdentity
		}
		values[key], seen[key] = uint32(value), true
	}
	if !seen["SYS_UID_MAX"] {
		values["SYS_UID_MAX"] = values["UID_MIN"] - 1
	}
	if !seen["SYS_GID_MAX"] {
		values["SYS_GID_MAX"] = values["GID_MIN"] - 1
	}
	result := systemIdentityRanges{uid: identityIDRange{values["SYS_UID_MIN"], values["SYS_UID_MAX"]}, gid: identityIDRange{values["SYS_GID_MIN"], values["SYS_GID_MAX"]}}
	if result.uid.max < result.uid.min || result.gid.max < result.gid.min {
		return result, ErrHostIdentity
	}
	return result, nil
}

func (n nativeIdentities) catalogue(ctx context.Context) (nssIdentityCatalogue, error) {
	var result nssIdentityCatalogue
	for _, database := range []string{"passwd", "group"} {
		data, err := n.enumerate(ctx, database)
		if err != nil {
			return result, err
		}
		for line := range strings.SplitSeq(strings.TrimSuffix(data, "\n"), "\n") {
			fields := strings.Split(line, ":")
			size := 4
			if database == "passwd" {
				size = 7
			}
			if len(fields) != size || fields[0] == "" || strings.ContainsRune(line, '\r') {
				return result, ErrHostIdentity
			}
			number, err := strconv.ParseUint(fields[2], 10, 32)
			if err != nil {
				return result, ErrHostIdentity
			}
			record := nssIdentityRecord{name: fields[0]}
			if database == "passwd" {
				group, err := strconv.ParseUint(fields[3], 10, 32)
				if err != nil {
					return result, ErrHostIdentity
				}
				record.uid, record.gid = uint32(number), uint32(group)
				result.users = append(result.users, record)
			} else {
				record.gid = uint32(number)
				if fields[3] != "" {
					record.members = strings.Split(fields[3], ",")
				}
				result.groups = append(result.groups, record)
			}
		}
	}
	return result, nil
}
func selectFreeIdentityID(limits identityIDRange, used []uint32) (uint32, error) {
	for candidate := limits.max; ; candidate-- {
		if !slices.Contains(used, candidate) {
			return candidate, nil
		}
		if candidate == limits.min {
			break
		}
	}
	return 0, ErrHostIdentity
}
func (n nativeIdentities) Select(ctx context.Context, identity HostIdentity, unavailable identityAllocations) (uint32, uint32, error) {
	if !validIdentityName(identity) || identity.Stage != "planned" || identity.UID != 0 || identity.GID != 0 {
		return 0, 0, ErrHostIdentity
	}
	for _, database := range []string{"passwd", "group"} {
		if _, exists, err := n.lookup(ctx, database, identity.Name); err != nil || exists {
			return 0, 0, errors.Join(ErrHostIdentity, err)
		}
	}
	data, err := os.ReadFile("/etc/login.defs")
	if err != nil {
		return 0, 0, err
	}
	limits, err := parseSystemIdentityRanges(data)
	if err != nil {
		return 0, 0, err
	}
	catalogue, err := n.catalogue(ctx)
	if err != nil {
		return 0, 0, err
	}
	uids, gids := slices.Clone(unavailable.UIDs), slices.Clone(unavailable.GIDs)
	for _, user := range catalogue.users {
		if user.name == identity.Name {
			return 0, 0, ErrHostIdentity
		}
		uids = append(uids, user.uid)
		gids = append(gids, user.gid)
	}
	for _, group := range catalogue.groups {
		if group.name == identity.Name || slices.Contains(group.members, identity.Name) {
			return 0, 0, ErrHostIdentity
		}
		gids = append(gids, group.gid)
	}
	live, err := liveHostIdentityIDs(ctx)
	if err != nil {
		return 0, 0, err
	}
	uids = append(uids, live.UIDs...)
	gids = append(gids, live.GIDs...)
	owned, err := managedHostIdentityIDs(ctx, n.directory)
	if err != nil {
		return 0, 0, err
	}
	uids = append(uids, owned.UIDs...)
	gids = append(gids, owned.GIDs...)
	uid, err := selectFreeIdentityID(limits.uid, uids)
	if err != nil {
		return 0, 0, err
	}
	gid, err := selectFreeIdentityID(limits.gid, gids)
	return uid, gid, err
}
