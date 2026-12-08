package machined

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type AccountCleanupEvidence struct {
	MachineID         string `json:"machine_id" yaml:"machine_id"`
	Name              string `json:"name" yaml:"name"`
	UID               uint32 `json:"uid" yaml:"uid"`
	GID               uint32 `json:"gid" yaml:"gid"`
	UserSHA256        string `json:"user_sha256,omitempty" yaml:"user_sha256,omitempty"`
	ShadowSHA256      string `json:"shadow_sha256,omitempty" yaml:"shadow_sha256,omitempty"`
	GroupSHA256       string `json:"group_sha256,omitempty" yaml:"group_sha256,omitempty"`
	GroupShadowSHA256 string `json:"group_shadow_sha256,omitempty" yaml:"group_shadow_sha256,omitempty"`
}

func validateAccountCleanupEvidence(e AccountCleanupEvidence) error {
	if !validIdentityName(HostIdentity{MachineID: e.MachineID, Name: e.Name}) || (e.UID == 0) != (e.GID == 0) || e.UID == 0xffffffff || e.GID == 0xffffffff {
		return ErrHostIdentity
	}
	for _, hash := range []string{e.UserSHA256, e.ShadowSHA256, e.GroupSHA256, e.GroupShadowSHA256} {
		if hash != "" && !artifactDigestPattern.MatchString(hash) {
			return ErrHostIdentity
		}
	}
	if (e.UserSHA256 == "") != (e.ShadowSHA256 == "") || (e.GroupSHA256 == "") != (e.GroupShadowSHA256 == "") || e.UserSHA256 != "" && (e.GroupSHA256 == "" || e.UID == 0) || e.GroupSHA256 != "" && e.GID == 0 {
		return ErrHostIdentity
	}
	return nil
}

func accountAuxiliaryStateAbsent(identity HostIdentity) error {
	for _, parent := range []string{"/var/mail", "/var/spool/mail", "/var/spool/cron", "/var/spool/cron/crontabs", "/var/lib/systemd/linger"} {
		if _, err := os.Lstat(filepath.Join(parent, identity.Name)); !errors.Is(err, os.ErrNotExist) {
			return errors.Join(ErrHostIdentity, err)
		}
	}
	for _, path := range []string{"/etc/subuid", "/etc/subgid"} {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			name, _, _ := strings.Cut(line, ":")
			if name == identity.Name || identity.UID != 0 && name == strconv.FormatUint(uint64(identity.UID), 10) {
				return ErrHostIdentity
			}
		}
	}
	return nil
}

func (n nativeIdentities) reviewAccountRecords(ctx context.Context, identity HostIdentity) (AccountCleanupEvidence, error) {
	e := AccountCleanupEvidence{MachineID: identity.MachineID, Name: identity.Name, UID: identity.UID, GID: identity.GID}
	if !validIdentityName(identity) {
		return e, ErrHostIdentity
	}
	user, userPresent, err := n.lookup(ctx, "passwd", identity.Name)
	if err != nil {
		return e, err
	}
	group, groupPresent, err := n.lookup(ctx, "group", identity.Name)
	if err != nil {
		return e, err
	}
	if userPresent {
		uid, gid, exists, err := n.Inspect(ctx, identity)
		if err != nil || !exists || identity.UID != 0 && (uid != identity.UID || gid != identity.GID) {
			return e, errors.Join(ErrHostIdentity, err)
		}
		e.UID, e.GID = uid, gid
		e.UserSHA256 = digest([]byte(user))
	}
	if groupPresent {
		if e.GID == 0 || group != identity.Name+":x:"+strconv.FormatUint(uint64(e.GID), 10)+":" {
			return e, ErrHostIdentity
		}
		e.GroupSHA256 = digest([]byte(group))
	}
	// Never store shadow contents. Only exact locked markers are accepted and
	// fingerprints bind their supported metadata across the deletion boundary.
	shadow, shadowPresent, err := n.lookup(ctx, "shadow", identity.Name)
	if err != nil {
		return e, err
	}
	if shadowPresent != userPresent {
		return e, ErrHostIdentity
	}
	if shadowPresent {
		fields := strings.Split(shadow, ":")
		if len(fields) != 9 || fields[0] != identity.Name || fields[1] != "!" && fields[1] != "!!" {
			return e, ErrHostIdentity
		}
		e.ShadowSHA256 = digest([]byte(shadow))
	}
	groupShadow, groupShadowPresent, err := n.lookup(ctx, "gshadow", identity.Name)
	if err != nil {
		return e, err
	}
	if groupShadowPresent != groupPresent {
		return e, ErrHostIdentity
	}
	if groupShadowPresent {
		fields := strings.Split(groupShadow, ":")
		if len(fields) != 4 || fields[0] != identity.Name || fields[1] != "!" && fields[1] != "*" || fields[2] != "" || fields[3] != "" {
			return e, ErrHostIdentity
		}
		e.GroupShadowSHA256 = digest([]byte(groupShadow))
	}
	catalogue, err := n.catalogue(ctx)
	if err != nil {
		return e, err
	}
	users, groups := 0, 0
	for _, entry := range catalogue.users {
		if entry.name == identity.Name {
			users++
			if !userPresent || entry.uid != e.UID || entry.gid != e.GID {
				return e, ErrHostIdentity
			}
		}
		if e.UID != 0 && entry.uid == e.UID && entry.name != identity.Name || e.GID != 0 && entry.gid == e.GID && entry.name != identity.Name {
			return e, ErrHostIdentity
		}
	}
	for _, entry := range catalogue.groups {
		if entry.name == identity.Name {
			groups++
			if !groupPresent || entry.gid != e.GID || len(entry.members) != 0 {
				return e, ErrHostIdentity
			}
		}
		if e.GID != 0 && entry.gid == e.GID && entry.name != identity.Name || slices.Contains(entry.members, identity.Name) {
			return e, ErrHostIdentity
		}
	}
	expectedUsers, expectedGroups := 0, 0
	if userPresent {
		expectedUsers = 1
	}
	if groupPresent {
		expectedGroups = 1
	}
	if users != expectedUsers || groups != expectedGroups {
		return e, ErrHostIdentity
	}
	return e, validateAccountCleanupEvidence(e)
}

func (n nativeIdentities) ReviewAccountCleanup(ctx context.Context, identity HostIdentity) (AccountCleanupEvidence, error) {
	e, err := n.reviewAccountRecords(ctx, identity)
	if err != nil {
		return e, err
	}
	if e.UID != 0 {
		live, err := liveHostIdentityIDs(ctx)
		if err != nil {
			return e, err
		}
		owned, err := managedHostIdentityIDs(ctx, n.directory)
		if err != nil {
			return e, err
		}
		if slices.Contains(live.UIDs, e.UID) || slices.Contains(live.GIDs, e.GID) || slices.Contains(owned.UIDs, e.UID) || slices.Contains(owned.GIDs, e.GID) {
			return e, ErrHostIdentity
		}
	}
	if err := accountAuxiliaryStateAbsent(HostIdentity{MachineID: e.MachineID, Name: e.Name, UID: e.UID, GID: e.GID}); err != nil {
		return e, err
	}
	return e, validateAccountCleanupEvidence(e)
}

func accountCleanupRemainder(current, reviewed AccountCleanupEvidence) error {
	if validateAccountCleanupEvidence(current) != nil || validateAccountCleanupEvidence(reviewed) != nil || current.MachineID != reviewed.MachineID || current.Name != reviewed.Name || current.UID != reviewed.UID || current.GID != reviewed.GID {
		return ErrHostIdentity
	}
	for _, pair := range [][2]string{{current.UserSHA256, reviewed.UserSHA256}, {current.ShadowSHA256, reviewed.ShadowSHA256}, {current.GroupSHA256, reviewed.GroupSHA256}, {current.GroupShadowSHA256, reviewed.GroupShadowSHA256}} {
		if pair[0] != "" && pair[0] != pair[1] {
			return ErrHostIdentity
		}
	}
	return nil
}
func (n nativeIdentities) removeAccountRecords(ctx context.Context, identity HostIdentity, reviewed AccountCleanupEvidence) error {
	// A legacy unpublished account's native IDs were captured and reserved by
	// the owner before this call. They cannot be replaced on a later retry.
	if validateAccountCleanupEvidence(reviewed) != nil || identity.MachineID != reviewed.MachineID || identity.Name != reviewed.Name || identity.UID != 0 && (identity.UID != reviewed.UID || identity.GID != reviewed.GID) {
		return ErrHostIdentity
	}
	identity.UID, identity.GID = reviewed.UID, reviewed.GID
	current, err := n.reviewAccountRecords(ctx, identity)
	if err != nil {
		return err
	}
	if err := accountCleanupRemainder(current, reviewed); err != nil {
		return err
	}
	if current.UserSHA256 != "" {
		if _, err := n.runner.Run(ctx, runner.Command{Name: "/usr/sbin/userdel", Args: []string{"--", identity.Name}, Env: map[string]string{"LC_ALL": "C"}}); err != nil {
			return ErrHostIdentity
		}
	}
	current, err = n.reviewAccountRecords(ctx, identity)
	if err != nil {
		return err
	}
	if err := accountCleanupRemainder(current, reviewed); err != nil {
		return err
	}
	if current.GroupSHA256 != "" {
		if _, err := n.runner.Run(ctx, runner.Command{Name: "/usr/sbin/groupdel", Args: []string{"--", identity.Name}, Env: map[string]string{"LC_ALL": "C"}}); err != nil {
			return ErrHostIdentity
		}
	}
	current, err = n.reviewAccountRecords(ctx, identity)
	if err != nil {
		return err
	}
	if current.UserSHA256 != "" || current.GroupSHA256 != "" {
		return ErrHostIdentity
	}
	return nil
}
func (n nativeIdentities) RemoveAccountCleanup(ctx context.Context, identity HostIdentity, reviewed AccountCleanupEvidence) error {
	if validateAccountCleanupEvidence(reviewed) != nil || identity.MachineID != reviewed.MachineID || identity.Name != reviewed.Name || identity.UID != 0 && (identity.UID != reviewed.UID || identity.GID != reviewed.GID) {
		return ErrHostIdentity
	}
	identity.UID, identity.GID = reviewed.UID, reviewed.GID
	current, err := n.ReviewAccountCleanup(ctx, identity)
	if err != nil {
		return err
	}
	if err := accountCleanupRemainder(current, reviewed); err != nil {
		return err
	}
	if err := n.removeAccountRecords(ctx, identity, reviewed); err != nil {
		return err
	}
	return n.InspectAccountCleanupAbsent(ctx, identity)
}

// RemoveReviewedAccountCleanup deletes reviewed host account records immediately
// after ReviewAccountCleanup succeeded under the same identity lock, avoiding a
// duplicate `/proc` and state-tree walk while still positively verifying absence
// after `userdel`/`groupdel`.
func (n nativeIdentities) RemoveReviewedAccountCleanup(ctx context.Context, identity HostIdentity, reviewed AccountCleanupEvidence) error {
	if validateAccountCleanupEvidence(reviewed) != nil || identity.MachineID != reviewed.MachineID || identity.Name != reviewed.Name || identity.UID != 0 && (identity.UID != reviewed.UID || identity.GID != reviewed.GID) {
		return ErrHostIdentity
	}
	identity.UID, identity.GID = reviewed.UID, reviewed.GID
	if err := n.removeAccountRecords(ctx, identity, reviewed); err != nil {
		return err
	}
	return n.InspectAccountCleanupAbsent(ctx, identity)
}

func (n nativeIdentities) InspectAccountCleanupAbsent(ctx context.Context, identity HostIdentity) error {
	current, err := n.ReviewAccountCleanup(ctx, identity)
	if err != nil {
		return err
	}
	if current.UserSHA256 != "" || current.GroupSHA256 != "" {
		return ErrHostIdentity
	}
	return nil
}
