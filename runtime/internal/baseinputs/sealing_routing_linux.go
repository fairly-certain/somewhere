//go:build linux

package baseinputs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
	"golang.org/x/sys/unix"
)

const routingIntentName = "npm-routing-intent.json"
const retainedRoutingName = "public-npmrc"

type routingIntent struct {
	Schema  int              `json:"schema"`
	Binding baseseal.Binding `json:"binding"`
	SHA256  string           `json:"sha256"`
	Device  uint64           `json:"device"`
	Inode   uint64           `json:"inode"`
	Mode    uint32           `json:"mode"`
}

func noGuestLoginProcesses() error {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, err := strconv.ParseUint(entry.Name(), 10, 32); err != nil {
			continue
		}
		info, err := os.Stat("/proc/" + entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("cannot inspect guest writers before routing cleanup: %w", err)
		}
		observed, ok := info.Sys().(*syscall.Stat_t)
		if !ok || observed.Uid == 1000 {
			return errors.New("guest login writers remain active before routing cleanup")
		}
	}
	return nil
}

// The fixed preparation parent holds workspace exclusion and stops login
// writers before calling. Only this operation owns these retained filenames.
func preserveSealingRouting(ctx context.Context, home, state *os.Root, binding baseseal.Binding, expected []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lease, err := strictfile.Open(state, "routing.lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lease.Close() }()
	info, err := lease.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || stat.Uid != 0 || stat.Nlink != 1 || info.Size() != 0 {
		return errors.New("invalid root routing lease")
	}
	if err := unix.Flock(int(lease.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("public routing cleanup is already active: %w", err)
	}
	if err := clearPending(state, routingIntentName); err != nil {
		return err
	}
	raw, err := readOwnedSealingFile(state, routingIntentName, 0o400, 0, 1<<20)
	var intent routingIntent
	exists := err == nil
	if exists {
		if decode(raw, &intent) != nil || intent.Schema != 1 || intent.Binding != binding || intent.SHA256 != sum(expected) {
			return errors.New("public routing cleanup differs from its retained intent")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	original, originalErr := strictfile.Open(home, ".npmrc", os.O_RDONLY, 0)
	if original != nil {
		defer func() { _ = original.Close() }()
	}
	retained, retainedErr := strictfile.Open(state, retainedRoutingName, os.O_RDONLY, 0)
	if retained != nil {
		defer func() { _ = retained.Close() }()
	}
	if originalErr != nil && !errors.Is(originalErr, os.ErrNotExist) {
		return originalErr
	}
	if retainedErr != nil && !errors.Is(retainedErr, os.ErrNotExist) {
		return retainedErr
	}
	if (original == nil) == (retained == nil) {
		return errors.New("public routing cleanup requires exactly one owned file location")
	}
	source := original
	if source == nil {
		source = retained
	}
	info, err = source.Stat()
	if err != nil {
		return err
	}
	observed, ok := info.Sys().(*syscall.Stat_t)
	var filesystem unix.Stat_t
	if err := unix.Stat("/", &filesystem); err != nil {
		return err
	}
	if !ok || !info.Mode().IsRegular() || observed.Nlink != 1 || observed.Dev != filesystem.Dev || info.Size() != int64(len(expected)) || info.Mode().Perm()&0o022 != 0 {
		return errors.New("public routing file ownership, links or filesystem differ")
	}
	actual, err := io.ReadAll(io.LimitReader(source, int64(len(expected))+1))
	if err != nil || !bytes.Equal(actual, expected) {
		return errors.New("npm configuration contains unexpected routing or private settings")
	}
	if !exists {
		if original == nil || observed.Uid != 1000 {
			return errors.New("public routing cleanup has no matching source intent")
		}
		intent = routingIntent{Schema: 1, Binding: binding, SHA256: sum(expected), Device: observed.Dev, Inode: observed.Ino, Mode: uint32(info.Mode().Perm())}
		if err := saveJSON(state, routingIntentName, intent); err != nil {
			return err
		}
	}
	sourceOwned := observed.Uid == 1000 && uint32(info.Mode().Perm()) == intent.Mode
	retainedOwned := sourceOwned || observed.Uid == 0 && (uint32(info.Mode().Perm()) == intent.Mode || info.Mode().Perm() == 0o400)
	if intent.Device != observed.Dev || intent.Inode != observed.Ino || original != nil && !sourceOwned || retained != nil && !retainedOwned {
		return errors.New("public routing file differs from its retained inode")
	}
	if original != nil {
		current, err := home.Lstat(".npmrc")
		if err != nil || !os.SameFile(info, current) {
			return errors.New("public routing file changed before retention")
		}
		from, err := home.Open(".")
		if err != nil {
			return err
		}
		defer func() { _ = from.Close() }()
		to, err := state.Open(".")
		if err != nil {
			return err
		}
		defer func() { _ = to.Close() }()
		if err := unix.Renameat2(int(from.Fd()), ".npmrc", int(to.Fd()), retainedRoutingName, unix.RENAME_NOREPLACE); err != nil {
			return fmt.Errorf("retain public routing file: %w", err)
		}
	}
	if err := source.Chown(0, 0); err != nil {
		return err
	}
	if err := source.Chmod(0o400); err != nil {
		return err
	}
	if err := source.Sync(); err != nil {
		return err
	}
	// Retry synchronises both directories even if rename already completed.
	return errors.Join(syncRoot(home), syncRoot(state))
}
