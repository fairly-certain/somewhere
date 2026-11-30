package machined

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// brokerRelays keeps one listener for each running VM bound to a broker
// channel, at the jail's vsock path for brokerVsockPort. Each connection a guest
// makes is spliced to the broker socket in the channel directory, dialled
// through the directory's descriptor and admitted only when the socket's
// listener runs as the channel's owner. The relay copies bytes; it parses none.
type brokerRelays struct {
	mu        sync.Mutex
	listeners map[string]*brokerRelay
	// jail locates an attempt's jail root and a private directory the runtime alone
	// writes, on the same filesystem; tests replace it.
	jail func(LaunchAttempt) (string, string, bool)
}

type brokerRelay struct {
	listener  *net.UnixListener
	directory string
	actor     uint32
	path      string
}

func checkChannelDirectory(directory string, actor uint32) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !ok || stat.Uid != actor || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is not a directory the caller owns that only it can write", directory)
	}
	return nil
}

// dialBrokerChannel connects to the broker socket in directory as the runtime,
// so the guest's account needs no access to the directory. The directory is
// opened without following a link and checked again, and the socket's peer
// must run as the channel's owner: the runtime never connects a guest to a
// socket another user listens on.
func dialBrokerChannel(directory string, actor uint32) (*net.UnixConn, error) {
	fd, err := unix.Open(directory, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	if stat.Uid != actor || stat.Mode&0o022 != 0 {
		return nil, errors.New("broker channel directory changed owner or mode")
	}
	path := "/proc/self/fd/" + strconv.Itoa(fd) + "/" + brokerSocketName
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(f uintptr) { cred, credErr = unix.GetsockoptUcred(int(f), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || credErr != nil || cred == nil || cred.Uid != actor {
		_ = conn.Close()
		return nil, errors.Join(errors.New("broker socket is not the channel owner's"), err, credErr)
	}
	return conn, nil
}

func spliceBroker(guest, broker *net.UnixConn) {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(broker, guest)
		_ = broker.CloseWrite()
		close(done)
	}()
	_, _ = io.Copy(guest, broker)
	_ = guest.CloseWrite()
	<-done
	_ = guest.Close()
	_ = broker.Close()
}

func (b *brokerRelay) serve() {
	for {
		guest, err := b.listener.AcceptUnix()
		if err != nil {
			return
		}
		go func() {
			broker, err := dialBrokerChannel(b.directory, b.actor)
			if err != nil {
				_ = guest.Close()
				return
			}
			spliceBroker(guest, broker)
		}()
	}
}

func (r *Registry) relayJail(a LaunchAttempt) (string, string, bool) {
	if r.relays.jail != nil {
		return r.relays.jail(a)
	}
	n, ok := r.launcher.(nativeLauncher)
	if !ok {
		return "", "", false
	}
	return filepath.Join(n.directory, "j", "firecracker", a.ID, "root"), filepath.Join(n.directory, "relay"), true
}

// openRelay binds the socket in the runtime's private directory, gives it to the
// VM's account there, and renames it into the jail. The jail root belongs to the
// VM's account, so nothing that follows a link is done to a path in it.
func openRelay(jail, staging string, a LaunchAttempt) (*net.UnixListener, string, error) {
	if err := os.Mkdir(staging, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, "", err
	}
	if info, err := os.Lstat(staging); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, "", errors.Join(errors.New("the relay staging directory is not private"), err)
	}
	staged := filepath.Join(staging, a.ID+".sock")
	_ = os.Remove(staged)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: staged, Net: "unix"})
	if err != nil {
		return nil, "", err
	}
	listener.SetUnlinkOnClose(false)
	path := filepath.Join(jail, "v.sock_"+strconv.Itoa(brokerVsockPort))
	err = errors.Join(os.Chmod(staged, 0o600), os.Lchown(staged, int(a.Plan.Identity.UID), int(a.Plan.Identity.GID)))
	if err == nil {
		err = os.Rename(staged, path) //nolint:forbidigo // ok(files): moves the listening relay socket into the jail
	}
	if err != nil {
		_ = listener.Close()
		_ = os.Remove(staged)
		return nil, "", err
	}
	return listener, path, nil
}

// SyncBrokerRelays opens a relay for each running VM bound to a broker channel
// and closes every other. A runtime restart loses the listeners, not the VMs:
// the next sync opens them again.
func (r *Registry) SyncBrokerRelays(ctx context.Context) error {
	channels, err := r.brokerChannels(ctx)
	if err != nil {
		return err
	}
	attempts, err := r.unfinishedLaunches(ctx)
	if err != nil {
		return err
	}
	want := map[string]LaunchAttempt{}
	for _, a := range attempts {
		if _, bound := channels[a.MachineID]; bound && a.Stage == "running" && a.Desired == "running" && a.Mode == machineMode {
			want[a.ID] = a
		}
	}
	r.relays.mu.Lock()
	defer r.relays.mu.Unlock()
	if r.relays.listeners == nil {
		r.relays.listeners = map[string]*brokerRelay{}
	}
	var result error
	for id, relay := range r.relays.listeners {
		a, keep := want[id]
		if keep && channels[a.MachineID].Directory == relay.directory {
			continue
		}
		_ = relay.listener.Close()
		_ = os.Remove(relay.path)
		delete(r.relays.listeners, id)
	}
	for id, a := range want {
		if r.relays.listeners[id] != nil {
			continue
		}
		jail, staging, ok := r.relayJail(a)
		if !ok {
			continue
		}
		channel := channels[a.MachineID]
		listener, path, err := openRelay(jail, staging, a)
		if err != nil {
			result = errors.Join(result, err)
			continue
		}
		relay := &brokerRelay{listener: listener, directory: channel.Directory, actor: channel.ActorUID, path: path}
		r.relays.listeners[id] = relay
		go relay.serve()
		if r.logger != nil {
			r.logger.Info("broker relay open", slog.String("machine", a.MachineID), slog.String("attempt", a.ID))
		}
	}
	return result
}

// closeBrokerRelays closes every relay, as the service stops.
func (r *Registry) closeBrokerRelays() {
	r.relays.mu.Lock()
	defer r.relays.mu.Unlock()
	for id, relay := range r.relays.listeners {
		_ = relay.listener.Close()
		_ = os.Remove(relay.path)
		delete(r.relays.listeners, id)
	}
}
