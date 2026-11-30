package machined

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestABrokerChannelIsBoundOnlyByTheOwnerToADirectoryItAloneWrites(t *testing.T) {
	t.Parallel()
	r, machine, _, client := captureFixture(t, false)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	owner := machine.OwnerUID
	if _, err := r.SetBrokerChannel(t.Context(), machine.ID, BrokerChannelRequest{Directory: directory}, owner+1); err == nil || !strings.Contains(err.Error(), "broker-channel-not-owner") {
		t.Fatal("another user bound the channel", err)
	}
	if _, err := r.SetBrokerChannel(t.Context(), machine.ID, BrokerChannelRequest{Directory: directory + "/../x"}, owner); err == nil {
		t.Fatal("an unclean path was bound")
	}
	if uint32(os.Getuid()) != owner {
		if _, err := r.SetBrokerChannel(t.Context(), machine.ID, BrokerChannelRequest{Directory: directory}, owner); err == nil {
			t.Fatal("a directory another user owns was bound")
		}
	}
	if err := checkChannelDirectory(directory, uint32(os.Getuid())); err != nil {
		t.Fatal("the caller's own private directory was refused", err)
	}
	if err := os.Chmod(directory, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkChannelDirectory(directory, uint32(os.Getuid())); err == nil {
		t.Fatal("a directory others can write was admitted")
	}
	if _, err := r.db.ExecContext(t.Context(), "INSERT INTO machine_broker_channels(machine_id,actor_uid,directory,updated_at) VALUES(?,?,?,?)", machine.ID, owner, directory, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	status, err := client.Status(t.Context())
	if err != nil || !strings.Contains(strings.Join(status.Capabilities, ","), brokerChannelCapability) {
		t.Fatal("the status does not list broker channels", status, err)
	}
	machines, err := r.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range machines.Machines {
		if o.Machine.ID == machine.ID && o.BrokerChannel != directory {
			t.Fatal("the observation does not name the channel", o.BrokerChannel)
		}
	}
	if _, err := r.SetBrokerChannel(t.Context(), machine.ID, BrokerChannelRequest{}, owner); err != nil {
		t.Fatal("the owner could not clear the channel", err)
	}
}

func TestTheRelayReachesOnlyASocketTheChannelOwnerListensOn(t *testing.T) {
	t.Parallel()
	directory, err := os.MkdirTemp("", "fb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	broker, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(directory, brokerSocketName), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = broker.Close() }()
	go func() {
		conn, err := broker.AcceptUnix()
		if err != nil {
			return
		}
		asked, _ := io.ReadAll(conn)
		_, _ = conn.Write(append([]byte("heard "), asked...))
		_ = conn.Close()
	}()
	actor := uint32(os.Getuid())
	if _, err := dialBrokerChannel(directory, actor+1); err == nil {
		t.Fatal("a socket of another user was reached")
	}
	short := func() string {
		dir, err := os.MkdirTemp("", "fr")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	jail, staging := short(), filepath.Join(short(), "relay")
	listener, path, err := openRelay(jail, staging, LaunchAttempt{ID: strings.Repeat("a", 32), Plan: LaunchReview{Identity: HostIdentity{UID: actor, GID: uint32(os.Getgid())}}})
	if err != nil {
		t.Fatal(err)
	}
	relay := &brokerRelay{listener: listener, directory: directory, actor: actor, path: path}
	go relay.serve()
	defer func() { _ = listener.Close() }()
	if path != filepath.Join(jail, "v.sock_7700") {
		t.Fatal("the relay is not at the jail's vsock path for the broker port", path)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatal("the relay socket is not private to the VM's account", info, err)
	}
	guest, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guest.Write([]byte("GET /gitlab/")); err != nil {
		t.Fatal(err)
	}
	_ = guest.CloseWrite()
	_ = guest.SetReadDeadline(time.Now().Add(5 * time.Second))
	answer, err := io.ReadAll(guest)
	if err != nil || string(answer) != "heard GET /gitlab/" {
		t.Fatal("the guest's bytes did not reach the broker and come back", string(answer), err)
	}
}
