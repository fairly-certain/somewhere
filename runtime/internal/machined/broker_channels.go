package machined

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"time"
)

// brokerChannelCapability names the broker channel: a guest's vsock connections
// to the host on brokerVsockPort reach the broker socket forged opens in the
// machine's channel directory (track D's D2 on Firecracker, F181).
const brokerChannelCapability = "broker-channels"

// brokerVsockPort is the host port a guest connects to. Firecracker maps a
// guest connection to host port P onto the Unix socket at its vsock path
// followed by _P, inside the jail.
const brokerVsockPort = 7700

// brokerSocketName is the socket forged opens in a machine's channel directory.
const brokerSocketName = "broker.sock"

// BrokerChannel binds a machine to the host directory whose broker socket its
// guest reaches. The machine's owner sets it; an empty directory clears it.
type BrokerChannel struct {
	MachineID string    `json:"machine_id" yaml:"machine_id"`
	ActorUID  uint32    `json:"actor_uid" yaml:"actor_uid"`
	Directory string    `json:"directory" yaml:"directory"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`
}

// BrokerChannelRequest names the channel directory, or none.
type BrokerChannelRequest struct {
	Directory string `json:"directory" yaml:"directory"`
}

func validChannelPath(directory string) bool {
	return filepath.IsAbs(directory) && filepath.Clean(directory) == directory && len(directory) <= 200 && !strings.ContainsAny(directory, "\x00\n")
}

// SetBrokerChannel binds or clears a machine's broker channel. Only the
// machine's owner may, and only to a directory it owns that no one else can
// write. The relay reads the binding when it next opens the machine's port.
func (r *Registry) SetBrokerChannel(ctx context.Context, machine string, q BrokerChannelRequest, actor uint32) (BrokerChannel, error) {
	if !importIDPattern.MatchString(machine) || q.Directory != "" && !validChannelPath(q.Directory) {
		return BrokerChannel{}, captureRefused("broker-channel-invalid", "a broker channel is an absolute, clean directory path of at most 200 bytes")
	}
	definition, err := r.Machine(ctx, machine)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrMachineNotFound) {
		return BrokerChannel{}, captureRefused("capture-unknown-machine", "this runtime holds no machine %s", machine)
	}
	if err != nil {
		return BrokerChannel{}, err
	}
	if definition.OwnerUID != actor {
		return BrokerChannel{}, captureRefused("broker-channel-not-owner", "machine %s belongs to another user", machine)
	}
	if q.Directory == "" {
		_, err := r.db.ExecContext(ctx, "DELETE FROM machine_broker_channels WHERE machine_id=?", machine)
		return BrokerChannel{MachineID: machine, ActorUID: actor, UpdatedAt: time.Now().UTC()}, err
	}
	if err := checkChannelDirectory(q.Directory, actor); err != nil {
		return BrokerChannel{}, captureRefused("broker-channel-invalid", "%s", err.Error())
	}
	c := BrokerChannel{MachineID: machine, ActorUID: actor, Directory: q.Directory, UpdatedAt: time.Now().UTC()}
	_, err = r.db.ExecContext(ctx, `INSERT INTO machine_broker_channels(machine_id,actor_uid,directory,updated_at) VALUES(?,?,?,?)
 ON CONFLICT(machine_id) DO UPDATE SET actor_uid=excluded.actor_uid,directory=excluded.directory,updated_at=excluded.updated_at`, c.MachineID, c.ActorUID, c.Directory, c.UpdatedAt.Format(time.RFC3339Nano))
	return c, err
}

// brokerChannels maps each bound machine to its channel.
func (r *Registry) brokerChannels(ctx context.Context) (map[string]BrokerChannel, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT machine_id,actor_uid,directory,updated_at FROM machine_broker_channels")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := map[string]BrokerChannel{}
	for rows.Next() {
		var c BrokerChannel
		var at string
		if err := rows.Scan(&c.MachineID, &c.ActorUID, &c.Directory, &at); err != nil {
			return nil, err
		}
		if c.UpdatedAt, err = time.Parse(time.RFC3339Nano, at); err != nil || !validChannelPath(c.Directory) {
			return nil, errors.Join(errors.New("a broker channel record is unreadable"), err)
		}
		items[c.MachineID] = c
	}
	return items, rows.Err()
}
