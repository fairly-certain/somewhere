// Package drill is the service-boundary drill (finding F52, durability/unattended-recovery.md):
// it reads an installed forged through its socket before and after a person closes the lid,
// logs out or restarts the host with every client closed, and judges from the daemon's own
// records whether due work was recovered once, within the declared service boundary.
//
// The drill reads only: the daemon View, the readiness and ownership Views, the recurring
// Operations, the journal through /v1/events, the daemon's log, and on macOS launchctl's
// print and print-disabled. The one thing it writes is its own due wait, a person-keyed
// readiness.check.daemon.v1 read, which the after half cancels.
package drill

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/atomicfile"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/capability"
)

// Case is what the person does between the two halves.
type Case string

const (
	// Sleep closes the lid: the process stays and the host sleeps.
	Sleep Case = "sleep"
	// Logout logs the person out and in again: a launchd user agent stops and starts.
	Logout Case = "logout"
	// Restart restarts the host: the agent starts again at the next login.
	Restart Case = "restart"
)

// ParseCase reads a case's name.
func ParseCase(name string) (Case, error) {
	switch c := Case(name); c {
	case Sleep, Logout, Restart:
		return c, nil
	}
	return "", fmt.Errorf("the case is sleep, logout or restart, not %q", name)
}

// Stops says whether the daemon's process ends during the case.
func (c Case) Stops() bool { return c != Sleep }

// WaitKey starts the Intent key of the drill's own due wait. Each before half that submits a
// wait gives it a key of its own (NewWaitKey): a key is answered with one Operation, so a
// second wait under a cancelled wait's key would never start.
const WaitKey = "service-boundary-drill"

// NewWaitKey is the key of the due wait a before half of kase submits at at.
func NewWaitKey(kase Case, at time.Time) string {
	return WaitKey + "-" + string(kase) + "-" + at.UTC().Format("20060102T150405.000Z")
}

// WaitCapability is the drill's due wait: the daemon's readiness check, a harmless
// repeatable read every 300 s, or every 60 s while a step does not hold.
const WaitCapability = capability.ReadinessCheckDaemonV1

// Identity is the daemon as its daemon View names it.
type Identity struct {
	ID    string `json:"id"`
	Epoch int64  `json:"epoch"`
	Build string `json:"build"`
	Log   string `json:"log"`
}

// Read is one recurring Operation as the daemon held it.
type Read struct {
	ID           string     `json:"id"`
	Capability   string     `json:"capability"`
	Key          string     `json:"key"`
	Principal    string     `json:"principal"`
	State        string     `json:"state"`
	Interval     int64      `json:"interval_seconds"`
	Jitter       int64      `json:"jitter_seconds"`
	WhileFailing int64      `json:"while_failing_seconds,omitempty"`
	NextAt       *time.Time `json:"next_at,omitempty"`
	Runs         int64      `json:"runs"`
	Restarts     int64      `json:"restarts"`
	// Mine marks the drill's own due wait.
	Mine bool `json:"mine,omitempty"`
}

// Shortest is the shortest interval the read can wait: its interval while failing, when
// it has one shorter than its interval.
func (r Read) Shortest() time.Duration {
	if r.WhileFailing > 0 && r.WhileFailing < r.Interval {
		return time.Duration(r.WhileFailing) * time.Second
	}
	return time.Duration(r.Interval) * time.Second
}

// Longest is the longest a read waits after it ran: its interval and its jitter.
func (r Read) Longest() time.Duration {
	return time.Duration(r.Interval+r.Jitter) * time.Second
}

// Pending is a lookup of owned work a provider has not answered, from the ownership View.
type Pending struct {
	Operation  string    `json:"operation"`
	Resource   string    `json:"resource"`
	Since      time.Time `json:"since"`
	BudgetEnds time.Time `json:"budget_ends"`
}

// Step is one readiness step as the daemon's checklist showed it.
type Step struct {
	Step      string `json:"step"`
	Holds     bool   `json:"holds"`
	Detail    string `json:"detail"`
	CheckedAt string `json:"checked_at"`
}

// Load is what the daemon View says of the daemon's clients.
type Load struct {
	Streams   int `json:"streams"`
	Exchanges int `json:"exchanges"`
	Detached  int `json:"detached"`
}

// Snapshot is one half's reading of the daemon and the host.
type Snapshot struct {
	Case Case `json:"case"`
	// Taken and Awake are the host's wall clock and its awake clock, which stops while the
	// host sleeps.
	Taken time.Time     `json:"taken"`
	Awake time.Duration `json:"awake_ns"`
	// DaemonNow is the daemon's clock as its newest heartbeat read it.
	DaemonNow time.Time `json:"daemon_now"`
	Daemon    Identity  `json:"daemon"`
	// Socket is the socket the drill reached the daemon through.
	Socket string `json:"socket"`
	// WaitKey is the Intent key of this run's own due wait.
	WaitKey   string    `json:"wait_key,omitempty"`
	Cursor    string    `json:"cursor"`
	Load      Load      `json:"load"`
	Reads     []Read    `json:"reads"`
	Pending   []Pending `json:"pending"`
	Readiness []Step    `json:"readiness"`
	Launchd   *Launchd  `json:"launchd,omitempty"`
	// LogOffset is the daemon log's size when the snapshot was taken.
	LogOffset int64 `json:"log_offset"`
}

// Wait is the drill's own due wait in the snapshot, if it has one.
func (s Snapshot) Wait() (Read, bool) {
	for _, r := range s.Reads {
		if r.Mine {
			return r, true
		}
	}
	return Read{}, false
}

// OwnClock says whether the daemon runs on the host's clock: a harness on a manual clock
// does not, and then the host's clocks say nothing of the daemon's sleep.
func (s Snapshot) OwnClock() bool {
	gap := s.Taken.Sub(s.DaemonNow)
	return gap > -10*time.Minute && gap < 10*time.Minute
}

// Paths are where the drill finds the daemon and keeps its state.
type Paths struct {
	Home   string
	State  string
	Socket string
	Drill  string
	// Launchd reads the daemon's launchd agent; tests give their own.
	Launchd Reader
}

// PathsOf are the paths under home, as forge daemon install lays them out.
func PathsOf(home string) Paths {
	state := filepath.Join(home, ".local", "state", "somewhere")
	return Paths{Home: home, State: state, Socket: filepath.Join(state, "sw-api.sock"), Drill: filepath.Join(state, "drill"), Launchd: ReadLaunchd}
}

// launchd reads the agent through the paths' reader, none when it has no reader.
func (p Paths) launchd(ctx context.Context) (*Launchd, error) {
	if p.Launchd == nil {
		return nil, nil
	}
	return p.Launchd(ctx, p.Home)
}

// SnapshotFile is where the before half keeps its snapshot for case c.
func (p Paths) SnapshotFile(c Case) string {
	return filepath.Join(p.Drill, "service-boundary-"+string(c)+".json")
}

// Save writes the snapshot for the after half.
func (p Paths) Save(s Snapshot) error {
	if err := os.MkdirAll(p.Drill, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(p.SnapshotFile(s.Case), data, 0o600, 0o700)
}

// Load reads the before half's snapshot for case c.
func (p Paths) Load(c Case) (Snapshot, error) {
	data, err := os.ReadFile(p.SnapshotFile(c))
	if errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, fmt.Errorf("no before snapshot for %s at %s: run the before half first", c, p.SnapshotFile(c))
	}
	if err != nil {
		return Snapshot{}, err
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return Snapshot{}, fmt.Errorf("%s: %w", p.SnapshotFile(c), err)
	}
	return s, nil
}
