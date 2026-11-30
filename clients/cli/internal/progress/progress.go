// Package progress persists safe lifecycle stages independently of verbose logs.
package progress

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

type Phase struct {
	Name     string    `json:"name"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	Elapsed  string    `json:"elapsed,omitempty"`
}

// State is one machine's lifecycle record. Lifecycle names the daemon Operation a record
// belongs to, when one runs the lifecycle as one child per stage: each child continues the
// record the children before it wrote.
type State struct {
	ProcessID int       `json:"process_id,omitempty"`
	Lifecycle string    `json:"lifecycle,omitempty"`
	Phases    []Phase   `json:"phases,omitempty"`
	Machine   string    `json:"machine"`
	Operation string    `json:"operation"`
	Stage     string    `json:"stage"`
	Started   time.Time `json:"started"`
	Updated   time.Time `json:"updated"`
	Elapsed   string    `json:"elapsed"`
	Running   bool      `json:"running"`
	Failure   string    `json:"failure,omitempty"`
}

type Store struct{ Dir string }

func (s Store) Read(name string) (State, error) {
	var state State
	if !namePattern.MatchString(name) {
		return state, os.ErrInvalid
	}
	data, err := os.ReadFile(filepath.Join(s.Dir, name+".json"))
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(data, &state)
	if state.Running && state.ProcessID > 0 && errors.Is(syscall.Kill(state.ProcessID, 0), syscall.ESRCH) {
		state.Running = false
		state.Failure = "Provisioning process exited before recording completion; verify the guest before retrying."
	}
	if state.Running {
		state.Elapsed = time.Since(state.Started).Truncate(time.Second).String()
		if len(state.Phases) > 0 {
			last := &state.Phases[len(state.Phases)-1]
			last.Elapsed = time.Since(last.Started).Truncate(time.Second).String()
		}
	}
	return state, err
}

func (s Store) Write(state State) error {
	if !namePattern.MatchString(state.Machine) {
		return os.ErrInvalid
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	state.Updated = time.Now().UTC()
	state.Elapsed = state.Updated.Sub(state.Started).Truncate(time.Second).String()
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(s.Dir, ".stage-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(file.Name()) }()
	if _, err = file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(s.Dir, state.Machine+".json")) //nolint:forbidigo // debt(files): hand-rolled temp-and-rename of a machine's progress, no fsync
}

// Remove forgets a machine's record, as a deletion of the machine does. A record that is
// not there is already forgotten.
func (s Store) Remove(name string) error {
	if !namePattern.MatchString(name) {
		return os.ErrInvalid
	}
	if err := os.Remove(filepath.Join(s.Dir, name+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
