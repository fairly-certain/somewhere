package gateway

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// State is the last saved mode, read by commands that must not probe (doctor, qa).
type State struct {
	Mode     string    `json:"mode"`
	SocksURL string    `json:"socks_url,omitempty"`
	SavedAt  time.Time `json:"saved_at"`
}

func (s Service) saveState(status Status) error {
	state := State{Mode: status.Mode, SavedAt: time.Now().UTC()}
	if status.Mode == ModeForward {
		state.SocksURL = s.socksURL()
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	// Other commands read the state while this one saves it; replace the file
	// whole so they see the old state or the new one, never a partial write.
	return atomicfile.Write(s.stateFile(), data, 0o600, 0o700)
}

// LoadState reads the saved gateway state; a missing file is not an error.
func LoadState(stateDir string) (State, error) {
	data, err := os.ReadFile(filepath.Join(stateDir, stateFileName))
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return State{}, err
	}
	return state, nil
}
