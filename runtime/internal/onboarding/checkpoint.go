package onboarding

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
)

type Checkpoint struct {
	Step      string    `json:"step"`
	Completed time.Time `json:"completed"`
}

func Record(dir, step string) error {
	valid := false
	for _, item := range Steps(backend.Firecracker) {
		if item.ID == step {
			valid = true
		}
	}
	if !valid {
		return os.ErrInvalid
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(Checkpoint{Step: step, Completed: time.Now().UTC()})
	if err != nil {
		return err
	}
	// The setup page reads checkpoints while a step records one.
	return atomicfile.Write(filepath.Join(dir, step+".json"), data, 0o600, 0o700)
}

// CheckpointDirectory isolates native setup from historical provider completions.
func CheckpointDirectory(home string) string {
	return filepath.Join(home, ".local", "state", "somewhere", "setup", backend.Firecracker)
}
