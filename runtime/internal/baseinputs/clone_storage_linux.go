//go:build linux

package baseinputs

import (
	"context"
	_ "embed"
	"encoding/json"
	"os"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

//go:embed clone_storage.py
var cloneStorageProgram string

func checkCloneStorage(ctx context.Context, storage *baseverify.Storage, lease *os.File) error {
	if storage == nil {
		return nil
	}
	if err := storage.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(storage)
	if err != nil {
		return err
	}
	_, err = inspectionCommand(ctx, runner.Command{Name: "/usr/bin/python3", Args: []string{"-I", "-c", cloneStorageProgram, string(raw)}}, lease)
	return err
}
