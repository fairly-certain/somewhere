package onboarding

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// ResolveSomewhereBinary locates the somewhere/sw CLI binary beside the current executable or on PATH.
func ResolveSomewhereBinary() string {
	if self, err := os.Executable(); err == nil {
		for _, name := range []string{"somewhere", "sw"} {
			candidate := filepath.Join(filepath.Dir(self), name)
			if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
				return candidate
			}
		}
	}
	for _, name := range []string{"somewhere", "sw"} {
		if found, err := exec.LookPath(name); err == nil {
			return found
		}
	}
	return "somewhere"
}

func inspectUserSetup(ctx context.Context, r runner.Runner, settings Settings, plan *Plan) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	if _, err = os.Stat(filepath.Join(home, ".config", "somewhere", "secrets.env")); err == nil {
		plan.Step("credentials").Ready = true
		plan.Step("credentials").Detail = "Private secrets file exists; credentials are not read or printed."
	}
	for i := range plan.Steps {
		data, err := os.ReadFile(filepath.Join(CheckpointDirectory(home), plan.Steps[i].ID+".json"))
		if err == nil {
			var checkpoint Checkpoint
			if json.Unmarshal(data, &checkpoint) == nil {
				plan.Steps[i].Applied = checkpoint.Completed.Format("2006-01-02T15:04:05Z07:00")
			}
		}
	}
	if mode, err := gatewayMode(ctx, r, settings); err == nil {
		plan.Step("gateway").Ready = mode == "direct" || mode == "forward"
		plan.Step("gateway").Detail = "Effective route: " + mode
	}
}

func gatewayMode(ctx context.Context, r runner.Runner, settings Settings) (string, error) {
	if settings.GatewayMode != nil {
		return settings.GatewayMode(ctx)
	}
	args := []string{"gateway", "status", "-o", "json"}
	if settings.Backend != "" {
		args = append([]string{"--backend", settings.Backend}, args...)
	}
	gateway, err := r.Run(ctx, runner.Command{Name: ResolveSomewhereBinary(), Args: args})
	if err != nil {
		return "", err
	}
	var state struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(gateway.Stdout, &state); err != nil {
		return "", err
	}
	return state.Mode, nil
}
