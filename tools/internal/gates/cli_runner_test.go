package gates_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

var (
	cliBuildOnce sync.Once
	cliBuildPath string
	cliBuildErr  error
)

// cliBinary locates the Rust somewhere CLI binary via SOMEWHERE_CLI, or builds
// sw-client-cli's somewhere binary once into CARGO_TARGET_DIR (or repo target/).
func cliBinary() (string, error) {
	if p := os.Getenv("SOMEWHERE_CLI"); p != "" {
		return p, nil
	}
	cliBuildOnce.Do(func() {
		root, err := filepath.Abs(filepath.Join("..", "..", ".."))
		if err != nil {
			cliBuildErr = err
			return
		}
		targetDir := os.Getenv("CARGO_TARGET_DIR")
		if targetDir == "" {
			targetDir = filepath.Join(root, "target")
		}
		cmd := exec.Command("cargo", "build", "--locked", "-p", "sw-client-cli", "--bin", "somewhere") // #nosec G204 -- gate test builder.
		cmd.Dir = root
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			cliBuildErr = &cliBuildFailure{err: err, stderr: stderr.String()}
			return
		}
		cliBuildPath = filepath.Join(targetDir, "debug", "somewhere")
	})
	return cliBuildPath, cliBuildErr
}

type cliBuildFailure struct {
	err    error
	stderr string
}

func (f *cliBuildFailure) Error() string {
	return f.err.Error() + ": " + f.stderr
}

// cliEnv builds the environment for running the Rust somewhere CLI against a harness socket.
func cliEnv(home, socket, store, stateDir string) []string {
	env := []string{
		"HOME=" + home,
		"SW_SOCKET=" + socket,
		"PATH=" + os.Getenv("PATH"),
	}
	if store != "" {
		env = append(env, "SW_STORE="+store)
	}
	if stateDir != "" {
		env = append(env, "SW_STATE_DIR="+stateDir)
	}
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		env = append(env, "TMPDIR="+tmp)
	}
	return env
}

// ensureGateConfig writes a minimal config.yaml with fleet.local_name: gate when absent.
func ensureGateConfig(home string) {
	cfgDir := filepath.Join(home, ".config", "somewhere")
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	if _, err := os.Stat(cfgPath); err == nil {
		return
	}
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(cfgPath, []byte("fleet:\n  local_name: gate\n"), 0o600)
}

// runSomewhere executes the Rust somewhere binary with --context default and streams output.
func runSomewhere(ctx context.Context, bin string, env []string, stdout, stderr io.Writer, args ...string) error {
	fullArgs := append([]string{"--context", "default"}, args...)
	cmd := exec.CommandContext(ctx, bin, fullArgs...) // #nosec G204 -- gate test CLI invocation.
	cmd.Env = env
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

// forgeCLIRun executes the Rust somewhere binary against h with intents under stateDir.
func forgeCLIRun(h *gates.Harness, intents string, args ...string) ran {
	bin, err := cliBinary()
	if err != nil {
		return ran{err: err}
	}
	home := h.Home
	ensureGateConfig(home)
	stateDir := intents
	if filepath.Base(intents) == "intents" {
		stateDir = filepath.Dir(intents)
	}
	var stdout, stderr bytes.Buffer
	err = runSomewhere(context.Background(), bin, cliEnv(home, h.Socket, "", stateDir), &stdout, &stderr, args...)
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			err = fmt.Errorf("%w: %s", err, msg)
		}
	}
	return ran{stdout.String(), stderr.String(), err}
}
