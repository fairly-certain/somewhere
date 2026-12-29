package checktier

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func setupMakefileTestRepo(t *testing.T) (repoDir, cliDir, mockBin string) {
	t.Helper()
	root, err := filepath.Abs(repositoryRoot())
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	repoDir = filepath.Join(tmp, "repo")
	cliDir = repoDir
	toolsDir := filepath.Join(repoDir, "tools")
	mockBin = filepath.Join(tmp, "bin")
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(mockBin, 0o755); err != nil {
		t.Fatal(err)
	}

	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "README.md")
	git("commit", "-q", "-m", "init")

	makefileBytes, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "Makefile"), makefileBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"mk", "scripts"} {
		if err := os.Symlink(filepath.Join(root, "tools", sub), filepath.Join(toolsDir, sub)); err != nil {
			t.Fatal(err)
		}
	}

	// Fake `go` that records builds and writes a tiny local tools/bin/forge-checks script.
	fakeGo := filepath.Join(mockBin, "go")
	goScript := `#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "-C" ]; then
  shift 2
fi
if [ "${1:-}" = "build" ]; then
  out=""
  shift
  while [ $# -gt 0 ]; do
    if [ "$1" = "-o" ]; then
      out="$2"
      shift 2
      continue
    fi
    shift
  done
  cat >"$out" <<'CHK'
#!/usr/bin/env bash
echo "local-checks-ran:$*"
CHK
  chmod +x "$out"
  exit 0
fi
if [ "${1:-}" = "env" ]; then
  echo "/usr/local/go"
  exit 0
fi
exit 0
`
	if err := os.WriteFile(fakeGo, []byte(goScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// Fake `cargo` that writes a tiny local target/debug/sw-checks script.
	fakeCargo := filepath.Join(mockBin, "cargo")
	cargoScript := `#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "build" ]; then
  target_dir="${CARGO_TARGET_DIR:-target}"
  mkdir -p "$target_dir/debug"
  cat >"$target_dir/debug/sw-checks" <<'CHK'
#!/usr/bin/env bash
echo "local-checks-ran:$*"
CHK
  chmod +x "$target_dir/debug/sw-checks"
  exit 0
fi
exit 0
`
	if err := os.WriteFile(fakeCargo, []byte(cargoScript), 0o755); err != nil {
		t.Fatal(err)
	}

	return repoDir, cliDir, mockBin
}

func writeMockForge(t *testing.T, mockBin string) (forgePath, logPath string) {
	t.Helper()
	forgePath = filepath.Join(mockBin, "forge")
	logPath = filepath.Join(mockBin, "forge.log")
	script := `#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"${MOCK_FORGE_LOG:?}"
if [ "${1:-}" = "offload" ] && [ "${2:-}" = "advise" ]; then
  case "${MOCK_FORGE_MODE:-}" in
    down)
      echo "daemon offline" >&2
      exit 1
      ;;
    slow)
      sleep 5
      echo '{"decision":"remote","instance":"boat-dev"}'
      ;;
    local)
      echo '{"decision":"local","instance":"local","billing_model":"local_free","host_pressure":{"band":"quiet"},"reason":"host quiet"}'
      ;;
    remote)
      echo '{"decision":"remote","instance":"boat-dev","owner":"local","billing_model":"included_pool","reason":"host saturated"}'
      ;;
    ask_approval)
      echo '{"decision":"ask_approval","instance":"e2b","billing_model":"payg","needs_approval":true,"reason":"payg only"}'
      ;;
  esac
  exit 0
fi
if [ "${1:-}" = "offload" ] && [ "${2:-}" = "run" ]; then
  echo "remote-offload-ran:$*"
  exit 0
fi
if [ "${1:-}" = "exec" ] || [ "${1:-}" = "machine" ]; then
  echo "rdev-forge:$*"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(forgePath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return forgePath, logPath
}

func runMakeAuto(t *testing.T, cliDir, pathEnv string, extraEnv, makeArgs []string) (string, error) {
	t.Helper()
	args := append([]string{"-C", cliDir, "--no-print-directory", "GO=go"}, makeArgs...)
	cmd := exec.Command("make", args...)
	env := []string{
		"PATH=" + pathEnv,
		"HOME=" + t.TempDir(),
		"TMPDIR=" + os.TempDir(),
		"SOMEWHERE_REMOTE_AUTO_JITTER_MS=0",
	}
	env = append(env, extraEnv...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestMakefileRemoteAutoModesAndFallbacks(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not on PATH")
	}
	repoDir, cliDir, mockBin := setupMakefileTestRepo(t)
	sysPath := os.Getenv("PATH")

	// (a1) forge missing from PATH -> safe local fallback.
	noForgeBin := t.TempDir()
	fakeGoBytes, err := os.ReadFile(filepath.Join(mockBin, "go"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noForgeBin, "go"), fakeGoBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeCargoBytes, err := os.ReadFile(filepath.Join(mockBin, "cargo"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noForgeBin, "cargo"), fakeCargoBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	// Strip any real `forge` directory if present by keeping standard system dirs after noForgeBin,
	// and explicitly pointing SOMEWHERE_BIN to a nonexistent path.
	out, err := runMakeAuto(t, cliDir, noForgeBin+":"+sysPath, []string{"SOMEWHERE_BIN=" + filepath.Join(noForgeBin, "missing-forge")}, []string{"check", "REMOTE=auto"})
	if err != nil {
		t.Fatalf("missing forge failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "[exec: local (auto fallback)]") || !strings.Contains(out, "local-checks-ran:check") {
		t.Fatalf("unexpected output for missing forge:\n%s", out)
	}

	forgePath, logPath := writeMockForge(t, mockBin)
	testPath := mockBin + ":" + sysPath

	// (a2) daemon down -> safe local fallback.
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runMakeAuto(t, cliDir, testPath, []string{"SOMEWHERE_BIN=" + forgePath, "MOCK_FORGE_LOG=" + logPath, "MOCK_FORGE_MODE=down"}, []string{"check", "REMOTE=auto"})
	if err != nil {
		t.Fatalf("daemon down failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "[exec: local (auto fallback)]") || !strings.Contains(out, "local-checks-ran:check") {
		t.Fatalf("unexpected output for daemon down:\n%s", out)
	}

	// (a3) timeout > 500ms -> safe local fallback without hanging.
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runMakeAuto(t, cliDir, testPath, []string{"SOMEWHERE_BIN=" + forgePath, "MOCK_FORGE_LOG=" + logPath, "MOCK_FORGE_MODE=slow", "SOMEWHERE_REMOTE_AUTO_TIMEOUT_MS=250"}, []string{"smoke", "REMOTE=auto"})
	if err != nil {
		t.Fatalf("slow advise failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "[exec: local (auto fallback)]") || !strings.Contains(out, "local-checks-ran:smoke") {
		t.Fatalf("unexpected output for slow advise:\n%s", out)
	}

	// (b) decision=local -> local execution with host quiet banner.
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runMakeAuto(t, cliDir, testPath, []string{"SOMEWHERE_BIN=" + forgePath, "MOCK_FORGE_LOG=" + logPath, "MOCK_FORGE_MODE=local"}, []string{"check", "REMOTE=auto"})
	if err != nil {
		t.Fatalf("local decision failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "[exec: local (host quiet)]") || !strings.Contains(out, "local-checks-ran:check") {
		t.Fatalf("unexpected output for decision=local:\n%s", out)
	}

	// (c) decision=remote -> dispatches remotely and does NOT execute local bin/forge-checks.
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runMakeAuto(t, cliDir, testPath, []string{"SOMEWHERE_BIN=" + forgePath, "MOCK_FORGE_LOG=" + logPath, "MOCK_FORGE_MODE=remote"}, []string{"smoke", "REMOTE=auto"})
	if err != nil {
		t.Fatalf("remote decision failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "[exec: remote boat-dev]") || !strings.Contains(out, "remote-offload-ran:offload run smoke --mode auto -- SOMEWHERE_IN_REMOTE_SANDBOX=1 make smoke") {
		t.Fatalf("unexpected output for decision=remote:\n%s", out)
	}
	if strings.Contains(out, "local-checks-ran") {
		t.Fatalf("remote dispatch must not run local checks:\n%s", out)
	}

	// (d) decision=ask_approval -> stays local safely without invoking offload run / spending payg.
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runMakeAuto(t, cliDir, testPath, []string{"SOMEWHERE_BIN=" + forgePath, "MOCK_FORGE_LOG=" + logPath, "MOCK_FORGE_MODE=ask_approval"}, []string{"smoke", "REMOTE=auto"})
	if err != nil {
		t.Fatalf("ask_approval failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "[exec: local (approval required; skipping payg") || !strings.Contains(out, "local-checks-ran:smoke") {
		t.Fatalf("unexpected output for ask_approval:\n%s", out)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logBytes), "offload run") {
		t.Fatalf("ask_approval must not invoke offload run:\n%s", string(logBytes))
	}

	// (e) LOCAL=1 and SOMEWHERE_IN_REMOTE_SANDBOX=1 bypass REMOTE=auto completely.
	for _, override := range []string{"LOCAL=1", "SOMEWHERE_IN_REMOTE_SANDBOX=1"} {
		if err := os.WriteFile(logPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err = runMakeAuto(t, cliDir, testPath, []string{"SOMEWHERE_BIN=" + forgePath, "MOCK_FORGE_LOG=" + logPath, "MOCK_FORGE_MODE=remote"}, []string{"check", "REMOTE=auto", override})
		if err != nil {
			t.Fatalf("%s override failed: %v\n%s", override, err, out)
		}
		if !strings.Contains(out, "[exec: local]") || !strings.Contains(out, "local-checks-ran:check") {
			t.Fatalf("%s override output:\n%s", override, out)
		}
		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if len(logBytes) != 0 {
			t.Fatalf("%s override must not call forge:\n%s", override, string(logBytes))
		}
	}

	// (f) Existing bound sw-remote-dev.env and explicit REMOTE=<inst/name> behavior preserved.
	headOut, err := exec.Command("git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD: %v", err)
	}
	headSHA := strings.TrimSpace(string(headOut))
	envFile := filepath.Join(repoDir, ".git", "sw-remote-dev.env")
	if err := os.WriteFile(envFile, []byte("REMOTE_DEV_TARGET='boat-dev/rdev-box'\nREMOTE_DEV_BASE_SHA='"+headSHA+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runMakeAuto(t, cliDir, testPath, []string{"SOMEWHERE_BIN=" + forgePath, "MOCK_FORGE_LOG=" + logPath}, []string{"check"})
	if err != nil {
		t.Fatalf("bound env without REMOTE failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "[exec: remote boat-dev/rdev-box]") || !strings.Contains(out, "rdev-forge:exec --timeout 900 boat-dev/rdev-box") {
		t.Fatalf("unexpected output for bound env:\n%s", out)
	}

	// (g) Malicious payload in sw-remote-dev.env is rejected without sourcing/executing shell code.
	pwnFile := filepath.Join(t.TempDir(), "pwned")
	for _, payload := range []string{
		"REMOTE_DEV_TARGET='boat-dev/rdev-box'\n$(touch " + pwnFile + ")\n",
		"REMOTE_DEV_TARGET='$(touch " + pwnFile + ")'\n",
		"REMOTE_DEV_TARGET='boat-dev/rdev-box'\nSOMEWHERE_BIN='/bin/true'\n",
	} {
		if err := os.WriteFile(envFile, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err = runMakeAuto(t, cliDir, testPath, []string{"SOMEWHERE_BIN=" + forgePath, "MOCK_FORGE_LOG=" + logPath}, []string{"check"})
		if err == nil {
			t.Fatalf("expected invalid sw-remote-dev.env to fail, got success:\n%s", out)
		}
		if _, statErr := os.Stat(pwnFile); statErr == nil {
			t.Fatalf("malicious sw-remote-dev.env payload executed shell command!")
		}
	}

	if err := os.Remove(envFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runMakeAuto(t, cliDir, testPath, []string{"SOMEWHERE_BIN=" + forgePath, "MOCK_FORGE_LOG=" + logPath}, []string{"check", "REMOTE=boat-dev/rdev-explicit"})
	if err != nil {
		t.Fatalf("explicit REMOTE target failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "[exec: remote boat-dev/rdev-explicit]") || !strings.Contains(out, "rdev-forge:exec --timeout 900 boat-dev/rdev-explicit") {
		t.Fatalf("unexpected output for explicit REMOTE target:\n%s", out)
	}
}
