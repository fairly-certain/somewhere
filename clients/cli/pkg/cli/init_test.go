package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

func createTestUnixSocket(t *testing.T, sockPath string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	})
}

func TestInitZeroPrivilegeStackDetection(t *testing.T) {
	t.Run("detects Rust, Node/TS, Python, and Go stacks with <=20-line valid somewhere.toml", func(t *testing.T) {
		cases := []struct {
			name        string
			files       map[string]string
			wantSnippet []string
		}{
			{
				name: "rust",
				files: map[string]string{
					"Cargo.toml": "[package]\nname = \"demo\"\n",
				},
				wantSnippet: []string{`"rust"`, `run = "cargo test"`},
			},
			{
				name: "node-ts",
				files: map[string]string{
					"package.json":   `{"name":"web","scripts":{"dev":"vite","test":"vitest"}}`,
					"pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
				},
				wantSnippet: []string{`"node@22"`, `"pnpm"`, `setup = "pnpm install --frozen-lockfile"`, `[services.web]`, `run = "pnpm run dev"`, `run = "pnpm test"`},
			},
			{
				name: "python",
				files: map[string]string{
					"pyproject.toml": "[project]\nname = \"pyapp\"\n",
					"uv.lock":        "version = 1\n",
				},
				wantSnippet: []string{`"python@3.12"`, `setup = "uv sync"`, `run = "pytest"`},
			},
			{
				name: "go",
				files: map[string]string{
					"go.mod": "module example.com/demo\n\ngo 1.24\n",
				},
				wantSnippet: []string{`"go"`, `run = "go test ./..."`},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				for rel, content := range tc.files {
					if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				home := t.TempDir()
				mcpPath := filepath.Join(home, ".claude.json")
				if err := os.WriteFile(mcpPath, []byte(`{"mcpServers":{"existing":{"command":"/bin/true"}}}`), 0o600); err != nil {
					t.Fatal(err)
				}
				sockDir, err := os.MkdirTemp("/tmp", "forge-init-sock-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
				dockerSock := filepath.Join(sockDir, "docker.sock")
				createTestUnixSocket(t, dockerSock)

				binDir := t.TempDir()
				somewhereBin := filepath.Join(binDir, "somewhere")
				if err := os.WriteFile(somewhereBin, []byte("#!/bin/sh\n"), 0o700); err != nil {
					t.Fatal(err)
				}

				hooks := initPlatformHooks{
					goos:    func() string { return "linux" },
					homeDir: func() (string, error) { return home, nil },
					lookupEnv: func(k string) (string, bool) {
						if k == "DOCKER_HOST" {
							return "unix://" + dockerSock, true
						}
						return "", false
					},
					statPath: os.Stat,
					lookPath: func(string) (string, error) { return "", os.ErrNotExist },
					selfExe:  func() (string, error) { return filepath.Join(binDir, "forge"), nil },
				}

				res, err := executeInit(hooks, initRequest{Dir: dir, MCP: true})
				if err != nil {
					t.Fatalf("executeInit(%s): %v", tc.name, err)
				}
				if res.LineCount > 20 {
					t.Fatalf("%s: generated somewhere.toml has %d lines, want <= 20", tc.name, res.LineCount)
				}
				raw, err := os.ReadFile(res.ManifestPath)
				if err != nil {
					t.Fatal(err)
				}
				text := string(raw)
				for _, want := range tc.wantSnippet {
					if !strings.Contains(text, want) {
						t.Fatalf("%s: somewhere.toml missing %q:\n%s", tc.name, want, text)
					}
				}
				if _, err := config.ParseProjectManifest(res.ManifestPath, text); err != nil {
					t.Fatalf("%s: generated somewhere.toml failed validation: %v\n%s", tc.name, err, text)
				}
				if res.Runtime.Kind != "docker" || !res.Runtime.Available {
					t.Fatalf("%s: expected available linux docker runtime, got %+v", tc.name, res.Runtime)
				}
				if strings.Contains(strings.ToLower(res.Runtime.Detail), "sudo") {
					t.Fatalf("%s: runtime detail must never prompt for sudo: %q", tc.name, res.Runtime.Detail)
				}
				if !res.MCPRegistered || !filepath.IsAbs(res.MCPBinary) {
					t.Fatalf("%s: expected absolute MCP binary registration, got %+v", tc.name, res)
				}
				mcpBytes, err := os.ReadFile(mcpPath)
				if err != nil {
					t.Fatal(err)
				}
				var mcpDoc map[string]any
				if err := json.Unmarshal(mcpBytes, &mcpDoc); err != nil {
					t.Fatal(err)
				}
				servers, _ := mcpDoc["mcpServers"].(map[string]any)
				if _, ok := servers["existing"]; !ok {
					t.Fatalf("existing MCP server entry was clobbered: %s", mcpBytes)
				}
				swEntry, _ := servers["somewhere"].(map[string]any)
				if swEntry["command"] != somewhereBin {
					t.Fatalf("mcp command = %v, want %q", swEntry["command"], somewhereBin)
				}
				args, _ := swEntry["args"].([]any)
				if len(args) != 4 || args[0] != "mcp" || args[1] != "serve" || args[2] != "--profile" || args[3] != "coding" {
					t.Fatalf("unexpected mcp args: %#v", args)
				}

				if _, err := executeInit(hooks, initRequest{Dir: dir}); err == nil || !strings.Contains(err.Error(), "SW_INIT_EXISTS") {
					t.Fatalf("expected SW_INIT_EXISTS without --force, got %v", err)
				}
				if _, err := executeInit(hooks, initRequest{Dir: dir, Force: true}); err != nil {
					t.Fatalf("expected --force overwrite to succeed: %v", err)
				}
			})
		}
	})

	t.Run("rejects regular file masquerading as Docker socket and refuses $HOME, /, and /tmp", func(t *testing.T) {
		home := t.TempDir()
		fakeSock := filepath.Join(home, "docker.sock")
		if err := os.WriteFile(fakeSock, []byte("not a socket"), 0o600); err != nil {
			t.Fatal(err)
		}
		hooks := initPlatformHooks{
			goos:    func() string { return "linux" },
			homeDir: func() (string, error) { return home, nil },
			lookupEnv: func(k string) (string, bool) {
				if k == "DOCKER_HOST" {
					return "unix://" + fakeSock, true
				}
				return "", false
			},
			statPath: func(p string) (os.FileInfo, error) {
				if p == "/var/run/docker.sock" {
					return nil, os.ErrNotExist
				}
				return os.Stat(p)
			},
			lookPath: func(string) (string, error) { return "", os.ErrNotExist },
			selfExe:  func() (string, error) { return "/usr/local/bin/forge", nil },
		}
		rt := detectZeroPrivRuntime(hooks, home, "auto")
		if rt.Available {
			t.Fatalf("regular file at docker.sock must NOT be accepted as a valid socket: %+v", rt)
		}

		// Explicit DOCKER_HOST must NEVER fall back to another live socket in home or XDG_RUNTIME_DIR!
		liveDir, err := os.MkdirTemp("/tmp", "forge-dh-live-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(liveDir) })
		createTestUnixSocket(t, filepath.Join(liveDir, "docker.sock"))

		hooksBadDH := hooks
		hooksBadDH.lookupEnv = func(k string) (string, bool) {
			switch k {
			case "DOCKER_HOST":
				return "unix:///nonexistent/missing.sock", true
			case "XDG_RUNTIME_DIR":
				return liveDir, true
			}
			return "", false
		}
		rtBadDH := detectZeroPrivRuntime(hooksBadDH, home, "auto")
		if rtBadDH.Available || !strings.Contains(rtBadDH.Detail, "DOCKER_HOST") {
			t.Fatalf("explicit broken DOCKER_HOST must fail closed without falling back: %+v", rtBadDH)
		}

		// Non-unix DOCKER_HOST fails closed naming DOCKER_HOST.
		hooksTCP := hooksBadDH
		hooksTCP.lookupEnv = func(k string) (string, bool) {
			if k == "DOCKER_HOST" {
				return "tcp://127.0.0.1:2375", true
			}
			return "", false
		}
		rtTCP := detectZeroPrivRuntime(hooksTCP, home, "auto")
		if rtTCP.Available || !strings.Contains(rtTCP.Detail, "DOCKER_HOST") {
			t.Fatalf("non-unix DOCKER_HOST must fail closed: %+v", rtTCP)
		}

		// Bare root unix:/// DOCKER_HOST fails closed as unsupported (matching Rust).
		hooksRootUnix := hooksBadDH
		hooksRootUnix.lookupEnv = func(k string) (string, bool) {
			if k == "DOCKER_HOST" {
				return "unix:///", true
			}
			return "", false
		}
		rtRootUnix := detectZeroPrivRuntime(hooksRootUnix, home, "auto")
		if rtRootUnix.Available || !strings.Contains(rtRootUnix.Detail, "not a supported local unix:/// socket") {
			t.Fatalf("unix:/// DOCKER_HOST must report unsupported socket: %+v", rtRootUnix)
		}

		// Dead/unconnectable socket (live connect probe fails) must report unavailable!
		hooksDeadDial := hooks
		hooksDeadDial.lookupEnv = func(k string) (string, bool) {
			if k == "DOCKER_HOST" {
				return "unix://" + filepath.Join(liveDir, "docker.sock"), true
			}
			return "", false
		}
		hooksDeadDial.dialUnix = func(string) error { return os.ErrDeadlineExceeded }
		rtDead := detectZeroPrivRuntime(hooksDeadDial, home, "auto")
		if rtDead.Available {
			t.Fatalf("unconnectable socket must report Available=false: %+v", rtDead)
		}

		for _, forbidden := range []string{home, "/", os.TempDir()} {
			if _, err := executeInit(hooks, initRequest{Dir: forbidden}); err == nil || !strings.Contains(err.Error(), "SW_INIT_FORBIDDEN_DIR") {
				t.Fatalf("expected SW_INIT_FORBIDDEN_DIR for %q, got %v", forbidden, err)
			}
		}
	})

	t.Run("macOS picks Apple containerization first, falling back to zero-root Docker sockets", func(t *testing.T) {
		sockBase, err := os.MkdirTemp("/tmp", "forge-mac-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockBase) })
		hooksApple := initPlatformHooks{
			goos:      func() string { return "darwin" },
			homeDir:   func() (string, error) { return sockBase, nil },
			lookupEnv: func(string) (string, bool) { return "", false },
			statPath:  os.Stat,
			lookPath: func(bin string) (string, error) {
				if bin == "container" {
					return "/usr/local/bin/container", nil
				}
				return "", os.ErrNotExist
			},
			selfExe: func() (string, error) { return "/opt/homebrew/bin/forge", nil },
		}
		rt := detectZeroPrivRuntime(hooksApple, sockBase, "auto")
		if rt.Kind != "apple" || !rt.Available {
			t.Fatalf("expected available apple runtime on macOS, got %+v", rt)
		}

		colimaSock := filepath.Join(sockBase, ".colima", "default", "docker.sock")
		createTestUnixSocket(t, colimaSock)
		hooksColima := hooksApple
		hooksColima.lookPath = func(string) (string, error) { return "", os.ErrNotExist }
		rtDocker := detectZeroPrivRuntime(hooksColima, sockBase, "auto")
		if rtDocker.Kind != "docker" || !rtDocker.Available || rtDocker.Socket != colimaSock {
			t.Fatalf("expected colima docker fallback on macOS, got %+v", rtDocker)
		}
	})

	t.Run("detects a Rancher Desktop Moby socket when the usual Docker sockets are absent", func(t *testing.T) {
		socketHome, err := os.MkdirTemp("/tmp", "sw-init-rd-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(socketHome) })
		rancherSocket := filepath.Join(socketHome, ".rd", "docker.sock")
		createTestUnixSocket(t, rancherSocket)
		for _, platform := range []string{"darwin", "linux"} {
			t.Run(platform, func(t *testing.T) {
				hooks := initPlatformHooks{
					goos:      func() string { return platform },
					lookupEnv: func(string) (string, bool) { return "", false },
					lstatPath: func(path string) (os.FileInfo, error) {
						if path == "/var/run/docker.sock" {
							return nil, os.ErrNotExist
						}
						return os.Lstat(path)
					},
				}
				runtime := detectZeroPrivRuntime(hooks, socketHome, "docker")
				if !runtime.Available || runtime.Kind != "docker" || runtime.Socket != rancherSocket {
					t.Fatalf("expected the Rancher Desktop Moby socket, got %+v", runtime)
				}
			})
		}
	})

	t.Run("CLI init command writes JSON output", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		mcpOut := filepath.Join(t.TempDir(), "mcp.json")
		var stdout, stderr bytes.Buffer
		cmd := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stderr})
		cmd.SetArgs([]string{"init", "--dir", dir, "--mcp-config", mcpOut, "-o", "json"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("init command failed: %v\nstderr=%s", err, stderr.String())
		}
		var res initResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("invalid init JSON: %v\n%s", err, stdout.String())
		}
		if !res.MCPRegistered || res.MCPConfigPath != mcpOut || !filepath.IsAbs(res.MCPBinary) {
			t.Fatalf("unexpected init result: %+v", res)
		}
	})

	t.Run("Docker fallback socket order matches Rust on Linux and Darwin", func(t *testing.T) {
		home := "/home/alice"
		hooks := initPlatformHooks{
			lookupEnv: func(k string) (string, bool) {
				if k == "XDG_RUNTIME_DIR" {
					return "/run/user/1000", true
				}
				return "", false
			},
		}
		wantLinux := []string{
			"/run/user/1000/docker.sock",
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".orbstack", "run", "docker.sock"),
			filepath.Join(home, ".colima", "default", "docker.sock"),
			"/var/run/docker.sock",
			filepath.Join(home, ".rd", "docker.sock"),
		}
		gotLinux := dockerFallbackSocketsForLinux(hooks, home)
		if strings.Join(gotLinux, ",") != strings.Join(wantLinux, ",") {
			t.Fatalf("linux sockets = %v, want %v", gotLinux, wantLinux)
		}
		wantDarwin := []string{
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".orbstack", "run", "docker.sock"),
			filepath.Join(home, ".colima", "default", "docker.sock"),
			"/var/run/docker.sock",
			filepath.Join(home, ".rd", "docker.sock"),
		}
		gotDarwin := dockerFallbackSocketsForDarwin(home)
		if strings.Join(gotDarwin, ",") != strings.Join(wantDarwin, ",") {
			t.Fatalf("darwin sockets = %v, want %v", gotDarwin, wantDarwin)
		}
	})
}
