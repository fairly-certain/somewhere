package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type initPlatformHooks struct {
	goos      func() string
	homeDir   func() (string, error)
	lookupEnv func(string) (string, bool)
	statPath  func(string) (os.FileInfo, error)
	lstatPath func(string) (os.FileInfo, error)
	dialUnix  func(string) error
	lookPath  func(string) (string, error)
	selfExe   func() (string, error)
}

func dialUnixSocket(sockPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	dialer := &net.Dialer{Timeout: 200 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return err
	}
	return conn.Close()
}

var defaultInitHooks = initPlatformHooks{
	goos:      func() string { return runtime.GOOS },
	homeDir:   os.UserHomeDir,
	lookupEnv: os.LookupEnv,
	statPath:  os.Stat,
	lstatPath: os.Lstat,
	dialUnix:  dialUnixSocket,
	lookPath:  exec.LookPath,
	selfExe:   os.Executable,
}

type detectedRuntime struct {
	Kind      string `json:"kind" yaml:"kind"`
	Socket    string `json:"socket,omitempty" yaml:"socket,omitempty"`
	Available bool   `json:"available" yaml:"available"`
	Detail    string `json:"detail" yaml:"detail"`
}

type detectedStack struct {
	Toolchains []string `json:"toolchains,omitempty" yaml:"toolchains,omitempty"`
	Setup      string   `json:"setup,omitempty" yaml:"setup,omitempty"`
	WebRun     string   `json:"web_run,omitempty" yaml:"web_run,omitempty"`
	WebPort    int      `json:"web_port,omitempty" yaml:"web_port,omitempty"`
	TestRun    string   `json:"test_run,omitempty" yaml:"test_run,omitempty"`
}

type initResult struct {
	ManifestPath       string          `json:"manifest_path" yaml:"manifest_path"`
	LineCount          int             `json:"line_count" yaml:"line_count"`
	Stack              detectedStack   `json:"stack" yaml:"stack"`
	Runtime            detectedRuntime `json:"runtime" yaml:"runtime"`
	DaemonInstalled    bool            `json:"daemon_installed" yaml:"daemon_installed"`
	DaemonRunning      bool            `json:"daemon_running" yaml:"daemon_running"`
	ProviderConfigured bool            `json:"provider_configured" yaml:"provider_configured"`
	MCPRegistered      bool            `json:"mcp_registered" yaml:"mcp_registered"`
	MCPConfigPath      string          `json:"mcp_config_path,omitempty" yaml:"mcp_config_path,omitempty"`
	MCPBinary          string          `json:"mcp_binary,omitempty" yaml:"mcp_binary,omitempty"`
}

func newInitCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		dir         string
		force       bool
		registerMCP bool
		mcpFlag     bool
		mcpConfig   string
		runtimePref string
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Detect repo stack, write somewhere.toml, pick a zero-privilege local runtime, and register coding MCP",
		Long: "Inspects the repository for Cargo.toml, package.json, pyproject.toml, and go.mod, writes a concise " +
			"(<= 20-line) somewhere.toml, auto-detects a zero-privilege local runtime (Docker on Linux; Apple " +
			"containerization or Docker on macOS — never prompting for sudo or Firecracker subnets), and registers " +
			"the coding MCP server using the absolute binary path.",
		Args: cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			probeClient := daemon.clientForCmd(cmd)
			res, err := executeInit(defaultInitHooks, initRequest{
				Dir:          dir,
				Force:        force,
				MCP:          mcpFlag,
				MCPExplicit:  cmd.Flags().Changed("mcp"),
				RegisterMCP:  registerMCP,
				MCPConfig:    mcpConfig,
				RuntimePref:  runtimePref,
				DaemonSocket: daemon.socket,
				DaemonClient: &probeClient,
			})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if options.format == output.Quiet {
				return nil
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			renderInitResult(cmd.OutOrStdout(), cmpOr(cmd.Root().Name(), "sw"), res)
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", ".", "Project directory to initialize")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite an existing somewhere.toml")
	cmd.Flags().BoolVar(&mcpFlag, "mcp", true, "Register coding MCP server when an agent config directory is present")
	cmd.Flags().BoolVar(&registerMCP, "register-mcp", false, "Always write MCP configuration (defaults to .mcp.json if no agent config directory exists)")
	cmd.Flags().StringVar(&mcpConfig, "mcp-config", "", "Explicit JSON file path for coding MCP server registration")
	cmd.Flags().StringVar(&runtimePref, "runtime", "auto", "Preferred zero-privilege local runtime: auto, docker, or apple")
	return cmd
}

func renderInitResult(out interface{ Write([]byte) (int, error) }, cliName string, res initResult) {
	_, _ = fmt.Fprintf(out, "Wrote %s (%d lines)\n", res.ManifestPath, res.LineCount)
	_, _ = fmt.Fprintf(out, "Runtime: %s (%s)\n", res.Runtime.Kind, res.Runtime.Detail)
	if res.MCPRegistered {
		_, _ = fmt.Fprintf(out, "MCP: registered %s mcp serve --profile coding in %s\n", res.MCPBinary, res.MCPConfigPath)
	}
	switch {
	case !res.Runtime.Available && !res.DaemonInstalled:
		_, _ = fmt.Fprintf(out, "Daemon: not installed (swd socket not found)\n")
		_, _ = fmt.Fprintf(out, "Next: start a local runtime, run `%s daemon install` and `%s doctor`, then `%s up`\n", cliName, cliName, cliName)
	case !res.Runtime.Available:
		_, _ = fmt.Fprintf(out, "Next: start a local runtime and run `%s doctor`, then `%s up`\n", cliName, cliName)
	case !res.DaemonInstalled:
		_, _ = fmt.Fprintf(out, "Daemon: not installed (swd socket not found)\n")
		_, _ = fmt.Fprintf(out, "Next: %s daemon install && %s doctor && %s up\n", cliName, cliName, cliName)
	case !res.DaemonRunning:
		_, _ = fmt.Fprintf(out, "Daemon: installed, not answering\n")
		_, _ = fmt.Fprintf(out, "Next: %s daemon status | %s daemon install && %s up\n", cliName, cliName, cliName)
	case !res.ProviderConfigured:
		_, _ = fmt.Fprintf(out, "Provider: %s is not configured in swd yet\n", res.Runtime.Kind)
		_, _ = fmt.Fprintf(out, "Next: %s provider add %s (or %s daemon install && %s doctor), then %s up\n", cliName, res.Runtime.Kind, cliName, cliName, cliName)
	default:
		_, _ = fmt.Fprintf(out, "Next: %s up --plan | %s up | %s doctor\n", cliName, cliName, cliName)
	}
}

type initRequest struct {
	Dir          string
	Force        bool
	MCP          bool
	MCPExplicit  bool
	RegisterMCP  bool
	MCPConfig    string
	RuntimePref  string
	DaemonSocket string
	DaemonClient *daemonClient
}

func probeInitDaemonReadiness(hooks initPlatformHooks, req initRequest, runtimeKind string) (installed, running, providerReady bool) {
	sock := strings.TrimSpace(req.DaemonSocket)
	if sock == "" && req.DaemonClient != nil {
		sock = strings.TrimSpace(req.DaemonClient.socket)
	}
	if sock == "" {
		sock = contract.DefaultSocket()
	}
	statFn := hooks.statPath
	if statFn == nil {
		statFn = os.Stat
	}
	if _, err := statFn(sock); err != nil {
		return false, false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var client daemonClient
	if req.DaemonClient != nil {
		client = *req.DaemonClient
	} else {
		client = (daemonPaths{socket: sock}).clientForCmd(nil)
	}
	client.retry = 0
	client.requestTimeout = 500 * time.Millisecond
	rows, err := readProviderRows(ctx, daemonAccess{client: client})
	if err != nil {
		if cliErrorCode(err) == "SW_DAEMON_NOT_INSTALLED" {
			return false, false, false
		}
		return true, false, false
	}
	for _, row := range rows {
		if row.Health != contract.ProviderRowHealthOk {
			continue
		}
		if runtimeKind == "" || row.Kind == runtimeKind || row.Instance == runtimeKind || isLocalComputeProvider(row.Kind) {
			return true, true, true
		}
	}
	return true, true, false
}

func executeInit(hooks initPlatformHooks, req initRequest) (initResult, error) {
	targetDir := strings.TrimSpace(req.Dir)
	if targetDir == "" {
		targetDir = "."
	}
	absDir, err := filepath.Abs(targetDir)
	if err != nil {
		return initResult{}, clierror.New("SW_INIT_DIR_INVALID", "cannot resolve target directory").WithCause(err)
	}
	home, _ := hooks.homeDir()
	if isForbiddenInitDir(absDir, home) {
		return initResult{}, clierror.New(
			"SW_INIT_FORBIDDEN_DIR",
			fmt.Sprintf("refusing to initialize somewhere.toml in %s; run inside a project repository directory", absDir),
		).WithHint("Change into a project directory (`cd <repo>`) and run `init` there.")
	}
	manifestPath := filepath.Join(absDir, "somewhere.toml")
	if !req.Force {
		if _, statErr := os.Stat(manifestPath); statErr == nil {
			return initResult{}, clierror.New("SW_INIT_EXISTS", fmt.Sprintf("%s already exists; pass --force to overwrite", manifestPath))
		}
	}

	stack := detectRepoStack(absDir)
	content := renderSomewhereTOML(stack)
	if _, err := config.ParseProjectManifest(manifestPath, content); err != nil {
		return initResult{}, err
	}
	if err := atomicfile.Write(manifestPath, []byte(content), 0o644, 0o755); err != nil {
		return initResult{}, clierror.New("SW_INIT_WRITE_FAILED", "cannot write somewhere.toml").WithCause(err)
	}

	rt := detectZeroPrivRuntime(hooks, home, strings.ToLower(strings.TrimSpace(req.RuntimePref)))
	daemonInstalled, daemonRunning, providerConfigured := probeInitDaemonReadiness(hooks, req, rt.Kind)

	res := initResult{
		ManifestPath:       manifestPath,
		LineCount:          strings.Count(strings.TrimRight(content, "\n"), "\n") + 1,
		Stack:              stack,
		Runtime:            rt,
		DaemonInstalled:    daemonInstalled,
		DaemonRunning:      daemonRunning,
		ProviderConfigured: providerConfigured,
	}

	wantMCP := req.RegisterMCP || req.MCPConfig != "" || (req.MCP && (req.MCPExplicit || hasAgentConfigDir(hooks, home)))
	if wantMCP {
		cfgPath := resolveMCPConfigPath(hooks, absDir, home, req.MCPConfig, req.RegisterMCP || req.MCPExplicit)
		if cfgPath != "" {
			binPath := resolveAbsoluteSomewhereBinary(hooks)
			if err := registerCodingMCPConfig(cfgPath, binPath); err != nil {
				return initResult{}, err
			}
			res.MCPRegistered = true
			res.MCPConfigPath = cfgPath
			res.MCPBinary = binPath
		}
	}
	return res, nil
}

func detectRepoStack(dir string) detectedStack {
	var stack detectedStack
	if fileExists(filepath.Join(dir, "Cargo.toml")) {
		stack.Toolchains = append(stack.Toolchains, "rust")
		if stack.TestRun == "" {
			stack.TestRun = "cargo test"
		}
	}
	if fileExists(filepath.Join(dir, "go.mod")) {
		stack.Toolchains = append(stack.Toolchains, "go")
		if stack.TestRun == "" {
			stack.TestRun = "go test ./..."
		}
	}
	if fileExists(filepath.Join(dir, "package.json")) {
		pm := detectNodePackageManager(dir)
		stack.Toolchains = append(stack.Toolchains, "node@22")
		if pm != "npm" {
			stack.Toolchains = append(stack.Toolchains, pm)
		}
		if stack.Setup == "" {
			switch pm {
			case "pnpm":
				stack.Setup = "pnpm install --frozen-lockfile"
			case "yarn":
				stack.Setup = "yarn install --frozen-lockfile"
			case "bun":
				stack.Setup = "bun install --frozen-lockfile"
			default:
				if fileExists(filepath.Join(dir, "package-lock.json")) {
					stack.Setup = "npm ci"
				} else {
					stack.Setup = "npm install"
				}
			}
		}
		scripts := readPackageJSONScripts(filepath.Join(dir, "package.json"))
		if _, ok := scripts["dev"]; ok && stack.WebRun == "" {
			stack.WebRun = pm + " run dev"
			stack.WebPort = 5173
		} else if _, ok := scripts["start"]; ok && stack.WebRun == "" {
			stack.WebRun = pm + " run start"
			stack.WebPort = 3000
		}
		if _, ok := scripts["test"]; ok && stack.TestRun == "" {
			stack.TestRun = pm + " test"
		}
	}
	if fileExists(filepath.Join(dir, "pyproject.toml")) {
		stack.Toolchains = append(stack.Toolchains, "python@3.12")
		if stack.Setup == "" {
			if fileExists(filepath.Join(dir, "uv.lock")) {
				stack.Setup = "uv sync"
			} else {
				stack.Setup = "pip install -e ."
			}
		}
		if stack.TestRun == "" {
			stack.TestRun = "pytest"
		}
	}
	return stack
}

func detectNodePackageManager(dir string) string {
	switch {
	case fileExists(filepath.Join(dir, "pnpm-lock.yaml")):
		return "pnpm"
	case fileExists(filepath.Join(dir, "yarn.lock")):
		return "yarn"
	case fileExists(filepath.Join(dir, "bun.lock")), fileExists(filepath.Join(dir, "bun.lockb")):
		return "bun"
	default:
		return "npm"
	}
}

func readPackageJSONScripts(path string) map[string]string {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil
	}
	var parsed struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}
	return parsed.Scripts
}

func renderSomewhereTOML(stack detectedStack) string {
	var b strings.Builder
	b.WriteString("[workspace]\n")
	if len(stack.Toolchains) > 0 {
		quoted := make([]string, len(stack.Toolchains))
		for i, tc := range stack.Toolchains {
			quoted[i] = fmt.Sprintf("%q", tc)
		}
		_, _ = fmt.Fprintf(&b, "toolchains = [%s]\n", strings.Join(quoted, ", "))
	}
	if stack.Setup != "" {
		_, _ = fmt.Fprintf(&b, "setup = %q\n", stack.Setup)
	}
	if stack.WebRun != "" {
		b.WriteString("\n[services.web]\n")
		_, _ = fmt.Fprintf(&b, "run = %q\n", stack.WebRun)
		if stack.WebPort > 0 {
			_, _ = fmt.Fprintf(&b, "port = %d\n", stack.WebPort)
		}
	}
	if stack.TestRun != "" {
		b.WriteString("\n[workloads.test]\n")
		_, _ = fmt.Fprintf(&b, "run = %q\n", stack.TestRun)
		b.WriteString("where = \"auto\"\n")
	}
	return b.String()
}

func detectZeroPrivRuntime(hooks initPlatformHooks, home, pref string) detectedRuntime {
	goos := hooks.goos()
	if goos == "darwin" {
		if pref != "docker" {
			if p, err := hooks.lookPath("container"); err == nil && p != "" {
				return detectedRuntime{
					Kind:      "apple",
					Socket:    p,
					Available: true,
					Detail:    "Apple containerization (zero root)",
				}
			}
		}
		if rt, handled := detectExplicitDockerHost(hooks); handled {
			return rt
		}
		for _, sock := range dockerFallbackSocketsForDarwin(home) {
			if probeDockerSocket(hooks, sock) {
				return detectedRuntime{
					Kind:      "docker",
					Socket:    sock,
					Available: true,
					Detail:    "Docker socket " + sock + " (zero root)",
				}
			}
		}
		return detectedRuntime{
			Kind:      "apple",
			Available: false,
			Detail:    "install Apple containerization or Docker Desktop/Colima/OrbStack/Rancher Desktop in Moby mode (zero root)",
		}
	}

	// Linux (and other Unix): always pick zero-privilege Docker; never prompt for sudo/Firecracker.
	if rt, handled := detectExplicitDockerHost(hooks); handled {
		return rt
	}
	for _, sock := range dockerFallbackSocketsForLinux(hooks, home) {
		if probeDockerSocket(hooks, sock) {
			return detectedRuntime{
				Kind:      "docker",
				Socket:    sock,
				Available: true,
				Detail:    "Docker socket " + sock + " (zero root)",
			}
		}
	}
	return detectedRuntime{
		Kind:      "docker",
		Available: false,
		Detail:    "Docker socket not found; start rootless Docker, Docker Engine, or Rancher Desktop in Moby mode (for Firecracker, opt in via `admin host setup --backend firecracker`)",
	}
}

// detectExplicitDockerHost enforces fail-closed DOCKER_HOST handling: when
// DOCKER_HOST is set and non-empty, fallback sockets are NEVER consulted.
func detectExplicitDockerHost(hooks initPlatformHooks) (detectedRuntime, bool) {
	raw, ok := hooks.lookupEnv("DOCKER_HOST")
	trimmed := strings.TrimSpace(raw)
	if !ok || trimmed == "" {
		return detectedRuntime{}, false
	}
	sock, hasUnix := strings.CutPrefix(trimmed, "unix://")
	if !hasUnix || !strings.HasPrefix(sock, "/") || len(sock) < 2 {
		return detectedRuntime{
			Kind:      "docker",
			Available: false,
			Detail:    fmt.Sprintf("DOCKER_HOST=%q is not a supported local unix:/// socket", trimmed),
		}, true
	}
	if probeDockerSocket(hooks, sock) {
		return detectedRuntime{
			Kind:      "docker",
			Socket:    sock,
			Available: true,
			Detail:    "Docker socket " + sock + " (zero root)",
		}, true
	}
	return detectedRuntime{
		Kind:      "docker",
		Socket:    sock,
		Available: false,
		Detail:    fmt.Sprintf("DOCKER_HOST socket %s is unavailable or not connectable", sock),
	}, true
}

func probeDockerSocket(hooks initPlatformHooks, sock string) bool {
	lstatFn := hooks.lstatPath
	if lstatFn == nil {
		lstatFn = os.Lstat
	}
	statFn := hooks.statPath
	if statFn == nil {
		statFn = os.Stat
	}
	dialFn := hooks.dialUnix
	if dialFn == nil {
		dialFn = dialUnixSocket
	}

	linfo, err := lstatFn(sock)
	if err != nil {
		return false
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		if !isOwnedByCurrentOrRoot(linfo) {
			return false
		}
		targetInfo, statErr := statFn(sock)
		if statErr != nil || !isValidDockerSocket(targetInfo) {
			return false
		}
	} else if !isValidDockerSocket(linfo) {
		return false
	}
	return dialFn(sock) == nil
}

func isForbiddenInitDir(absDir, home string) bool {
	if config.IsForbiddenProjectRoot(absDir) {
		return true
	}
	if strings.TrimSpace(home) != "" && canonicalProjectRoot(absDir) == canonicalProjectRoot(home) {
		return true
	}
	return false
}

func dockerFallbackSocketsForLinux(hooks initPlatformHooks, home string) []string {
	var out []string
	if xdg, ok := hooks.lookupEnv("XDG_RUNTIME_DIR"); ok && strings.TrimSpace(xdg) != "" {
		out = append(out, filepath.Join(strings.TrimSpace(xdg), "docker.sock"))
	}
	if home != "" {
		out = append(out,
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".orbstack", "run", "docker.sock"),
			filepath.Join(home, ".colima", "default", "docker.sock"),
		)
	}
	out = append(out, "/var/run/docker.sock")
	if home != "" {
		out = append(out, filepath.Join(home, ".rd", "docker.sock"))
	}
	return out
}

func dockerFallbackSocketsForDarwin(home string) []string {
	var out []string
	if home != "" {
		out = append(out,
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".orbstack", "run", "docker.sock"),
			filepath.Join(home, ".colima", "default", "docker.sock"),
		)
	}
	out = append(out, "/var/run/docker.sock")
	if home != "" {
		out = append(out, filepath.Join(home, ".rd", "docker.sock"))
	}
	return out
}

func hasAgentConfigDir(hooks initPlatformHooks, home string) bool {
	if home == "" {
		return false
	}
	for _, rel := range []string{".claude", ".cursor", ".claude.json"} {
		if _, err := hooks.statPath(filepath.Join(home, rel)); err == nil {
			return true
		}
	}
	return false
}

func resolveMCPConfigPath(hooks initPlatformHooks, projectDir, home, explicit string, forceDefault bool) string {
	if strings.TrimSpace(explicit) != "" {
		abs, err := filepath.Abs(explicit)
		if err == nil {
			return abs
		}
		return explicit
	}
	if home != "" {
		claudeJSON := filepath.Join(home, ".claude.json")
		if _, err := hooks.statPath(claudeJSON); err == nil {
			return claudeJSON
		}
		claudeDir := filepath.Join(home, ".claude")
		if info, err := hooks.statPath(claudeDir); err == nil && info.IsDir() {
			return filepath.Join(claudeDir, "mcp.json")
		}
		cursorDir := filepath.Join(home, ".cursor")
		if info, err := hooks.statPath(cursorDir); err == nil && info.IsDir() {
			return filepath.Join(cursorDir, "mcp.json")
		}
	}
	if forceDefault {
		return filepath.Join(projectDir, ".mcp.json")
	}
	return ""
}

func resolveAbsoluteSomewhereBinary(hooks initPlatformHooks) string {
	// Prefer the stable PATH symlink (e.g. ~/.local/bin/somewhere) over the resolved
	// os.Executable() release directory so `sw update` never leaves stale paths in
	// ~/.claude.json or .mcp.json.
	if p, err := hooks.lookPath("somewhere"); err == nil && strings.TrimSpace(p) != "" {
		if abs, absErr := filepath.Abs(p); absErr == nil {
			return abs
		}
		return p
	}
	if self, err := hooks.selfExe(); err == nil && strings.TrimSpace(self) != "" {
		sibling := filepath.Join(filepath.Dir(self), "somewhere")
		if _, statErr := hooks.statPath(sibling); statErr == nil {
			if abs, absErr := filepath.Abs(sibling); absErr == nil {
				return abs
			}
			return sibling
		}
		if abs, absErr := filepath.Abs(self); absErr == nil {
			return abs
		}
		return self
	}
	return "/usr/local/bin/somewhere"
}

func registerCodingMCPConfig(configPath, binaryPath string) error {
	clean := filepath.Clean(configPath)
	doc := map[string]any{}
	if existing, err := os.ReadFile(clean); err == nil && len(strings.TrimSpace(string(existing))) > 0 {
		if err := json.Unmarshal(existing, &doc); err != nil {
			return clierror.New("SW_INIT_MCP_INVALID", fmt.Sprintf("cannot parse existing MCP config %s", clean)).WithCause(err)
		}
	}
	servers, _ := doc["mcpServers"].(map[string]any)
	if servers == nil {
		servers = map[string]any{}
	}
	servers["somewhere"] = map[string]any{
		"command": binaryPath,
		"args":    []string{"mcp", "serve", "--profile", "coding"},
	}
	doc["mcpServers"] = servers
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return clierror.New("SW_INIT_MCP_FAILED", "cannot encode MCP config").WithCause(err)
	}
	if err := atomicfile.Write(clean, append(encoded, '\n'), 0o600, 0o700); err != nil {
		return clierror.New("SW_INIT_MCP_FAILED", fmt.Sprintf("cannot write MCP config %s", clean)).WithCause(err)
	}
	return nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path) // #nosec G703 -- the CLI runs as the user and stats paths it is given.
	return err == nil && info.Mode().IsRegular()
}
