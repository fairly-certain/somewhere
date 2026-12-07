package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

type agentMCPTarget struct {
	Client string
	Path   string
	Format string // "claude_json", "pi_json", "opencode_json", "codex_toml"
}

func discoverGlobalAgentMCPTargets(home string, explicit map[string]bool) []agentMCPTarget {
	want := func(client string) bool {
		return explicit == nil || explicit[client]
	}
	exists := func(p string) bool {
		_, err := os.Lstat(p) // #nosec G703 -- probes a client config path under the user's own home.
		return err == nil
	}
	isDir := func(p string) bool {
		info, err := os.Stat(p) // #nosec G703 -- probes a client config path under the user's own home.
		return err == nil && info.IsDir()
	}

	var targets []agentMCPTarget

	// 1. Claude Code: ~/.claude.json, $CLAUDE_CONFIG_DIR/.claude.json, and ~/.claude-*/.claude.json
	if want("claude") {
		var claudePaths []string
		primary := filepath.Join(home, ".claude.json")
		if explicit != nil || exists(primary) || isDir(filepath.Join(home, ".claude")) {
			claudePaths = append(claudePaths, primary)
		}
		if custom := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); custom != "" {
			if abs, err := filepath.Abs(custom); err == nil && pathWithinHome(home, abs) {
				p := filepath.Join(abs, ".claude.json")
				if explicit != nil || exists(p) || isDir(abs) {
					claudePaths = appendUniquePath(claudePaths, p)
				}
			}
		}
		if entries, err := os.ReadDir(home); err == nil {
			for _, e := range entries {
				if e.IsDir() && strings.HasPrefix(e.Name(), ".claude-") {
					p := filepath.Join(home, e.Name(), ".claude.json")
					if exists(p) {
						claudePaths = appendUniquePath(claudePaths, p)
					}
				}
			}
		}
		for _, p := range claudePaths {
			targets = append(targets, agentMCPTarget{Client: "claude", Path: p, Format: "claude_json"})
		}
	}

	// 2. Codex: $CODEX_HOME/config.toml or ~/.codex/config.toml
	if want("codex") {
		codexDir := filepath.Join(home, ".codex")
		if env := strings.TrimSpace(os.Getenv("CODEX_HOME")); env != "" {
			if abs, err := filepath.Abs(env); err == nil && pathWithinHome(home, abs) {
				codexDir = abs
			}
		}
		codexPath := filepath.Join(codexDir, "config.toml")
		if explicit != nil || exists(codexPath) || isDir(codexDir) {
			targets = append(targets, agentMCPTarget{Client: "codex", Path: codexPath, Format: "codex_toml"})
		}
	}

	// 3. OpenCode: $XDG_CONFIG_HOME/opencode/opencode.json(.jsonc)
	if want("opencode") {
		xdg := filepath.Join(home, ".config")
		if env := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); env != "" {
			if abs, err := filepath.Abs(env); err == nil && pathWithinHome(home, abs) {
				xdg = abs
			}
		}
		ocDir := filepath.Join(xdg, "opencode")
		ocPath := filepath.Join(ocDir, "opencode.json")
		if exists(filepath.Join(ocDir, "opencode.jsonc")) {
			ocPath = filepath.Join(ocDir, "opencode.jsonc")
		}
		if explicit != nil || exists(ocPath) || isDir(ocDir) {
			targets = append(targets, agentMCPTarget{Client: "opencode", Path: ocPath, Format: "opencode_json"})
		}
	}

	// 4. Cursor: ~/.cursor/mcp.json
	if want("cursor") {
		cursorDir := filepath.Join(home, ".cursor")
		cursorPath := filepath.Join(cursorDir, "mcp.json")
		if explicit != nil || exists(cursorPath) || isDir(cursorDir) {
			targets = append(targets, agentMCPTarget{Client: "cursor", Path: cursorPath, Format: "claude_json"})
		}
	}

	// 5. pi: $PI_CODING_AGENT_DIR/mcp.json or ~/.pi/agent/mcp.json
	if want("pi") {
		piDir := filepath.Join(home, ".pi", "agent")
		if env := strings.TrimSpace(os.Getenv("PI_CODING_AGENT_DIR")); env != "" {
			if abs, err := filepath.Abs(env); err == nil && pathWithinHome(home, abs) {
				piDir = abs
			}
		}
		piPath := filepath.Join(piDir, "mcp.json")
		if explicit != nil || exists(piPath) || isDir(piDir) {
			targets = append(targets, agentMCPTarget{Client: "pi", Path: piPath, Format: "pi_json"})
		}
	}

	// 6. oh-my-pi: ~/.omp/agent/mcp.json
	if want("omp") {
		ompDir := filepath.Join(home, ".omp", "agent")
		ompPath := filepath.Join(ompDir, "mcp.json")
		if explicit != nil || exists(ompPath) || isDir(ompDir) {
			targets = append(targets, agentMCPTarget{Client: "omp", Path: ompPath, Format: "claude_json"})
		}
	}

	return targets
}

func pathWithinHome(home, candidate string) bool {
	rel, err := filepath.Rel(home, candidate)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

func appendUniquePath(paths []string, p string) []string {
	for _, existing := range paths {
		if existing == p {
			return paths
		}
	}
	return append(paths, p)
}

func applyGlobalAgentMCP(home, binary, profile string, explicit map[string]bool, dryRun, uninstall bool) ([]agentSetupMCPChange, error) {
	targets := discoverGlobalAgentMCPTargets(home, explicit)
	if len(targets) == 0 {
		return nil, nil
	}
	changes := make([]agentSetupMCPChange, 0, len(targets))
	type stagedWrite struct {
		path string
		data []byte
	}
	var writes []stagedWrite

	for _, target := range targets {
		var (
			next    []byte
			changed bool
			err     error
		)
		if target.Format == "codex_toml" {
			next, changed, err = updateCodexMCPConfig(target.Path, binary, profile, uninstall)
		} else {
			next, changed, err = updateJSONMCPConfig(target.Path, target.Format, binary, profile, uninstall)
		}
		if err != nil {
			return nil, err
		}
		action := "unchanged"
		if changed {
			switch {
			case dryRun && uninstall:
				action = "would-remove"
			case dryRun:
				action = "would-register"
			case uninstall:
				action = "removed"
			default:
				action = "registered"
			}
			if !dryRun {
				writes = append(writes, stagedWrite{path: target.Path, data: next})
			}
		}
		change := agentSetupMCPChange{Client: target.Client, Path: target.Path, Action: action}
		if !uninstall {
			change.Profile = profile
		}
		changes = append(changes, change)
	}

	// Commit all validated updates atomically only after every config parsed cleanly.
	for _, w := range writes {
		if err := atomicfile.Write(w.path, w.data, 0o600, 0o700); err != nil {
			return nil, clierror.New("SW_AGENT_SETUP_MCP_WRITE", fmt.Sprintf("cannot write %s", w.path)).WithCause(err)
		}
	}
	return changes, nil
}

func mcpServerArgs(profile string) []string {
	if profile == "" || profile == "all" {
		return []string{"mcp", "serve"}
	}
	return []string{"mcp", "serve", "--profile", profile}
}

func isLegacyForgeMCPEntry(entry any) bool {
	m, ok := entry.(map[string]any)
	if !ok {
		return false
	}
	// OpenCode format: {"type": "local", "command": [bin, "mcp", "serve", ...]}
	if cmdArr, ok := m["command"].([]any); ok && len(cmdArr) >= 3 {
		s1, _ := cmdArr[1].(string)
		s2, _ := cmdArr[2].(string)
		return s1 == "mcp" && s2 == "serve"
	}
	// Standard JSON format: {"command": bin, "args": ["mcp", "serve", ...]}
	if args, ok := m["args"].([]any); ok && len(args) >= 2 {
		s0, _ := args[0].(string)
		s1, _ := args[1].(string)
		return s0 == "mcp" && s1 == "serve"
	}
	return false
}

func updateJSONMCPConfig(path, format, binary, profile string, uninstall bool) ([]byte, bool, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- user home config path validated within home
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, clierror.New("SW_AGENT_SETUP_MCP_READ", fmt.Sprintf("cannot read %s", path)).WithCause(err)
	}
	if errors.Is(err, os.ErrNotExist) && uninstall {
		return nil, false, nil
	}

	doc := map[string]any{}
	if len(strings.TrimSpace(string(raw))) > 0 {
		cleaned := stripJSONCCommentsAndCommas(string(raw))
		if err := json.Unmarshal([]byte(cleaned), &doc); err != nil {
			return nil, false, clierror.New("SW_AGENT_SETUP_MCP_INVALID", fmt.Sprintf("cannot parse %s as JSON", path)).WithCause(err)
		}
	}

	rootKey := "mcpServers"
	if format == "opencode_json" {
		rootKey = "mcp"
	}
	serversAny, hasKey := doc[rootKey]
	var servers map[string]any
	if hasKey {
		var ok bool
		servers, ok = serversAny.(map[string]any)
		if !ok {
			return nil, false, clierror.New("SW_AGENT_SETUP_MCP_INVALID", fmt.Sprintf("%s: %s must be a JSON object", path, rootKey))
		}
	} else {
		if uninstall {
			return nil, false, nil
		}
		servers = map[string]any{}
		doc[rootKey] = servers
	}

	beforeBytes, _ := json.Marshal(doc)
	if uninstall {
		delete(servers, "somewhere")
		if legacy, ok := servers["forge"]; ok && isLegacyForgeMCPEntry(legacy) {
			delete(servers, "forge")
		}
	} else {
		args := mcpServerArgs(profile)
		switch format {
		case "opencode_json":
			cmd := append([]string{binary}, args...)
			servers["somewhere"] = map[string]any{
				"type":    "local",
				"command": cmd,
				"enabled": true,
			}
		case "pi_json":
			servers["somewhere"] = map[string]any{
				"command": binary,
				"args":    args,
			}
		default:
			servers["somewhere"] = map[string]any{
				"command": binary,
				"args":    args,
				"type":    "stdio",
			}
		}
		if legacy, ok := servers["forge"]; ok && isLegacyForgeMCPEntry(legacy) {
			delete(servers, "forge")
		}
	}
	afterBytes, _ := json.Marshal(doc)
	if string(beforeBytes) == string(afterBytes) && len(raw) > 0 {
		return raw, false, nil
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, false, clierror.New("SW_AGENT_SETUP_MCP_WRITE", "cannot encode MCP config").WithCause(err)
	}
	return append(encoded, '\n'), true, nil
}

// stripJSONCCommentsAndCommas strips // and /* */ comments plus trailing commas outside strings
// so OpenCode opencode.jsonc files parse cleanly with encoding/json.
func stripJSONCCommentsAndCommas(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	inString := false
	escaped := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && (src[i] != '*' || src[i+1] != '/') {
				i++
			}
			i++
			continue
		}
		b.WriteByte(c)
	}
	reTrailing := regexp.MustCompile(`,(\s*[}\]])`)
	return reTrailing.ReplaceAllString(b.String(), "$1")
}

var (
	tomlHeaderRE = regexp.MustCompile(`^\s*\[([^\[\]]+)\]\s*(?:#.*)?$`)
	tomlKeyRE    = regexp.MustCompile(`^\s*(command|args)\s*=`)
)

func updateCodexMCPConfig(path, binary, profile string, uninstall bool) ([]byte, bool, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- user home config path validated within home
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, clierror.New("SW_AGENT_SETUP_MCP_READ", fmt.Sprintf("cannot read %s", path)).WithCause(err)
	}
	if errors.Is(err, os.ErrNotExist) && uninstall {
		return nil, false, nil
	}

	source := string(raw)
	parsedBefore := map[string]any{}
	if strings.TrimSpace(source) != "" {
		if _, err := toml.Decode(source, &parsedBefore); err != nil {
			return nil, false, clierror.New("SW_AGENT_SETUP_MCP_INVALID", fmt.Sprintf("cannot parse Codex TOML %s", path)).WithCause(err)
		}
	}

	// Refuse ambiguous inline `[mcp_servers] somewhere = { ... }` layouts.
	if mcpServers, ok := parsedBefore["mcp_servers"].(map[string]any); ok {
		if _, hasSomewhere := mcpServers["somewhere"]; hasSomewhere && !hasCodexTableHeader(source, "somewhere") {
			return nil, false, clierror.New("SW_AGENT_SETUP_MCP_INVALID", fmt.Sprintf("%s defines mcp_servers.somewhere inline; convert it to a [mcp_servers.somewhere] table first", path))
		}
	}

	next := source
	if uninstall {
		next = removeCodexTable(next, "somewhere")
		if shouldDropLegacyCodexForge(parsedBefore) {
			next = removeCodexTable(next, "forge")
		}
	} else {
		args := mcpServerArgs(profile)
		next = upsertCodexTable(next, "somewhere", binary, args)
		if shouldDropLegacyCodexForge(parsedBefore) {
			next = removeCodexTable(next, "forge")
		}
	}

	if next == source && len(raw) > 0 {
		return raw, false, nil
	}
	parsedAfter := map[string]any{}
	if strings.TrimSpace(next) != "" {
		if _, err := toml.Decode(next, &parsedAfter); err != nil {
			return nil, false, clierror.New("SW_AGENT_SETUP_MCP_INVALID", fmt.Sprintf("updated Codex TOML %s failed validation", path)).WithCause(err)
		}
	}
	return []byte(next), true, nil
}

func shouldDropLegacyCodexForge(parsed map[string]any) bool {
	servers, ok := parsed["mcp_servers"].(map[string]any)
	if !ok {
		return false
	}
	legacy, ok := servers["forge"].(map[string]any)
	if !ok {
		return false
	}
	args, ok := legacy["args"].([]any)
	if !ok || len(args) < 2 {
		return false
	}
	s0, _ := args[0].(string)
	s1, _ := args[1].(string)
	return s0 == "mcp" && s1 == "serve"
}

func normalizeTOMLHeader(raw string) string {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	for i, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.Trim(p, `"'`)
		parts[i] = p
	}
	return strings.Join(parts, ".")
}

func hasCodexTableHeader(source, name string) bool {
	target := "mcp_servers." + name
	for _, line := range strings.Split(source, "\n") {
		if m := tomlHeaderRE.FindStringSubmatch(line); m != nil && normalizeTOMLHeader(m[1]) == target {
			return true
		}
	}
	return false
}

func formatTOMLString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func formatTOMLStringArray(values []string) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = formatTOMLString(v)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func upsertCodexTable(source, name, binary string, args []string) string {
	target := "mcp_servers." + name
	cmdLine := "command = " + formatTOMLString(binary)
	argsLine := "args = " + formatTOMLStringArray(args)

	lines := strings.Split(strings.TrimRight(source, "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		lines = nil
	}

	start := -1
	end := len(lines)
	for i, line := range lines {
		m := tomlHeaderRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		header := normalizeTOMLHeader(m[1])
		if start == -1 && header == target {
			start = i
		} else if start != -1 {
			end = i
			break
		}
	}

	if start == -1 {
		var out []string
		out = append(out, lines...)
		if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
			out = append(out, "")
		}
		out = append(out, fmt.Sprintf("[mcp_servers.%s]", name), cmdLine, argsLine)
		return strings.Join(out, "\n") + "\n"
	}

	// Update command & args inside the existing [mcp_servers.<name>] section while preserving
	// all user comments and custom keys (such as enabled = false or startup_timeout_sec).
	section := lines[start+1 : end]
	var kept []string
	skippingArray := false
	for _, line := range section {
		if skippingArray {
			if strings.Contains(line, "]") {
				skippingArray = false
			}
			continue
		}
		if tomlKeyRE.MatchString(line) {
			if strings.Contains(line, "[") && !strings.Contains(line, "]") {
				skippingArray = true
			}
			continue
		}
		kept = append(kept, line)
	}
	rebuilt := make([]string, 0, len(lines)+2)
	rebuilt = append(rebuilt, lines[:start+1]...)
	rebuilt = append(rebuilt, cmdLine, argsLine)
	rebuilt = append(rebuilt, kept...)
	rebuilt = append(rebuilt, lines[end:]...)
	return strings.Join(rebuilt, "\n") + "\n"
}

func removeCodexTable(source, name string) string {
	target := "mcp_servers." + name
	subPrefix := target + "."
	lines := strings.Split(strings.TrimRight(source, "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return source
	}
	var kept []string
	skipping := false
	for _, line := range lines {
		if m := tomlHeaderRE.FindStringSubmatch(line); m != nil {
			header := normalizeTOMLHeader(m[1])
			skipping = header == target || strings.HasPrefix(header, subPrefix)
		}
		if !skipping {
			kept = append(kept, line)
		}
	}
	// Trim any duplicate trailing blank lines left behind after table removal.
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "\n") + "\n"
}
