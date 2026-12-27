package config

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

var (
	workspaceKeys = []string{"name", "image", "base", "provider", "cpu", "memory_mib", "workdir", "toolchains", "setup", "env"}
	serviceKeys   = []string{"uses", "cmd", "run", "cwd", "env", "port", "ports", "ready", "needs", "memory_ceiling_mib", "restart"}
	readyKeys     = []string{"http", "cmd", "timeout_seconds"}
	workloadKeys  = []string{"cmd", "run", "cwd", "env", "where", "needs", "memory_mib", "shards", "timeout_seconds", "artifacts"}
	bindingKeys   = []string{"consumer", "machine", "service", "port", "listen_port", "mode", "tap", "fixture_ref", "ttl_seconds"}
	requiresKeys  = []string{"destinations", "secrets", "vpn", "network", "providers", "bundles"}
)

func checkKnownTOMLKeys(path, prefix string, tbl map[string]any, allowed []string) error {
	keys := make([]string, 0, len(tbl))
	for k := range tbl {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !slices.Contains(allowed, k) {
			dotted := k
			if prefix != "" {
				dotted = prefix + "." + k
			}
			return clierror.New("SW_CONFIG_KEY_UNKNOWN", fmt.Sprintf("%s: unknown project manifest key %s; known keys: %s", path, dotted, strings.Join(allowed, ", ")))
		}
	}
	return nil
}

func asTOMLTable(path, field string, val any) (map[string]any, error) {
	tbl, ok := val.(map[string]any)
	if !ok {
		return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must be a table", path, field))
	}
	return tbl, nil
}

func optTOMLString(path, field string, tbl map[string]any, key string) (string, error) {
	val, ok := tbl[key]
	if !ok {
		return "", nil
	}
	s, ok := val.(string)
	if !ok {
		return "", clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must be a string", path, field))
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must not be empty", path, field))
	}
	return trimmed, nil
}

func optTOMLBool(path, field string, tbl map[string]any, key string) (bool, error) {
	val, ok := tbl[key]
	if !ok {
		return false, nil
	}
	b, ok := val.(bool)
	if !ok {
		return false, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must be a boolean", path, field))
	}
	return b, nil
}

func optTOMLUint64(path, field string, tbl map[string]any, key string) (*uint64, error) {
	val, ok := tbl[key]
	if !ok {
		return nil, nil
	}
	n, ok := val.(int64)
	if !ok {
		return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must be an integer", path, field))
	}
	if n < 0 {
		return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must be a non-negative integer", path, field))
	}
	u := uint64(n)
	return &u, nil
}

func optTOMLUint32(path, field string, tbl map[string]any, key string) (*uint32, error) {
	u64, err := optTOMLUint64(path, field, tbl, key)
	if err != nil || u64 == nil {
		return nil, err
	}
	if *u64 > uint64(^uint32(0)) {
		return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s is out of range", path, field))
	}
	u := uint32(*u64)
	return &u, nil
}

func tomlStringList(path, field string, tbl map[string]any, key string) ([]string, error) {
	val, ok := tbl[key]
	if !ok {
		return nil, nil
	}
	arr, ok := val.([]any)
	if !ok {
		return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must be an array of strings", path, field))
	}
	out := make([]string, 0, len(arr))
	for i, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s[%d] must be a string", path, field, i))
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s[%d] must not be empty", path, field, i))
		}
		out = append(out, trimmed)
	}
	return out, nil
}

func tomlEnvMap(path, field string, tbl map[string]any, key string) (map[string]string, error) {
	val, ok := tbl[key]
	if !ok {
		return nil, nil
	}
	envTbl, err := asTOMLTable(path, field, val)
	if err != nil {
		return nil, err
	}
	if len(envTbl) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(envTbl))
	for k, v := range envTbl {
		s, ok := v.(string)
		if !ok {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s.%s must be a literal string", path, field, k))
		}
		out[k] = s
	}
	return out, nil
}

func parseTOMLCmd(path, field string, val any) ([]string, error) {
	if s, ok := val.(string); ok {
		words, err := SplitCommandWords(s)
		if err != nil {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s: %v", path, field, err))
		}
		if len(words) == 0 {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must not be empty", path, field))
		}
		return words, nil
	}
	if arr, ok := val.([]any); ok {
		if len(arr) == 0 {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must not be empty", path, field))
		}
		out := make([]string, 0, len(arr))
		for i, item := range arr {
			s, ok := item.(string)
			if !ok {
				return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s[%d] must be a string", path, field, i))
			}
			if i == 0 && strings.TrimSpace(s) == "" {
				return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s[0] executable must not be empty", path, field))
			}
			out = append(out, s)
		}
		return out, nil
	}
	return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must be a command string or argv string array", path, field))
}

func parseProjectWorkspace(path string, val any) (ProjectWorkspace, error) {
	tbl, err := asTOMLTable(path, "workspace", val)
	if err != nil {
		return ProjectWorkspace{}, err
	}
	if err := checkKnownTOMLKeys(path, "workspace", tbl, workspaceKeys); err != nil {
		return ProjectWorkspace{}, err
	}
	ws := ProjectWorkspace{}
	if ws.Name, err = optTOMLString(path, "workspace.name", tbl, "name"); err != nil {
		return ws, err
	}
	if ws.Image, err = optTOMLString(path, "workspace.image", tbl, "image"); err != nil {
		return ws, err
	}
	if ws.Base, err = optTOMLString(path, "workspace.base", tbl, "base"); err != nil {
		return ws, err
	}
	if ws.Provider, err = optTOMLString(path, "workspace.provider", tbl, "provider"); err != nil {
		return ws, err
	}
	if ws.CPU, err = optTOMLUint32(path, "workspace.cpu", tbl, "cpu"); err != nil {
		return ws, err
	}
	if ws.MemoryMiB, err = optTOMLUint64(path, "workspace.memory_mib", tbl, "memory_mib"); err != nil {
		return ws, err
	}
	if ws.Workdir, err = optTOMLString(path, "workspace.workdir", tbl, "workdir"); err != nil {
		return ws, err
	}
	if ws.Toolchains, err = tomlStringList(path, "workspace.toolchains", tbl, "toolchains"); err != nil {
		return ws, err
	}
	if setupVal, ok := tbl["setup"]; ok {
		if _, isStr := setupVal.(string); isStr {
			argv, err := parseTOMLCmd(path, "workspace.setup", setupVal)
			if err != nil {
				return ws, err
			}
			ws.Setup = [][]string{argv}
		} else if arr, isArr := setupVal.([]any); isArr {
			ws.Setup = make([][]string, 0, len(arr))
			for i, item := range arr {
				argv, err := parseTOMLCmd(path, fmt.Sprintf("workspace.setup[%d]", i), item)
				if err != nil {
					return ws, err
				}
				ws.Setup = append(ws.Setup, argv)
			}
		} else {
			return ws, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: workspace.setup must be a command string or array of commands", path))
		}
	}
	if ws.Env, err = tomlEnvMap(path, "workspace.env", tbl, "env"); err != nil {
		return ws, err
	}
	return ws, nil
}

func parseProjectServices(path string, val any) (map[string]ProjectService, error) {
	tbl, err := asTOMLTable(path, "services", val)
	if err != nil {
		return nil, err
	}
	if len(tbl) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(tbl))
	for k := range tbl {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make(map[string]ProjectService, len(tbl))
	for _, name := range names {
		prefix := "services." + name
		svcTbl, err := asTOMLTable(path, prefix, tbl[name])
		if err != nil {
			return nil, err
		}
		if err := checkKnownTOMLKeys(path, prefix, svcTbl, serviceKeys); err != nil {
			return nil, err
		}
		_, hasCmd := svcTbl["cmd"]
		_, hasRun := svcTbl["run"]
		if hasCmd && hasRun {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s cannot set both cmd and run", path, prefix))
		}
		svc := ProjectService{}
		if hasCmd {
			if svc.Cmd, err = parseTOMLCmd(path, prefix+".cmd", svcTbl["cmd"]); err != nil {
				return nil, err
			}
		} else if hasRun {
			if svc.Cmd, err = parseTOMLCmd(path, prefix+".run", svcTbl["run"]); err != nil {
				return nil, err
			}
		}
		if svc.Uses, err = optTOMLString(path, prefix+".uses", svcTbl, "uses"); err != nil {
			return nil, err
		}
		if svc.Cwd, err = optTOMLString(path, prefix+".cwd", svcTbl, "cwd"); err != nil {
			return nil, err
		}
		if svc.Env, err = tomlEnvMap(path, prefix+".env", svcTbl, "env"); err != nil {
			return nil, err
		}
		_, hasPort := svcTbl["port"]
		_, hasPorts := svcTbl["ports"]
		if hasPort && hasPorts {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s cannot set both port and ports", path, prefix))
		}
		if svc.Ports, err = parseTOMLPorts(path, prefix, svcTbl); err != nil {
			return nil, err
		}
		if readyVal, ok := svcTbl["ready"]; ok {
			ready, err := parseTOMLReady(path, prefix+".ready", readyVal)
			if err != nil {
				return nil, err
			}
			svc.Ready = &ready
		}
		if svc.Needs, err = tomlStringList(path, prefix+".needs", svcTbl, "needs"); err != nil {
			return nil, err
		}
		if svc.MemoryCeilingMiB, err = optTOMLUint64(path, prefix+".memory_ceiling_mib", svcTbl, "memory_ceiling_mib"); err != nil {
			return nil, err
		}
		if restart, err := optTOMLString(path, prefix+".restart", svcTbl, "restart"); err != nil {
			return nil, err
		} else if restart != "" {
			switch restart {
			case "no", "never":
				svc.Restart = "no"
			case "on-failure", "always":
				svc.Restart = restart
			default:
				return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s.restart %q must be no, on-failure, or always", path, prefix, restart))
			}
		}
		out[name] = svc
	}
	return out, nil
}

func parseTOMLPorts(path, prefix string, tbl map[string]any) ([]uint16, error) {
	if pVal, ok := tbl["port"]; ok {
		p, err := parseOneTOMLPort(path, prefix+".port", pVal)
		if err != nil {
			return nil, err
		}
		return []uint16{p}, nil
	}
	listVal, ok := tbl["ports"]
	if !ok {
		return nil, nil
	}
	arr, ok := listVal.([]any)
	if !ok {
		return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s.ports must be an array of integers", path, prefix))
	}
	ports := make([]uint16, 0, len(arr))
	seen := make(map[uint16]bool, len(arr))
	for i, item := range arr {
		p, err := parseOneTOMLPort(path, fmt.Sprintf("%s.ports[%d]", prefix, i), item)
		if err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	return ports, nil
}

func parseOneTOMLPort(path, field string, val any) (uint16, error) {
	n, ok := val.(int64)
	if !ok {
		return 0, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must be an integer", path, field))
	}
	if n < 1 || n > 65535 {
		return 0, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must be between 1 and 65535", path, field))
	}
	return uint16(n), nil
}

func parseTOMLReady(path, field string, val any) (ServiceReady, error) {
	if s, ok := val.(string); ok {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return ServiceReady{}, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must not be empty", path, field))
		}
		if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
			return ServiceReady{HTTP: trimmed}, nil
		}
		cmd, err := parseTOMLCmd(path, field, val)
		if err != nil {
			return ServiceReady{}, err
		}
		return ServiceReady{Cmd: cmd}, nil
	}
	if _, ok := val.([]any); ok {
		cmd, err := parseTOMLCmd(path, field, val)
		if err != nil {
			return ServiceReady{}, err
		}
		return ServiceReady{Cmd: cmd}, nil
	}
	tbl, err := asTOMLTable(path, field, val)
	if err != nil {
		return ServiceReady{}, err
	}
	if err := checkKnownTOMLKeys(path, field, tbl, readyKeys); err != nil {
		return ServiceReady{}, err
	}
	var ready ServiceReady
	if ready.HTTP, err = optTOMLString(path, field+".http", tbl, "http"); err != nil {
		return ready, err
	}
	if cmdVal, ok := tbl["cmd"]; ok {
		if ready.Cmd, err = parseTOMLCmd(path, field+".cmd", cmdVal); err != nil {
			return ready, err
		}
	}
	if ready.TimeoutSeconds, err = optTOMLUint32(path, field+".timeout_seconds", tbl, "timeout_seconds"); err != nil {
		return ready, err
	}
	return ready, nil
}

func parseProjectWorkloads(path string, val any) (map[string]ProjectWorkload, error) {
	tbl, err := asTOMLTable(path, "workloads", val)
	if err != nil {
		return nil, err
	}
	if len(tbl) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(tbl))
	for k := range tbl {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make(map[string]ProjectWorkload, len(tbl))
	for _, name := range names {
		prefix := "workloads." + name
		wTbl, err := asTOMLTable(path, prefix, tbl[name])
		if err != nil {
			return nil, err
		}
		if err := checkKnownTOMLKeys(path, prefix, wTbl, workloadKeys); err != nil {
			return nil, err
		}
		_, hasCmd := wTbl["cmd"]
		_, hasRun := wTbl["run"]
		if hasCmd && hasRun {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s cannot set both cmd and run", path, prefix))
		}
		var cmd []string
		switch {
		case hasCmd:
			if cmd, err = parseTOMLCmd(path, prefix+".cmd", wTbl["cmd"]); err != nil {
				return nil, err
			}
		case hasRun:
			if cmd, err = parseTOMLCmd(path, prefix+".run", wTbl["run"]); err != nil {
				return nil, err
			}
		default:
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s must specify cmd (or run)", path, prefix))
		}
		whereStr, err := optTOMLString(path, prefix+".where", wTbl, "where")
		if err != nil {
			return nil, err
		}
		switch whereStr {
		case "", "inplace", "local":
			whereStr = "inplace"
		case "auto", "remote":
		default:
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s.where %q must be inplace, auto, or remote", path, prefix, whereStr))
		}
		w := ProjectWorkload{Cmd: cmd, Where: whereStr}
		if w.Cwd, err = optTOMLString(path, prefix+".cwd", wTbl, "cwd"); err != nil {
			return nil, err
		}
		if w.Env, err = tomlEnvMap(path, prefix+".env", wTbl, "env"); err != nil {
			return nil, err
		}
		if w.Needs, err = tomlStringList(path, prefix+".needs", wTbl, "needs"); err != nil {
			return nil, err
		}
		if w.MemoryMiB, err = optTOMLUint64(path, prefix+".memory_mib", wTbl, "memory_mib"); err != nil {
			return nil, err
		}
		if w.Shards, err = optTOMLUint32(path, prefix+".shards", wTbl, "shards"); err != nil {
			return nil, err
		}
		if w.TimeoutSeconds, err = optTOMLUint32(path, prefix+".timeout_seconds", wTbl, "timeout_seconds"); err != nil {
			return nil, err
		}
		if w.Artifacts, err = tomlStringList(path, prefix+".artifacts", wTbl, "artifacts"); err != nil {
			return nil, err
		}
		out[name] = w
	}
	return out, nil
}

func parseProjectBindings(path string, val any) (map[string]ProjectBinding, error) {
	tbl, err := asTOMLTable(path, "bindings", val)
	if err != nil {
		return nil, err
	}
	if len(tbl) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(tbl))
	for k := range tbl {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make(map[string]ProjectBinding, len(tbl))
	for _, name := range names {
		prefix := "bindings." + name
		bTbl, err := asTOMLTable(path, prefix, tbl[name])
		if err != nil {
			return nil, err
		}
		if err := checkKnownTOMLKeys(path, prefix, bTbl, bindingKeys); err != nil {
			return nil, err
		}
		var b ProjectBinding
		if b.Consumer, err = optTOMLString(path, prefix+".consumer", bTbl, "consumer"); err != nil {
			return nil, err
		}
		if b.Machine, err = optTOMLString(path, prefix+".machine", bTbl, "machine"); err != nil {
			return nil, err
		}
		if b.Machine == "" {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s.machine is required", path, prefix))
		}
		if b.Service, err = optTOMLString(path, prefix+".service", bTbl, "service"); err != nil {
			return nil, err
		}
		if b.Service == "" {
			return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s.service is required", path, prefix))
		}
		if pVal, ok := bTbl["port"]; ok {
			p, err := parseOneTOMLPort(path, prefix+".port", pVal)
			if err != nil {
				return nil, err
			}
			b.Port = int(p)
		}
		if lpVal, ok := bTbl["listen_port"]; ok {
			lp, err := parseOneTOMLPort(path, prefix+".listen_port", lpVal)
			if err != nil {
				return nil, err
			}
			b.ListenPort = int(lp)
		}
		if b.Mode, err = optTOMLString(path, prefix+".mode", bTbl, "mode"); err != nil {
			return nil, err
		}
		if b.Tap, err = optTOMLBool(path, prefix+".tap", bTbl, "tap"); err != nil {
			return nil, err
		}
		if b.FixtureRef, err = optTOMLString(path, prefix+".fixture_ref", bTbl, "fixture_ref"); err != nil {
			return nil, err
		}
		if ttl, err := optTOMLUint64(path, prefix+".ttl_seconds", bTbl, "ttl_seconds"); err != nil {
			return nil, err
		} else if ttl != nil {
			if *ttl < 60 || *ttl > 86400 {
				return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %s.ttl_seconds %d must be between 60 and 86400", path, prefix, *ttl))
			}
			b.TTLSeconds = *ttl
		}
		out[name] = b
	}
	return out, nil
}

func parseProjectRequires(path string, val any) (ProjectRequires, error) {
	tbl, err := asTOMLTable(path, "requires", val)
	if err != nil {
		return ProjectRequires{}, err
	}
	if err := checkKnownTOMLKeys(path, "requires", tbl, requiresKeys); err != nil {
		return ProjectRequires{}, err
	}
	var req ProjectRequires
	if req.Destinations, err = tomlStringList(path, "requires.destinations", tbl, "destinations"); err != nil {
		return req, err
	}
	if req.Secrets, err = tomlStringList(path, "requires.secrets", tbl, "secrets"); err != nil {
		return req, err
	}
	if vpnVal, ok := tbl["vpn"]; ok {
		switch v := vpnVal.(type) {
		case bool:
			if v {
				req.VPN = &ProjectVPNRequirement{Enabled: true}
			}
		case string:
			trimmed := strings.TrimSpace(v)
			if trimmed == "" {
				return req, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: requires.vpn profile name must not be empty", path))
			}
			req.VPN = &ProjectVPNRequirement{Profile: trimmed}
		default:
			return req, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: requires.vpn must be a boolean or profile name string", path))
		}
	}
	if req.Network, err = tomlStringList(path, "requires.network", tbl, "network"); err != nil {
		return req, err
	}
	if req.Providers, err = tomlStringList(path, "requires.providers", tbl, "providers"); err != nil {
		return req, err
	}
	if req.Bundles, err = tomlStringList(path, "requires.bundles", tbl, "bundles"); err != nil {
		return req, err
	}
	return req.Normalized(), nil
}
