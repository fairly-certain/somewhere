package config

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

var secretEnvSuffixes = []string{
	"_TOKEN", "_SECRET", "_PASSWORD", "_PASSWD", "_API_KEY", "_PRIVATE_KEY",
	"_ACCESS_KEY", "_SECRET_KEY", "_CREDENTIAL", "_CREDENTIALS", "_AUTH_KEY",
}

var secretEnvExact = map[string]bool{
	"TOKEN": true, "SECRET": true, "PASSWORD": true, "PASSWD": true,
	"API_KEY": true, "PRIVATE_KEY": true, "ACCESS_KEY": true, "SECRET_KEY": true,
	"AUTH_TOKEN": true, "AWS_SECRET_ACCESS_KEY": true, "AWS_SESSION_TOKEN": true,
	"NPM_TOKEN": true, "GITHUB_TOKEN": true, "GITLAB_TOKEN": true,
	"OPENAI_API_KEY": true, "ANTHROPIC_API_KEY": true, "DATABASE_PASSWORD": true,
}

var secretValuePrefixes = []string{
	"ghp_", "gho_", "ghs_", "ghu_", "github_pat_", "glpat-", "sk-", "sk-ant-",
	"AKIA", "ASIA", "xoxb-", "xoxp-", "npm_", "-----BEGIN ",
}

// Validate checks semantic constraints on a ProjectManifest.
func (m ProjectManifest) Validate() error {
	if m.Workspace.CPU != nil && (*m.Workspace.CPU == 0 || *m.Workspace.CPU > 256) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", "workspace.cpu must be between 1 and 256")
	}
	if m.Workspace.MemoryMiB != nil && *m.Workspace.MemoryMiB == 0 {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", "workspace.memory_mib must be greater than 0")
	}
	if m.Workspace.Workdir != "" {
		if err := validateGuestDir("workspace.workdir", m.Workspace.Workdir); err != nil {
			return err
		}
	}
	for i, step := range m.Workspace.Setup {
		if len(step) == 0 || strings.TrimSpace(step[0]) == "" {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("workspace.setup[%d] must have a non-empty executable", i))
		}
	}
	if err := validateProjectEnv("workspace.env", m.Workspace.Env); err != nil {
		return err
	}
	svcNames := make([]string, 0, len(m.Services))
	for name := range m.Services {
		svcNames = append(svcNames, name)
	}
	sort.Strings(svcNames)
	for _, name := range svcNames {
		if err := validateProjectIdent("services."+name, name); err != nil {
			return err
		}
		if err := validateProjectService(name, m.Services[name], m.Services); err != nil {
			return err
		}
	}
	if _, err := TopologicalServiceOrder(m.Services); err != nil {
		return err
	}
	wlNames := make([]string, 0, len(m.Workloads))
	for name := range m.Workloads {
		wlNames = append(wlNames, name)
	}
	sort.Strings(wlNames)
	for _, name := range wlNames {
		if err := validateProjectIdent("workloads."+name, name); err != nil {
			return err
		}
		if err := validateProjectWorkload(name, m.Workloads[name], m.Services); err != nil {
			return err
		}
	}
	bindNames := make([]string, 0, len(m.Bindings))
	for name := range m.Bindings {
		bindNames = append(bindNames, name)
	}
	sort.Strings(bindNames)
	listenPorts := make(map[int]string, len(m.Bindings))
	for _, name := range bindNames {
		if err := validateProjectIdent("bindings."+name, name); err != nil {
			return err
		}
		if err := validateProjectBinding(name, m.Bindings[name], listenPorts); err != nil {
			return err
		}
	}
	return validateProjectRequires(m.Requires)
}

func validateProjectService(name string, svc ProjectService, all map[string]ProjectService) error {
	prefix := "services." + name
	if len(svc.Cmd) == 0 && svc.Uses == "" {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: must specify cmd (or run) or uses", prefix))
	}
	if svc.Cwd != "" {
		if err := validateGuestDir(prefix+".cwd", svc.Cwd); err != nil {
			return err
		}
	}
	if err := validateProjectEnv(prefix+".env", svc.Env); err != nil {
		return err
	}
	if slices.Contains(svc.Ports, 0) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.ports must be between 1 and 65535", prefix))
	}
	if svc.MemoryCeilingMiB != nil && *svc.MemoryCeilingMiB == 0 {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.memory_ceiling_mib must be greater than 0", prefix))
	}
	if svc.Ready != nil {
		if err := validateProjectReady(prefix+".ready", *svc.Ready); err != nil {
			return err
		}
	}
	for _, dep := range svc.Needs {
		if dep == name {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.needs: service %q cannot depend on itself", prefix, name))
		}
		if _, ok := all[dep]; !ok {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.needs: references unknown service %q", prefix, dep))
		}
	}
	return nil
}

func validateProjectReady(field string, ready ServiceReady) error {
	hasHTTP := ready.HTTP != ""
	hasCmd := len(ready.Cmd) > 0
	if hasHTTP && hasCmd {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: cannot specify both http and cmd", field))
	}
	if !hasHTTP && !hasCmd {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: must specify either http or cmd", field))
	}
	if hasHTTP && !strings.HasPrefix(ready.HTTP, "/") {
		u, err := url.Parse(ready.HTTP)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.http %q must be a relative path (/...) or loopback URL (127.0.0.1/localhost/::1)", field, ready.HTTP))
		}
		host := strings.ToLower(u.Hostname())
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.http %q must target loopback host 127.0.0.1, localhost, or ::1 (got %q)", field, ready.HTTP, host))
		}
	}
	if ready.TimeoutSeconds != nil && *ready.TimeoutSeconds == 0 {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.timeout_seconds must be greater than 0", field))
	}
	return nil
}

func validateProjectWorkload(name string, w ProjectWorkload, services map[string]ProjectService) error {
	prefix := "workloads." + name
	if len(w.Cmd) == 0 || strings.TrimSpace(w.Cmd[0]) == "" {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.cmd must have a non-empty executable", prefix))
	}
	if w.Cwd != "" {
		if err := validateGuestDir(prefix+".cwd", w.Cwd); err != nil {
			return err
		}
	}
	if err := validateProjectEnv(prefix+".env", w.Env); err != nil {
		return err
	}
	for _, dep := range w.Needs {
		if _, ok := services[dep]; !ok {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.needs: references unknown service %q", prefix, dep))
		}
	}
	if w.MemoryMiB != nil && *w.MemoryMiB == 0 {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.memory_mib must be greater than 0", prefix))
	}
	if w.Shards != nil {
		if *w.Shards == 0 || *w.Shards > 64 {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.shards must be between 1 and 64", prefix))
		}
		if *w.Shards > 1 && w.Where == "inplace" {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.shards > 1 is not allowed when where = \"inplace\"", prefix))
		}
	}
	if w.TimeoutSeconds != nil && (*w.TimeoutSeconds == 0 || *w.TimeoutSeconds > 86400) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.timeout_seconds must be between 1 and 86400", prefix))
	}
	for i, art := range w.Artifacts {
		if err := validateRelativeArtifact(fmt.Sprintf("%s.artifacts[%d]", prefix, i), art); err != nil {
			return err
		}
	}
	return nil
}

func validateProjectBinding(name string, b ProjectBinding, listenPorts map[int]string) error {
	prefix := "bindings." + name
	if strings.TrimSpace(b.Machine) == "" || strings.ContainsFunc(b.Machine, unicode.IsControl) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.machine must be a non-empty machine name without control chars", prefix))
	}
	if !validBindingServiceLabel(b.Service) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.service %q must match ^[a-z][a-z0-9-]{0,30}$ without '--'", prefix, b.Service))
	}
	if b.Port != 0 && (b.Port < 1024 || b.Port > 65535) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.port %d must be between 1024 and 65535", prefix, b.Port))
	}
	if b.ListenPort != 0 {
		if b.ListenPort < 1024 || b.ListenPort > 65535 {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.listen_port %d must be between 1024 and 65535", prefix, b.ListenPort))
		}
		if prev, dup := listenPorts[b.ListenPort]; dup {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.listen_port %d duplicates bindings.%s.listen_port", prefix, b.ListenPort, prev))
		}
		listenPorts[b.ListenPort] = name
	}
	if b.Mode != "" && b.Mode != "pin" && b.Mode != "follow" {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.mode %q must be \"pin\" or \"follow\"", prefix, b.Mode))
	}
	if b.TTLSeconds != 0 && (b.TTLSeconds < 60 || b.TTLSeconds > 86400) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.ttl_seconds %d must be between 60 and 86400", prefix, b.TTLSeconds))
	}
	if b.Consumer != "" && (strings.TrimSpace(b.Consumer) == "" || strings.ContainsFunc(b.Consumer, unicode.IsControl)) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.consumer must be non-empty without control chars", prefix))
	}
	if b.FixtureRef != "" && (strings.TrimSpace(b.FixtureRef) == "" || strings.ContainsFunc(b.FixtureRef, unicode.IsControl)) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.fixture_ref must be non-empty without control chars", prefix))
	}
	return nil
}

func validBindingServiceLabel(s string) bool {
	if len(s) == 0 || len(s) > 31 || s[0] < 'a' || s[0] > 'z' || strings.Contains(s, "--") {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !isLowerAlnum(c) && c != '-' {
			return false
		}
	}
	return true
}

func validateProjectRequires(req ProjectRequires) error {
	for i, dest := range req.Destinations {
		if containsWhitespaceOrControl(dest) || strings.ContainsAny(dest, "*@") {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("requires.destinations[%d] %q must be a hostname/destination without whitespace, control characters, wildcards, or credentials", i, dest))
		}
	}
	for i, secret := range req.Secrets {
		if containsWhitespaceOrControl(secret) || !validLogicalSecretName(secret) || looksLikeSecretValue(secret) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("requires.secrets[%d] %q must be a logical secret name, never a secret value", i, secret))
		}
	}
	if req.VPN != nil && req.VPN.Profile != "" {
		if containsWhitespaceOrControl(req.VPN.Profile) || strings.Contains(req.VPN.Profile, "*") {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("requires.vpn profile %q must be a valid profile name", req.VPN.Profile))
		}
	}
	for _, check := range []struct {
		label string
		items []string
	}{
		{"requires.network", req.Network},
		{"requires.providers", req.Providers},
		{"requires.bundles", req.Bundles},
	} {
		for i, item := range check.items {
			if containsWhitespaceOrControl(item) || strings.Contains(item, "*") {
				return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s[%d] %q must not contain whitespace, control characters, or wildcards", check.label, i, item))
			}
		}
	}
	return nil
}

func isLowerAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isASCIIAlphaOrUnderscore(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isASCIIAlnumOrUnderscore(c byte) bool {
	return isASCIIAlphaOrUnderscore(c) || (c >= '0' && c <= '9')
}

func validateProjectIdent(field, name string) error {
	if len(name) == 0 || len(name) > 63 || !isLowerAlnum(name[0]) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: invalid name %q (must match ^[a-z0-9][a-z0-9_-]{0,62}$)", field, name))
	}
	for i := range len(name) {
		c := name[i]
		if !isLowerAlnum(c) && c != '-' && c != '_' {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: invalid name %q (must match ^[a-z0-9][a-z0-9_-]{0,62}$)", field, name))
		}
	}
	return nil
}

func validateProjectEnv(field string, env map[string]string) error {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := env[key]
		if !validEnvKey(key) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.%s: invalid environment variable name", field, key))
		}
		upper := strings.ToUpper(key)
		isSecretKey := secretEnvExact[upper]
		for _, suffix := range secretEnvSuffixes {
			if strings.HasSuffix(upper, suffix) {
				isSecretKey = true
				break
			}
		}
		if isSecretKey || looksLikeSecretValue(value) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.%s: inline secrets are forbidden in committed project manifests; declare logical secret names in [requires].secrets instead", field, key))
		}
		if hasHostPathTraversal(value) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s.%s: host path traversal or host home paths are forbidden in project env values", field, key))
		}
	}
	return nil
}

func validEnvKey(key string) bool {
	if len(key) == 0 || !isASCIIAlphaOrUnderscore(key[0]) {
		return false
	}
	for i := range len(key) {
		if !isASCIIAlnumOrUnderscore(key[i]) {
			return false
		}
	}
	return true
}

func validLogicalSecretName(s string) bool {
	if len(s) == 0 || !isASCIIAlphaOrUnderscore(s[0]) {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !isASCIIAlnumOrUnderscore(c) && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func looksLikeSecretValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	for _, prefix := range secretValuePrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func hasHostPathTraversal(val string) bool {
	if strings.ContainsRune(val, '\x00') {
		return true
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "~" ||
		strings.HasPrefix(trimmed, "~/") ||
		strings.HasPrefix(trimmed, "/Users/") ||
		strings.HasPrefix(trimmed, "/home/") ||
		strings.HasPrefix(trimmed, "/root/") ||
		strings.HasPrefix(trimmed, "/etc/shadow") ||
		strings.HasPrefix(trimmed, "/etc/passwd") {
		return true
	}
	for seg := range strings.FieldsFuncSeq(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func validateGuestDir(field, dir string) error {
	if strings.TrimSpace(dir) == "" || hasHostPathTraversal(dir) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s %q: invalid directory (must not contain path traversal or host home paths)", field, dir))
	}
	return nil
}

func validateRelativeArtifact(field, artifact string) error {
	if artifact == "" ||
		strings.ContainsRune(artifact, '\x00') ||
		strings.HasPrefix(artifact, "/") ||
		strings.HasPrefix(artifact, "\\") ||
		strings.HasPrefix(artifact, "~") ||
		(len(artifact) >= 2 && artifact[1] == ':') {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s %q: artifact path must be a relative path without '..' traversal", field, artifact))
	}
	for seg := range strings.FieldsFuncSeq(artifact, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s %q: artifact path must be a relative path without '..' traversal", field, artifact))
		}
	}
	return nil
}

func containsWhitespaceOrControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func sortDedup(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	cp := append([]string(nil), values...)
	sort.Strings(cp)
	return slices.Compact(cp)
}
