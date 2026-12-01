// Package routes defines org-neutral guest web-route DTOs and pure parsing/merging helpers.
package routes

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// RoutesGuestPath is the neutral guest file, relative to the guest home, that
// declares a machine's exposed web services.
const RoutesGuestPath = ".config/somewhere/routes"

// LegacyRoutesGuestPath is the pre-F200 guest routes file, read as a fallback
// when RoutesGuestPath does not exist yet.
const LegacyRoutesGuestPath = ".config/somewhere/routes"

// Limits bound routes file parsing.
const (
	MaxRouteFileBytes = 16 << 10
	MaxRoutes         = 32
)

// Managed block delimiters rewritten by MergeWebRoutes.
const (
	ManagedBegin = "# BEGIN forge web routes: forge rewrites the lines up to END; add your own outside them"
	ManagedEnd   = "# END forge web routes"
	beginPrefix  = "# BEGIN forge web routes"
)

var serviceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// WebRoute is one "<service> <port>" line of a guest routes file.
type WebRoute struct {
	Name string `json:"name" yaml:"name"`
	Port int    `json:"port" yaml:"port"`
}

// ParseWebRoutes reads a routes file. Invalid lines are skipped and reported.
func ParseWebRoutes(data []byte) ([]WebRoute, []string) {
	if len(data) > MaxRouteFileBytes {
		data = data[:MaxRouteFileBytes]
	}
	var parsed []WebRoute
	var problems []string
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for number := 1; scanner.Scan(); number++ {
		line := scanner.Text()
		if before, _, found := strings.Cut(line, "#"); found {
			line = before
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			problems = append(problems, fmt.Sprintf("line %d: want \"<service> <port>\"", number))
			continue
		}
		name := fields[0]
		port, err := strconv.Atoi(fields[1])
		switch {
		case !serviceName.MatchString(name):
			problems = append(problems, fmt.Sprintf("line %d: service name %q must match %s", number, name, serviceName))
		case err != nil || port < 1024 || port > 65535:
			problems = append(problems, fmt.Sprintf("line %d: port %q must be 1024-65535", number, fields[1]))
		case seen[name]:
			problems = append(problems, fmt.Sprintf("line %d: service %q is already declared", number, name))
		case len(parsed) == MaxRoutes:
			problems = append(problems, fmt.Sprintf("line %d: more than %d routes", number, MaxRoutes))
		default:
			seen[name] = true
			parsed = append(parsed, WebRoute{Name: name, Port: port})
		}
	}
	sort.Slice(parsed, func(i, j int) bool { return parsed[i].Name < parsed[j].Name })
	return parsed, problems
}

// MergeWebRoutes rewrites the managed block of a routes file with managed routes
// while keeping user-defined lines outside the block.
func MergeWebRoutes(existing []byte, managed []WebRoute) []byte {
	if len(existing) > MaxRouteFileBytes {
		existing = existing[:MaxRouteFileBytes]
	}
	names := make(map[string]bool, len(managed))
	for _, route := range managed {
		names[route.Name] = true
	}
	var kept []string
	inBlock := false
	for _, line := range strings.Split(string(existing), "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, beginPrefix):
			inBlock = true
			continue
		case trimmed == ManagedEnd:
			inBlock = false
			continue
		case inBlock:
			continue
		}
		body, _, _ := strings.Cut(line, "#")
		if fields := strings.Fields(body); len(fields) > 0 && names[fields[0]] {
			continue
		}
		kept = append(kept, line)
	}
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}
	var out bytes.Buffer
	if len(kept) == 0 {
		out.WriteString("# Web routes: forged on the host serves each \"<service> <port>\" line at\n")
		out.WriteString("# http://<machine>.sw.localhost:<port>/ and forwards it to the same port in this machine.\n")
	} else {
		out.WriteString(strings.Join(kept, "\n") + "\n")
	}
	out.WriteString(ManagedBegin + "\n")
	for _, route := range managed {
		fmt.Fprintf(&out, "%s %d\n", route.Name, route.Port)
	}
	out.WriteString(ManagedEnd + "\n")
	return out.Bytes()
}

// browserServiceDef is an optional local service exposed to the host browser when selected.
type browserServiceDef struct {
	name string
	port int
}

var browserServiceDefs = []browserServiceDef{
	{name: "api-gateway", port: 9999},
}

// DefaultWebRoutes returns the standard web routes for a guest given optional port overrides
// and a predicate indicating which optional browser services are selected.
func DefaultWebRoutes(frontendPort, apiPort int, selected func(service string) bool) []WebRoute {
	if frontendPort == 0 {
		frontendPort = 30000
	}
	if apiPort == 0 {
		apiPort = 8080
	}
	out := []WebRoute{
		{Name: "frontend", Port: frontendPort},
		{Name: "api", Port: apiPort},
	}
	for _, svc := range browserServiceDefs {
		if selected != nil && selected(svc.name) {
			out = append(out, WebRoute{Name: svc.name, Port: svc.port})
		}
	}
	return out
}

// BrowserServices returns the names of optional browser-routed services.
func BrowserServices() []string {
	names := make([]string, 0, len(browserServiceDefs))
	for _, svc := range browserServiceDefs {
		names = append(names, svc.name)
	}
	return names
}

// SelectedServicePath returns the guest marker path under stackDir for a selected service.
func SelectedServicePath(stackDir, service string) string {
	return filepath.Join(stackDir, "config", "services", "selected", service)
}
