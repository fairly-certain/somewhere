package gateway

import (
	"context"
	"net"
	"net/url"
)

// Diagnosis is one read of the host's routes to the private network for a network
// diagnosis: the route the probes select, and for each destination whether
// its name resolves here and whether it answers directly and through the forward route.
// It is the same set of probes sw gateway status runs, without asking the gateway host to
// resolve the registry, and it changes nothing: no route, DNS or gateway setting.
type Diagnosis struct {
	Mode         string        `json:"mode"`
	Running      bool          `json:"forward_running"`
	Destinations []Destination `json:"destinations"`
}

// Destination is one private service the host reaches through the private network.
type Destination struct {
	Name         string `json:"name"`
	Host         string `json:"host"`
	Resolved     bool   `json:"resolved"`
	ResolveError string `json:"resolve_error,omitempty"`
	Direct       bool   `json:"direct"`
	Forward      bool   `json:"forward"`
}

// Diagnose reads the routes and resolves each destination's name with the host's
// resolver, through Lookup when set.
func (s Service) Diagnose(ctx context.Context) Diagnosis {
	status := s.probeStatus(ctx, s.defaultRequirements(), false)
	d := Diagnosis{Mode: status.Mode, Running: status.Running}
	lookup := s.Lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	add := func(name, host string, direct, forward bool) {
		if host == "" {
			return
		}
		destination := Destination{Name: name, Host: host, Direct: direct, Forward: forward}
		if _, err := lookup(ctx, host); err != nil {
			destination.ResolveError = err.Error()
		} else {
			destination.Resolved = true
		}
		d.Destinations = append(d.Destinations, destination)
	}
	add("database", s.Config.DatabaseHost, status.Direct.Database, status.Forward.Database)
	add("registry", urlHost(s.Config.RegistryProbeURL), status.Direct.Registry, status.Forward.Registry)
	add("git", s.Config.GitSSHHost, status.Direct.Git, status.Forward.Git)
	return d
}

func urlHost(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}
