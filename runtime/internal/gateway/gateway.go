// Package gateway gives a Linux host and its guests a route to the private
// network. The direct route is always preferred: when the host itself reaches
// the configured database, package registry, and Git SSH endpoints, nothing is
// started and guests use the real addresses. Only when the direct probes fail
// does Somewhere open an SSH master to the gateway host with a SOCKS proxy and
// an optional TCP forward for the database on the host gateway address, where
// guests can reach them.
package gateway

import (
	"context"
	"net"
	"path/filepath"
	"strconv"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Modes of network access.
const (
	ModeDirect  = "direct"  // the host reaches the private network itself
	ModeForward = "forward" // through the SSH gateway
	ModeDown    = "down"    // neither route works
)

// Config is the non-secret gateway configuration.
type Config struct {
	MacSSHTarget     string `json:"MacSSHTarget"`  // ssh alias of the gateway host
	BridgeAddress    string `json:"BridgeAddress"` // host gateway address guests can reach
	SocksPort        int    `json:"SocksPort"`
	DatabaseHost     string `json:"DatabaseHost"`
	DatabasePort     int    `json:"DatabasePort"`
	RegistryProbeURL string `json:"RegistryProbeURL"`
	GitSSHHost       string `json:"GitSSHHost"`
	GitSSHPort       int    `json:"GitSSHPort"`
	StateDir         string `json:"StateDir"` // ~/.local/state/somewhere
}

// Probes records reachability of each dependency along one route.
type Probes struct {
	Database bool `json:"database" yaml:"database"`
	Registry bool `json:"registry" yaml:"registry"`
	Git      bool `json:"git" yaml:"git"`
}

// Requirements selects the private services a command needs before it runs.
type Requirements struct {
	Database bool
	Registry bool
	Git      bool
}

func (s Service) defaultRequirements() Requirements {
	return Requirements{
		Database: s.Config.DatabaseHost != "" && s.Config.DatabasePort > 0,
		Registry: true,
		Git:      true,
	}
}

func (r Requirements) satisfiedBy(p Probes) bool {
	return (!r.Database || p.Database) && (!r.Registry || p.Registry) && (!r.Git || p.Git)
}

// Status is the gateway state as reported by status, start, and stop.
type Status struct {
	Mode            string `json:"mode" yaml:"mode"`
	Direct          Probes `json:"direct" yaml:"direct"`
	Forward         Probes `json:"forward" yaml:"forward"`
	Running         bool   `json:"running" yaml:"running"`
	SocksAddress    string `json:"socks_address,omitempty" yaml:"socks_address,omitempty"`
	SocksExternal   bool   `json:"socks_external,omitempty" yaml:"socks_external,omitempty"`
	DatabaseAddress string `json:"database_address,omitempty" yaml:"database_address,omitempty"`
	Socket          string `json:"socket,omitempty" yaml:"socket,omitempty"`
	Target          string `json:"target,omitempty" yaml:"target,omitempty"`
	// RegistryAddress is the package registry IPv4 as the host resolves it. Java resolves
	// names locally before using a SOCKS proxy, so guests need a hosts entry.
	RegistryAddress string `json:"registry_address,omitempty" yaml:"registry_address,omitempty"`
}

// Service probes and manages the gateway. Dial and HTTPProbe are injectable
// for tests; the Git-through-SOCKS probe runs nc through the runner.
type Service struct {
	Runner    runner.Runner
	Config    Config
	Dial      func(ctx context.Context, address string) error
	HTTPProbe func(ctx context.Context, rawURL, proxyURL string) error
	Timeout   time.Duration
	// Lookup resolves a host name for Diagnose; the host's resolver when nil.
	Lookup func(ctx context.Context, host string) ([]string, error)
}

// New returns a service with real network probes.
func New(commandRunner runner.Runner, cfg Config) Service {
	return Service{Runner: commandRunner, Config: cfg, Dial: dialProbe, HTTPProbe: httpProbe, Timeout: 5 * time.Second}
}

func (s Service) socket() string { return filepath.Join(s.Config.StateDir, "gateway.sock") }

// stateFileName is the saved state inside the state directory.
const stateFileName = "gateway.json"

func (s Service) stateFile() string {
	return filepath.Join(s.Config.StateDir, stateFileName)
}

func (s Service) socksAddress() string {
	return net.JoinHostPort(s.Config.BridgeAddress, strconv.Itoa(s.Config.SocksPort))
}

func (s Service) databaseForwardAddress() string {
	if s.Config.BridgeAddress == "" || s.Config.DatabasePort <= 0 {
		return ""
	}
	return net.JoinHostPort(s.Config.BridgeAddress, strconv.Itoa(s.Config.DatabasePort))
}

func (s Service) socksURL() string { return "socks5://" + s.socksAddress() }

// Status reports the current mode without changing anything.
func (s Service) Status(ctx context.Context) Status {
	return s.StatusFor(ctx, s.defaultRequirements())
}

// Mode probes the routes like Status but skips the registry address lookup on
// the gateway host, which only guest provisioning needs.
func (s Service) Mode(ctx context.Context) string {
	return s.probeStatus(ctx, s.defaultRequirements(), false).Mode
}

// GuestEnvironment is what provisioning writes into machine.env so guests use
// the right addresses: nothing special in direct mode, bridge addresses in
// forward mode.
func (s Service) GuestEnvironment(status Status) map[string]string {
	env := map[string]string{"SOMEWHERE_NETWORK_MODE": status.Mode}
	if status.Mode == ModeForward {
		env["SOMEWHERE_SOCKS_PROXY"] = s.socksAddress()
		if s.Config.DatabaseHost != "" && s.Config.DatabasePort > 0 {
			env["SOMEWHERE_DB_HOST"] = s.Config.BridgeAddress
			env["SOMEWHERE_DB_PORT"] = strconv.Itoa(s.Config.DatabasePort)
		}
		// Both halves must be present: provisioning appends this verbatim to
		// /etc/hosts, where an address with no name is a malformed entry.
		if host := registryHost(s.Config.RegistryProbeURL); status.RegistryAddress != "" && host != "" {
			env["SOMEWHERE_HOSTS_EXTRA"] = status.RegistryAddress + " " + host
		}
	} else {
		env["SOMEWHERE_SOCKS_PROXY"] = ""
	}
	return env
}
