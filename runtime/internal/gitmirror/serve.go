package gitmirror

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
)

// Unit is the systemd user unit that serves the mirrors to guests.
const Unit = "sw-git-mirror.service"

// Port is the Git protocol's port.
const Port = 9418

// Serve is how the host serves Root to guests: git daemon, upload-pack only,
// listening on the Forge bridge address alone, with every request checked by
// the access hook against the Forge network.
type Serve struct {
	Git     string
	Forge   string
	Root    string
	Address string
}

// Network is the Forge network the bridge address belongs to: the runtime gives
// every Forge network a /24.
func (s Serve) Network() (string, error) {
	ip := net.ParseIP(s.Address).To4()
	if ip == nil {
		return "", errors.New("the Forge bridge address must be an IPv4 address; set firecracker.host_address")
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}).String(), nil
}

// UnitText renders the unit. Paths are refused rather than escaped when systemd
// or the shell that runs the access hook would read them differently.
func (s Serve) UnitText() (string, error) {
	network, err := s.Network()
	if err != nil {
		return "", err
	}
	for _, path := range []string{s.Git, s.Forge, s.Root} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, " \t\r\n\"'\\%$`;&|<>()*?[]#~=") {
			return "", fmt.Errorf("cannot serve mirrors with the path %q: it must be absolute and plain", path)
		}
	}
	hook := fmt.Sprintf("%s host mirror admit --network %s", s.Forge, network)
	return fmt.Sprintf(`[Unit]
Description=Forge Git mirrors, read-only, for guests on the Forge bridge
After=network.target
# The bridge exists only while the Forge runtime's network is up; keep retrying.
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=GIT_CONFIG_NOSYSTEM=1
Environment=GIT_CONFIG_GLOBAL=/dev/null
ExecStart=%s daemon --reuseaddr --export-all --base-path=%s --listen=%s --port=%d --max-connections=32 --init-timeout=30 --timeout=600 --disable=receive-pack --forbid-override=receive-pack --disable=upload-archive --forbid-override=upload-archive "--access-hook=%s" %s
Restart=always
RestartSec=15
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
`, s.Git, s.Root, s.Address, Port, hook, s.Root), nil
}

// Admit is the access hook's decision: upload-pack only, from an address on the
// Forge network. git daemon passes the service, the path, the host name, the
// canonical host name, the client address and its port.
func Admit(network string, args []string) error {
	_, allowed, err := net.ParseCIDR(network)
	if err != nil {
		return fmt.Errorf("invalid Forge network %q", network) //nolint:gocritic // debt(cause): drops the ParseCIDR error of the Forge network
	}
	if len(args) < 5 {
		return errors.New("the access hook needs git daemon's service, path, host names and client address")
	}
	if args[0] != "upload-pack" {
		return fmt.Errorf("the mirrors are read-only; %s is refused", args[0])
	}
	client := net.ParseIP(args[4])
	if client == nil || !allowed.Contains(client) {
		return fmt.Errorf("client %s is not on the Forge network %s", args[4], network)
	}
	return nil
}
