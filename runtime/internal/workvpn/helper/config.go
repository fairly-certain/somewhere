package helper

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
)

// DefaultSocket is where the helper listens unless its configuration says otherwise.
const DefaultSocket = "/var/run/sw-vpn-helper.sock"

// Config is the helper's root-owned configuration. Every path in it is run or read as
// root, so each must be owned by root and writable by no one else.
type Config struct {
	// OpenVPN is the openvpn binary.
	OpenVPN string `json:"openvpn"`
	// Profile is the OpenVPN client profile. The helper adds the tunnel, management and
	// no-route options itself.
	Profile string `json:"profile"`
	// Routes are the prefixes sent through the tunnel: the work hosts and the VPN DNS server.
	Routes []string `json:"routes"`
	// ClientUID is the one user, besides root, allowed to use the helper and OpenVPN's
	// management socket.
	ClientUID int `json:"client_uid"`
	// Socket is the helper's own socket. Management is OpenVPN's.
	Socket     string `json:"socket"`
	Management string `json:"management"`
}

// Prefixes parses Routes.
func (c Config) Prefixes() ([]netip.Prefix, error) {
	if len(c.Routes) == 0 {
		return nil, errors.New("routes must list at least one prefix")
	}
	prefixes := make([]netip.Prefix, 0, len(c.Routes))
	for _, route := range c.Routes {
		prefix, err := netip.ParsePrefix(route)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 8 {
			return nil, fmt.Errorf("route %q must be a masked IPv4 prefix of /8 or longer", route)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// Validate checks the values without touching the file system.
func (c Config) Validate() error {
	for name, path := range map[string]string{"openvpn": c.OpenVPN, "profile": c.Profile, "socket": c.Socket, "management": c.Management} {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("%s must be an absolute path", name)
		}
	}
	if c.Socket == c.Management {
		return errors.New("socket and management must differ")
	}
	if c.ClientUID <= 0 {
		return errors.New("client_uid must name a non-root user")
	}
	_, err := c.Prefixes()
	return err
}

// LoadConfig reads the configuration and checks that it, the binary and the profile
// are root-owned and writable by root alone.
func LoadConfig(path string) (Config, error) {
	if err := rootOwned(path); err != nil {
		return Config{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	c := Config{Socket: DefaultSocket}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("invalid helper configuration: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	for _, p := range []string{c.OpenVPN, c.Profile} {
		if err := rootOwned(p); err != nil {
			return Config{}, err
		}
	}
	return c, nil
}

// rootOwned refuses a file, or its directory, that a non-root user could replace.
func rootOwned(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	for _, p := range []string{resolved, filepath.Dir(resolved)} {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s must be owned by root and writable by root alone", p)
		}
	}
	return nil
}
