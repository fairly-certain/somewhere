package native

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

// ProfileFiles are the cloud gateway's profile files that the Mac needs. Each is
// secret except client.conf and gateway.json, and all are written with mode 0600.
var ProfileFiles = []string{"ca.crt", "cert.crt", "key.key", "ta.key", "client.conf", "gateway.json"}

// MacProfile rewrites the cloud gateway's checked client.conf for the root helper:
// file paths point into dir, and the tunnel device, routes and log are left to the
// helper. Directives outside the gateway's own output are refused, as the gateway
// refuses unknown directives in an imported profile.
func MacProfile(conf []byte, dir string) ([]byte, error) {
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\"'\\") {
		return nil, errors.New("the profile folder must be an absolute path without spaces or quotes")
	}
	path := func(p string) (string, error) {
		name, ok := strings.CutPrefix(p, workvpn.Directory+"/")
		if !ok || !slices.Contains(ProfileFiles, name) {
			return "", fmt.Errorf("unexpected profile path %q", p)
		}
		return filepath.Join(dir, name), nil
	}
	var lines []string
	for line := range strings.Lines(string(conf)) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "ca", "cert", "key", "tls-auth":
			if len(fields) < 2 {
				return nil, fmt.Errorf("%s has no file", fields[0])
			}
			p, err := path(fields[1])
			if err != nil {
				return nil, err
			}
			fields[1] = p
			lines = append(lines, strings.Join(fields, " "))
		case "dev", "dev-type", "log", "route":
			// The helper names the utun and adds scoped routes; its output is the log.
		case "verb":
			// Connection progress, never credentials, goes to the helper's terminal.
			lines = append(lines, "verb 3")
		case "remote", "nobind", "persist-key", "pull", "tls-client", "remote-cert-tls", "auth", "cipher",
			"reneg-sec", "resolv-retry", "tls-cipher", "tls-version-min", "route-nopull", "auth-user-pass",
			"auth-nocache", "auth-retry", "data-ciphers", "data-ciphers-fallback":
			lines = append(lines, strings.Join(fields, " "))
		default:
			return nil, fmt.Errorf("unexpected directive %q in the gateway's profile", fields[0])
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

// Hostname is the native gateway's tailnet name, distinct from the computer's own client.
const Hostname = "forge-gateway"

// SyntheticPrefix is the native gateway's synthetic prefix, apart from the cloud gateway's.
const SyntheticPrefix = "198.19.0.0/16"

// StateDir is the native gateway's state folder under home: its node identity, address
// book, connection intent and control socket, with the profile in ProfileDir.
func StateDir(home string) string {
	return filepath.Join(home, ".local", "state", "somewhere", "vpn-native")
}

// ProfileDir is where forge vpn setup keeps the profile, helper.json and settings.json.
func ProfileDir(home string) string { return filepath.Join(StateDir(home), "profile") }

// Configs builds the helper configuration and the native settings from the cloud
// gateway's configuration. Its work routes, which already cover its DNS server, become
// the tunnel's scoped routes.
func Configs(gateway workvpn.Config, installDir, stateDir string, clientUID int) (helper.Config, Settings, error) {
	if err := gateway.Validate(); err != nil {
		return helper.Config{}, Settings{}, err
	}
	h := helper.Config{
		OpenVPN:    filepath.Join(installDir, "openvpn"),
		Profile:    filepath.Join(installDir, "client.conf"),
		Routes:     slices.Clone(gateway.Routes),
		ClientUID:  clientUID,
		Socket:     helper.DefaultSocket,
		Management: "/var/run/sw-vpn-management.sock",
	}
	gateway.SyntheticPrefix = SyntheticPrefix
	s := Settings{Hostname: Hostname, StateDir: stateDir, Helper: helper.DefaultSocket, Gateway: gateway}
	if err := h.Validate(); err != nil {
		return helper.Config{}, Settings{}, err
	}
	return h, s, gateway.Validate()
}
