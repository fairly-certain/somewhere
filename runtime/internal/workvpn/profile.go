package workvpn

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Bundle transports a closed Viscosity/OpenVPN profile and explicit work inventory through SSH stdin.
type Bundle struct {
	Config Config            `json:"config"`
	Files  map[string][]byte `json:"files"`
}

// ReadBundle imports only the named profile files; it never reads saved login passwords.
func ReadBundle(directory string, c Config) (Bundle, error) {
	b := Bundle{Config: c, Files: map[string][]byte{}}
	if err := c.Validate(); err != nil {
		return b, err
	}
	for _, name := range []string{"config.conf", "ca.crt", "cert.crt", "key.key", "ta.key"} {
		data, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			return b, err
		}
		if len(data) == 0 || len(data) > 1<<20 {
			return b, errors.New("VPN profile file is empty or too large")
		}
		b.Files[name] = data
	}
	_, err := b.OpenVPNConfig()
	return b, err
}

// OpenVPNConfig admits only this trial's known profile directives, excluding embedded executable hooks.
func (b Bundle) OpenVPNConfig() (string, error) {
	if err := b.Config.Validate(); err != nil {
		return "", err
	}
	for _, name := range []string{"config.conf", "ca.crt", "cert.crt", "key.key", "ta.key"} {
		if len(b.Files[name]) == 0 {
			return "", fmt.Errorf("profile is missing %s", name)
		}
	}
	var lines []string
	remote := false
	required := map[string]bool{"ca": false, "cert": false, "key": false, "tls-auth": false, "remote-cert-tls": false}
	for _, line := range strings.Split(string(b.Files["config.conf"]), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		key := fields[0]
		if _, needed := required[key]; needed {
			if required[key] {
				return "", errors.New("duplicate authentication directive in profile")
			}
			required[key] = true
		}
		switch key {
		case "remote":
			if len(fields) != 4 || fields[3] != "udp" || strings.ContainsAny(fields[1], "/\\\"'") {
				return "", errors.New("trial requires an explicit UDP VPN remote host and port")
			}
			port, err := strconv.Atoi(fields[2])
			if err != nil || port < 1 || port > 65535 {
				return "", errors.New("invalid VPN remote port")
			}
			remote = true
			lines = append(lines, line)
		case "ca", "cert", "key":
			expected := map[string]string{"ca": "ca.crt", "cert": "cert.crt", "key": "key.key"}[key]
			if len(fields) != 2 || fields[1] != expected {
				return "", errors.New("trial profile must reference its local certificate and key files")
			}
			lines = append(lines, key+" "+Directory+"/"+expected)
		case "tls-auth":
			if len(fields) != 3 || fields[1] != "ta.key" || fields[2] != "1" {
				return "", errors.New("trial requires ta.key with client direction 1")
			}
			lines = append(lines, "tls-auth "+Directory+"/ta.key 1")
		case "nobind", "persist-key", "pull", "tls-client":
			if len(fields) != 1 {
				return "", errors.New("unsupported profile option arguments")
			}
			lines = append(lines, line)
		case "remote-cert-tls", "auth", "cipher", "reneg-sec", "resolv-retry", "tls-cipher", "tls-version-min":
			expected := map[string]string{"remote-cert-tls": "server", "auth": "SHA512", "cipher": "AES-256-CBC", "reneg-sec": "0", "resolv-retry": "infinite", "tls-cipher": "TLS-DHE-RSA-WITH-AES-256-GCM-SHA384", "tls-version-min": "1.2"}[key]
			if len(fields) != 2 || fields[1] != expected {
				return "", fmt.Errorf("unsupported %s setting in trial profile", key)
			}
			if strings.ContainsAny(line, "\x00\r") {
				return "", errors.New("invalid profile characters")
			}
			lines = append(lines, line)
		case "dev", "redirect-gateway", "persist-tun", "route", "route-nopull", "pull-filter", "auth-user-pass", "verb":
			// Forge owns interface naming, routing, credentials and log suppression.
		default:
			return "", fmt.Errorf("unsupported profile directive %q requires review", key)
		}
	}
	for key, present := range required {
		if !present {
			return "", fmt.Errorf("profile requires %s", key)
		}
	}
	if !remote {
		return "", errors.New("profile has no VPN server")
	}
	lines = append(lines, "dev "+Interface, "dev-type tun", "route-nopull", "auth-user-pass", "auth-nocache", "auth-retry interact", "data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC", "data-ciphers-fallback AES-256-CBC", "verb 0", "log /dev/null")
	for _, value := range b.Config.Routes {
		p := netip.MustParsePrefix(value)
		bits := p.Bits()
		mask := net.IP(net.CIDRMask(bits, 32)).String()
		lines = append(lines, fmt.Sprintf("route %s %s vpn_gateway", p.Addr(), mask))
	}
	return strings.Join(lines, "\n") + "\n", nil
}
