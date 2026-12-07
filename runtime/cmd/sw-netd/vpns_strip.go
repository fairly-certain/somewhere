package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere-net/pkg/driver/openvpn"
	"github.com/fairly-certain/somewhere-net/pkg/driver/wireguard"
)

var ovpnSecretBlockKeys = map[string]string{
	"key":                  openvpn.SecretKeyPrivateKey,
	"pkcs12":               openvpn.SecretKeyPKCS12,
	"tls-auth":             openvpn.SecretKeyTLSAuth,
	"tls-crypt":            openvpn.SecretKeyTLSCrypt,
	"tls-crypt-v2":         openvpn.SecretKeyTLSCryptV2,
	"secret":               openvpn.SecretKeyStaticKey,
	"auth-user-pass":       "",
	"http-proxy-user-pass": "",
}

var ovpnStrippedSecretDirectives = map[string]bool{
	"auth-user-pass":       true,
	"http-proxy-user-pass": true,
	"askpass":              true,
	"key":                  true,
	"pkcs12":               true,
	"tls-auth":             true,
	"tls-crypt":            true,
	"tls-crypt-v2":         true,
	"secret":               true,
}

func stripWireGuardConfig(
	raw string,
	endpoint *string,
	mtu *int,
	routes *[]netip.Prefix,
	dnsAddrs *[]netip.Addr,
	domains *[]string,
	configMap map[string]any,
	secretVals map[string][]byte,
) error {
	section := ""
	var localAddrs []string
	var allowedIPs []netip.Prefix
	var peerPubKey string
	var keepalive, listenPort int

	for idx, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if hashIdx := strings.IndexAny(line, "#;"); hashIdx >= 0 {
			line = strings.TrimSpace(line[:hashIdx])
			if line == "" {
				continue
			}
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return fmt.Errorf("invalid wireguard config line %d", idx+1)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])

		switch key {
		case "preup", "postup", "predown", "postdown", "saveconfig":
			continue
		}

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				if val != "" {
					secretVals[wireguard.SecretKeyPrivate] = []byte(val)
				}
			case "address":
				localAddrs = append(localAddrs, splitCSV(val)...)
			case "dns":
				for _, part := range splitCSV(val) {
					if addr, err := netip.ParseAddr(part); err == nil {
						*dnsAddrs = appendUniqueAddr(*dnsAddrs, addr.Unmap())
					} else if part != "" {
						*domains = appendUniqueStr(*domains, part)
					}
				}
			case "mtu":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && *mtu == 0 {
					*mtu = n
				}
			case "listenport":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
					listenPort = n
				}
			}
		case "peer":
			switch key {
			case "publickey":
				peerPubKey = val
			case "presharedkey":
				if val != "" {
					secretVals[wireguard.SecretKeyPreshared] = []byte(val)
				}
			case "allowedips":
				for _, part := range splitCSV(val) {
					if pfx, err := netip.ParsePrefix(part); err == nil {
						allowedIPs = append(allowedIPs, pfx.Masked())
					}
				}
			case "endpoint":
				if val != "" && *endpoint == "" {
					*endpoint = val
				}
			case "persistentkeepalive":
				if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
					keepalive = n
				}
			}
		}
	}

	if len(localAddrs) > 0 {
		configMap["local_addresses"] = localAddrs
		configMap["address"] = strings.Join(localAddrs, ",")
	}
	if peerPubKey != "" {
		configMap["peer_public_key"] = peerPubKey
	}
	for _, pfx := range allowedIPs {
		*routes = appendUniquePrefix(*routes, pfx)
	}
	if len(*routes) > 0 {
		strs := make([]string, 0, len(*routes))
		for _, pfx := range *routes {
			strs = append(strs, pfx.String())
		}
		configMap["allowed_ips"] = strs
	}
	if len(*dnsAddrs) > 0 {
		strs := make([]string, 0, len(*dnsAddrs))
		for _, a := range *dnsAddrs {
			strs = append(strs, a.String())
		}
		configMap["dns_servers"] = strs
	}
	if *mtu > 0 {
		configMap["mtu"] = *mtu
	}
	if keepalive > 0 {
		configMap["persistent_keepalive"] = keepalive
	}
	if listenPort > 0 {
		configMap["listen_port"] = listenPort
	}
	return nil
}

// stripOpenVPNSecrets removes inline secret blocks (<key>, <pkcs12>, <tls-auth>,
// <tls-crypt>, <tls-crypt-v2>, <secret>, <auth-user-pass>, <http-proxy-user-pass>)
// and credential directive lines from raw .ovpn text, storing extracted secret
// material into secretVals for RAM-only use.
func stripOpenVPNSecrets(raw string, secretVals map[string][]byte) string {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines))

	var (
		inSecretTag string
		secretKey   string
		blockBuf    []string
	)

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)

		if inSecretTag != "" {
			if lower == "</"+inSecretTag+">" {
				body := strings.TrimSpace(strings.Join(blockBuf, "\n"))
				if body != "" && secretKey != "" {
					secretVals[secretKey] = []byte(body)
				}
				inSecretTag = ""
				secretKey = ""
				blockBuf = nil
				continue
			}
			blockBuf = append(blockBuf, line)
			continue
		}

		if strings.HasPrefix(lower, "<") && strings.HasSuffix(lower, ">") && !strings.HasPrefix(lower, "</") {
			tag := lower[1 : len(lower)-1]
			if sk, isSecret := ovpnSecretBlockKeys[tag]; isSecret {
				inSecretTag = tag
				secretKey = sk
				blockBuf = nil
				continue
			}
		}

		fields := strings.Fields(trimmed)
		if len(fields) > 0 {
			dir := strings.ToLower(fields[0])
			if ovpnStrippedSecretDirectives[dir] {
				continue
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func appendUniquePrefix(dst []netip.Prefix, pfx netip.Prefix) []netip.Prefix {
	for _, cur := range dst {
		if cur == pfx {
			return dst
		}
	}
	return append(dst, pfx)
}

func appendUniqueAddr(dst []netip.Addr, addr netip.Addr) []netip.Addr {
	for _, cur := range dst {
		if cur == addr {
			return dst
		}
	}
	return append(dst, addr)
}

func appendUniqueStr(dst []string, s string) []string {
	for _, cur := range dst {
		if strings.EqualFold(cur, s) {
			return dst
		}
	}
	return append(dst, s)
}
