package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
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

var ovpnDisallowedDirectives = map[string]bool{
	"script-security":       true,
	"up":                    true,
	"down":                  true,
	"route-up":              true,
	"route-pre-down":        true,
	"ipchange":              true,
	"client-connect":        true,
	"client-disconnect":     true,
	"learn-address":         true,
	"auth-user-pass-verify": true,
	"tls-verify":            true,
	"plugin":                true,
	"management":            true,
	"log":                   true,
	"log-append":            true,
	"status":                true,
	"writepid":              true,
	"cd":                    true,
	"chroot":                true,
	"daemon":                true,
	"verb":                  true,
	"dhcp-option":           true,
	"redirect-gateway":      true,
	"askpass":               true,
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
	peerSections := 0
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
			if section == "peer" {
				peerSections++
				if peerSections > 1 {
					return driver.NewError(
						driver.ReasonInvalidArgument,
						"wireguard config contains multiple [Peer] sections; only a single [Peer] is supported",
						"provide a WireGuard configuration with a single [Peer] section",
					)
				}
			}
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
			return driver.NewError(
				driver.ReasonPolicyDenied,
				fmt.Sprintf("wireguard lifecycle hook %q is prohibited", key),
				"remove lifecycle hooks from WireGuard configuration",
			)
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
					} else if dom := normalizeDNSSearchDomain(part); dom != "" {
						*domains = appendUniqueStr(*domains, dom)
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
					if pfx, err := parsePrefixOrAddr(part); err == nil {
						allowedIPs = append(allowedIPs, pfx)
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

// stripOpenVPNSecrets removes comments, disallowed hooks, inline secret blocks, and
// external credential file directives from raw .ovpn text, inlining referenced public
// cert files (ca/cert) and storing extracted secret material into secretVals for RAM-only use.
func stripOpenVPNSecrets(raw, baseDir string, secretVals map[string][]byte) (string, error) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines))

	var (
		inSecretTag string
		inPublicTag string
		secretKey   string
		blockBuf    []string
	)

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		if inSecretTag != "" {
			if closeTag, isClose := parseOVPNCloseTag(trimmed); isClose && closeTag == inSecretTag {
				storeOVPNSecretBlock(inSecretTag, secretKey, blockBuf, secretVals, &out)
				inSecretTag = ""
				secretKey = ""
				blockBuf = nil
				continue
			}
			blockBuf = append(blockBuf, line)
			continue
		}

		if inPublicTag != "" {
			if closeTag, isClose := parseOVPNCloseTag(trimmed); isClose && closeTag == inPublicTag {
				out = append(out, "</"+inPublicTag+">")
				inPublicTag = ""
				continue
			}
			out = append(out, line)
			continue
		}

		cleaned := stripOVPNInlineComment(trimmed)
		if cleaned == "" {
			continue
		}

		if openTag, isOpen := parseOVPNOpenTag(cleaned); isOpen {
			if sk, isSecret := ovpnSecretBlockKeys[openTag]; isSecret {
				inSecretTag = openTag
				secretKey = sk
				blockBuf = nil
				continue
			}
			inPublicTag = openTag
			out = append(out, "<"+openTag+">")
			continue
		}

		fields := strings.Fields(cleaned)
		if len(fields) == 0 {
			continue
		}
		dir := strings.ToLower(fields[0])
		if ovpnDisallowedDirectives[dir] {
			continue
		}

		switch dir {
		case "auth-user-pass":
			if len(fields) >= 2 && !isOVPNInlineSentinel(fields[1]) {
				extractSafeOVPNAuthFile(fields[1], baseDir, secretVals)
			}
			out = append(out, "auth-user-pass")
			continue
		case "http-proxy-user-pass":
			continue
		case "ca", "cert":
			if len(fields) >= 2 && !isOVPNInlineSentinel(fields[1]) {
				inlined, err := inlinePublicOVPNFile(dir, fields[1], baseDir)
				if err != nil {
					return "", err
				}
				out = append(out, inlined)
			}
			continue
		case "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret":
			if dir == "tls-auth" && len(fields) >= 3 {
				out = append(out, "key-direction "+fields[2])
			}
			if len(fields) >= 2 && !isOVPNInlineSentinel(fields[1]) {
				if err := extractSecretOVPNFile(dir, fields[1], baseDir, secretVals); err != nil {
					return "", err
				}
			}
			continue
		}

		out = append(out, cleaned)
	}

	if inSecretTag != "" {
		return "", driver.NewError(
			driver.ReasonInvalidArgument,
			fmt.Sprintf("unclosed <%s> block in openvpn config", inSecretTag),
			"close every inline block in the OpenVPN configuration",
		)
	}
	if inPublicTag != "" {
		return "", driver.NewError(
			driver.ReasonInvalidArgument,
			fmt.Sprintf("unclosed <%s> block in openvpn config", inPublicTag),
			"close every inline block in the OpenVPN configuration",
		)
	}

	return strings.Join(out, "\n"), nil
}

func storeOVPNSecretBlock(tag, secretKey string, blockBuf []string, secretVals map[string][]byte, out *[]string) {
	if tag == "auth-user-pass" {
		var nonEmpty []string
		for _, l := range blockBuf {
			if t := strings.TrimSpace(l); t != "" {
				nonEmpty = append(nonEmpty, t)
			}
		}
		if len(nonEmpty) >= 1 {
			secretVals[openvpn.SecretKeyUsername] = []byte(nonEmpty[0])
		}
		if len(nonEmpty) >= 2 {
			secretVals[openvpn.SecretKeyPassword] = []byte(nonEmpty[1])
		}
		*out = append(*out, "auth-user-pass")
		return
	}
	body := strings.TrimSpace(strings.Join(blockBuf, "\n"))
	if body != "" && secretKey != "" {
		secretVals[secretKey] = []byte(body)
	}
}

func parseOVPNOpenTag(trimmed string) (string, bool) {
	if !strings.HasPrefix(trimmed, "<") || !strings.HasSuffix(trimmed, ">") {
		return "", false
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	if inner == "" || strings.HasPrefix(inner, "/") {
		return "", false
	}
	return strings.ToLower(inner), true
}

func parseOVPNCloseTag(trimmed string) (string, bool) {
	if !strings.HasPrefix(trimmed, "<") || !strings.HasSuffix(trimmed, ">") {
		return "", false
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	if !strings.HasPrefix(inner, "/") {
		return "", false
	}
	tag := strings.ToLower(strings.TrimSpace(inner[1:]))
	if tag == "" {
		return "", false
	}
	return tag, true
}

func isOVPNInlineSentinel(rawArg string) bool {
	return strings.EqualFold(strings.Trim(strings.TrimSpace(rawArg), `"'`), "[[INLINE]]")
}

func stripOVPNInlineComment(line string) string {
	var inSingle, inDouble, escaped bool
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && (ch == '#' || ch == ';') {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func extractSafeOVPNAuthFile(rawArg, baseDir string, secretVals map[string][]byte) {
	if strings.TrimSpace(baseDir) == "" {
		return
	}
	refPath := resolveOVPNRefPath(rawArg, baseDir)
	if refPath == "" {
		return
	}
	absBase, err := filepath.EvalSymlinks(filepath.Clean(baseDir))
	if err != nil {
		return
	}
	absRef, err := filepath.EvalSymlinks(filepath.Clean(refPath))
	if err != nil {
		return
	}
	rel, err := filepath.Rel(absBase, absRef)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return
	}
	_ = loadLegacyAuthFile(absRef, secretVals)
}

func resolveOVPNRefPath(rawArg, baseDir string) string {
	p := strings.Trim(strings.TrimSpace(rawArg), `"'`)
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) && baseDir != "" {
		return filepath.Join(baseDir, p)
	}
	return filepath.Clean(p)
}

func inlinePublicOVPNFile(tag, rawArg, baseDir string) (string, error) {
	refPath := resolveOVPNRefPath(rawArg, baseDir)
	if refPath == "" {
		return "", driver.NewError(driver.ReasonInvalidArgument, fmt.Sprintf("empty %s file reference in openvpn config", tag), "")
	}
	data, err := os.ReadFile(filepath.Clean(refPath)) // #nosec G304 -- non-root legacy openvpn config file reference
	if err != nil {
		return "", fmt.Errorf("read openvpn %s file %q: %w", tag, refPath, err)
	}
	body := strings.TrimSpace(strings.ReplaceAll(string(data), "\r\n", "\n"))
	return "<" + tag + ">\n" + body + "\n</" + tag + ">", nil
}

func extractSecretOVPNFile(dir, rawArg, baseDir string, secretVals map[string][]byte) error {
	refPath := resolveOVPNRefPath(rawArg, baseDir)
	if refPath == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Clean(refPath)) // #nosec G304 -- non-root legacy openvpn secret file reference
	defer clear(data)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && baseDir == "" {
			return nil
		}
		return fmt.Errorf("read openvpn %s file %q: %w", dir, refPath, err)
	}
	body := strings.TrimSpace(strings.ReplaceAll(string(data), "\r\n", "\n"))
	if sk := ovpnSecretBlockKeys[dir]; sk != "" && body != "" {
		secretVals[sk] = []byte(body)
	}
	return nil
}
