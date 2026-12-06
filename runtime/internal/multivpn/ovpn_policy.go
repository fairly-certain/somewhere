package multivpn

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// MaxOVPNConfigBytes bounds inline `.ovpn` payloads accepted by the helper.
const MaxOVPNConfigBytes = 256 << 10

// ErrOVPNDirectiveDenied is returned when an `.ovpn` contains a directive or argument
// outside the root helper's strict allowlist.
var ErrOVPNDirectiveDenied = errors.New("SW_VPN_OVPN_DIRECTIVE_DENIED")

// protectedRoutePrefixes are ranges that non-full-tunnel OpenVPN configs must never
// hijack: default routes, Tailscale CGNAT, and Somewhere's synthetic IPv4 pool.
var protectedRoutePrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
}

// allowedOVPNBlocks enumerates inline XML-like blocks permitted inside an `.ovpn`.
var allowedOVPNBlocks = map[string]bool{
	"ca":               true,
	"cert":             true,
	"key":              true,
	"tls-auth":         true,
	"tls-crypt":        true,
	"tls-crypt-v2":     true,
	"extra-certs":      true,
	"peer-fingerprint": true,
	"pkcs12":           true,
	"connection":       true,
}

// allowedOVPNDirectives enumerates every OpenVPN directive the root helper permits.
// Anything not listed here (including script-security, up, down, plugin, management*,
// config, cd, chroot, daemon, log*, status, writepid, dev-node, tmp-dir, setenv*,
// ignore-unknown-option, etc.) is rejected.
var allowedOVPNDirectives = map[string]bool{
	"client":                true,
	"dev":                   true,
	"dev-type":              true,
	"proto":                 true,
	"remote":                true,
	"remote-random":         true,
	"port":                  true,
	"nobind":                true,
	"resolv-retry":          true,
	"persist-key":           true,
	"persist-tun":           true,
	"persist-local-ip":      true,
	"persist-remote-ip":     true,
	"cipher":                true,
	"data-ciphers":          true,
	"data-ciphers-fallback": true,
	"providers":             true,
	"auth":                  true,
	"auth-user-pass":        true,
	"auth-nocache":          true,
	"auth-retry":            true,
	"remote-cert-tls":       true,
	"remote-cert-eku":       true,
	"remote-cert-ku":        true,
	"verify-x509-name":      true,
	"tls-client":            true,
	"tls-version-min":       true,
	"tls-cipher":            true,
	"tls-ciphersuites":      true,
	"tls-cert-profile":      true,
	"key-direction":         true,
	"compress":              true,
	"allow-compression":     true,
	"comp-lzo":              true,
	"verb":                  true,
	"mute":                  true,
	"reneg-sec":             true,
	"ping":                  true,
	"ping-restart":          true,
	"ping-exit":             true,
	"keepalive":             true,
	"mssfix":                true,
	"tun-mtu":               true,
	"fragment":              true,
	"sndbuf":                true,
	"rcvbuf":                true,
	"topology":              true,
	"pull":                  true,
	"route-nopull":          true,
	"pull-filter":           true,
	"route":                 true,
	"static-challenge":      true,
	"push-peer-info":        true,
	"server-poll-timeout":   true,
	"connect-timeout":       true,
	"connect-retry":         true,
	"connect-retry-max":     true,
	"explicit-exit-notify":  true,
	"float":                 true,
	"tls-timeout":           true,
	"hand-window":           true,
	"route-delay":           true,
	"ncp-ciphers":           true,
	"ncp-disable":           true,
	"ns-cert-type":          true,
	// Mode-gated directives (validated & stripped in split_gateway / proxy_only):
	"redirect-gateway":  true,
	"redirect-private":  true,
	"block-outside-dns": true,
	"dhcp-option":       true,
}

// importStrippableDirectives are harmless common directives stripped during user-facing
// `.ovpn` import (with an explanatory note) so real corporate `.ovpn` files don't hit dead ends,
// while the root helper itself still strictly rejects them if sent raw over the socket.
var importStrippableDirectives = map[string]bool{
	"script-security":       true,
	"up":                    true,
	"down":                  true,
	"route-up":              true,
	"route-pre-down":        true,
	"redirect-gateway":      true,
	"redirect-private":      true,
	"block-outside-dns":     true,
	"dhcp-option":           true,
	"setenv":                true,
	"setenv-safe":           true,
	"ignore-unknown-option": true,
	"verb":                  true,
	"mute":                  true,
}

// inlineableCryptoDirectives map OpenVPN file-path directives to their inline block tag
// when importing a local `.ovpn` file with companion PEM/key files on disk.
var inlineableCryptoDirectives = map[string]string{
	"ca":           "ca",
	"cert":         "cert",
	"key":          "key",
	"tls-auth":     "tls-auth",
	"tls-crypt":    "tls-crypt",
	"tls-crypt-v2": "tls-crypt-v2",
	"extra-certs":  "extra-certs",
}

// OVPNPolicyResult holds the validated, normalized `.ovpn` text and any stripped notices.
type OVPNPolicyResult struct {
	Normalized string
	Stripped   []string
	HasLegacy  bool
}

// ValidateAndNormalizeOVPN parses raw `.ovpn` text through the root helper's strict
// allowlist (including inside `<connection>` blocks) and re-serializes it according to
// routingMode. It refuses any directive outside the allowlist, any file-path argument on
// crypto/auth directives, any non-tun `dev` setting, and any hijack/overlapping routes in
// non-full-tunnel modes.
func ValidateAndNormalizeOVPN(raw, routingMode string) (OVPNPolicyResult, error) {
	if len(raw) > MaxOVPNConfigBytes {
		return OVPNPolicyResult{}, fmt.Errorf("%w: config exceeds %d byte limit", ErrOVPNDirectiveDenied, MaxOVPNConfigBytes)
	}
	mode, err := NormalizeRoutingMode(routingMode)
	if err != nil {
		return OVPNPolicyResult{}, err
	}
	var out []string
	var stripped []string
	var activeBlock string
	var hasLegacy bool

	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		if len(rawLine) > 255 {
			return OVPNPolicyResult{}, fmt.Errorf("%w: line %d exceeds OpenVPN 255-byte OPTION_LINE_SIZE limit", ErrOVPNDirectiveDenied, lineNo)
		}
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			if activeBlock != "" && activeBlock != "connection" {
				out = append(out, rawLine)
			}
			continue
		}

		if activeBlock != "" {
			if trimmed == "</"+activeBlock+">" {
				out = append(out, "</"+activeBlock+">")
				activeBlock = ""
				continue
			}
			if activeBlock != "connection" {
				// Prevent OpenVPN prefix-match close-tag desync (e.g. `</ca>x`) and arbitrary directive smuggling.
				if strings.HasPrefix(trimmed, "<") {
					return OVPNPolicyResult{}, fmt.Errorf("%w: unexpected tag-like line inside <%s> on line %d", ErrOVPNDirectiveDenied, activeBlock, lineNo)
				}
				if !isValidCryptoBlockLine(trimmed) {
					return OVPNPolicyResult{}, fmt.Errorf("%w: invalid non-PEM/base64 content inside <%s> on line %d", ErrOVPNDirectiveDenied, activeBlock, lineNo)
				}
				out = append(out, rawLine)
				continue
			}
			// Inside <connection>: recursively validate every directive against the same allowlist!
			checked, note, legacy, dErr := validateOVPNDirective(trimmed, lineNo, mode, true)
			if dErr != nil {
				return OVPNPolicyResult{}, dErr
			}
			if legacy {
				hasLegacy = true
			}
			if note != "" {
				stripped = append(stripped, note)
				continue
			}
			if checked != "" {
				out = append(out, "  "+checked)
			}
			continue
		}

		// Opening inline block tag: `<name>`
		if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") && !strings.HasPrefix(trimmed, "</") {
			tag := strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			if !allowedOVPNBlocks[tag] {
				return OVPNPolicyResult{}, fmt.Errorf("%w: inline block <%s> on line %d is not permitted", ErrOVPNDirectiveDenied, tag, lineNo)
			}
			activeBlock = tag
			out = append(out, "<"+tag+">")
			continue
		}

		checked, note, legacy, dErr := validateOVPNDirective(trimmed, lineNo, mode, false)
		if dErr != nil {
			return OVPNPolicyResult{}, dErr
		}
		if legacy {
			hasLegacy = true
		}
		if note != "" {
			stripped = append(stripped, note)
			continue
		}
		if checked != "" {
			out = append(out, checked)
		}
	}

	if activeBlock != "" {
		return OVPNPolicyResult{}, fmt.Errorf("%w: unclosed inline block <%s>", ErrOVPNDirectiveDenied, activeBlock)
	}

	return OVPNPolicyResult{
		Normalized: strings.Join(out, "\n") + "\n",
		Stripped:   stripped,
		HasLegacy:  hasLegacy,
	}, nil
}

// SanitizeImportedOVPN removes common harmless corporate `.ovpn` hooks (such as
// `up /etc/openvpn/update-resolv-conf`, `redirect-gateway`, `setenv`, `verb`/`mute`,
// and `auth-user-pass <file>` paths) during import so Desktop/CLI imports succeed with
// an explanatory notice, then validates the result through the strict root-helper allowlist.
func SanitizeImportedOVPN(raw, routingMode string) (OVPNPolicyResult, error) {
	return SanitizeImportedOVPNWithBaseDir(raw, "", routingMode)
}

// SanitizeImportedOVPNWithBaseDir extends SanitizeImportedOVPN by inlining external
// PEM/key files referenced relative to baseDir (e.g., `ca ca.crt`, `tls-auth ta.key 1`).
// Callers must run this only on the unprivileged client/user side, NEVER inside the root helper.
func SanitizeImportedOVPNWithBaseDir(raw, baseDir, routingMode string) (OVPNPolicyResult, error) {
	if len(raw) > MaxOVPNConfigBytes {
		return OVPNPolicyResult{}, fmt.Errorf("%w: config exceeds %d byte limit", ErrOVPNDirectiveDenied, MaxOVPNConfigBytes)
	}
	var kept []string
	var removed []string
	var activeBlock string
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	for _, rawLine := range strings.Split(normalized, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if activeBlock != "" {
			if strings.EqualFold(trimmed, "</"+activeBlock+">") {
				activeBlock = ""
			}
			if activeBlock != "connection" {
				kept = append(kept, rawLine)
				continue
			}
		}
		if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") && !strings.HasPrefix(trimmed, "</") {
			activeBlock = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			kept = append(kept, rawLine)
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			kept = append(kept, rawLine)
			continue
		}
		fields, err := splitOVPNTokens(trimmed)
		if err == nil && len(fields) > 0 {
			dir := strings.ToLower(fields[0])
			if importStrippableDirectives[dir] {
				removed = append(removed, dir)
				continue
			}
			if dir == "auth-user-pass" && len(fields) > 1 {
				removed = append(removed, "auth-user-pass <file>")
				kept = append(kept, "auth-user-pass")
				continue
			}
			if blockTag, ok := inlineableCryptoDirectives[dir]; ok && baseDir != "" && len(fields) >= 2 {
				refPath := fields[1]
				if !filepath.IsAbs(refPath) {
					refPath = filepath.Join(baseDir, refPath)
				}
				content, readErr := os.ReadFile(refPath) // #nosec G304 -- user-side import explicitly reads companion cert/key referenced by user's .ovpn
				if readErr != nil {
					return OVPNPolicyResult{}, fmt.Errorf("inline %s %q: %w", dir, fields[1], readErr)
				}
				kept = append(kept, "<"+blockTag+">", strings.TrimRight(string(content), "\r\n"), "</"+blockTag+">")
				if dir == "tls-auth" && len(fields) >= 3 && (fields[2] == "0" || fields[2] == "1") {
					kept = append(kept, "key-direction "+fields[2])
				}
				removed = append(removed, dir+" (inlined)")
				continue
			}
		}
		kept = append(kept, rawLine)
	}
	res, err := ValidateAndNormalizeOVPN(strings.Join(kept, "\n"), routingMode)
	if err != nil {
		return OVPNPolicyResult{}, err
	}
	res.Stripped = append(removed, res.Stripped...)
	return res, nil
}

func validateOVPNDirective(trimmed string, lineNo int, mode string, insideConnection bool) (string, string, bool, error) {
	fields, err := splitOVPNTokens(trimmed)
	if err != nil {
		return "", "", false, fmt.Errorf("%w: malformed quoting on line %d: %w", ErrOVPNDirectiveDenied, lineNo, err)
	}
	if len(fields) == 0 {
		return "", "", false, nil
	}
	dir := strings.ToLower(fields[0])
	if !allowedOVPNDirectives[dir] {
		return "", "", false, fmt.Errorf("%w: directive %q on line %d is not permitted", ErrOVPNDirectiveDenied, dir, lineNo)
	}

	switch dir {
	case "auth-user-pass":
		if len(fields) > 1 {
			return "", "", false, fmt.Errorf("%w: auth-user-pass on line %d must not reference a file path", ErrOVPNDirectiveDenied, lineNo)
		}
		return "auth-user-pass", "", false, nil
	case "verb", "mute":
		// Always stripped: the helper appends `--verb 3` after `--config` to keep management/log parsing predictable.
		return "", dir, false, nil
	case "dev", "dev-type":
		if len(fields) < 2 {
			return "", "", false, fmt.Errorf("%w: %s on line %d requires a value", ErrOVPNDirectiveDenied, dir, lineNo)
		}
		v := strings.ToLower(fields[1])
		if v != "tun" && !strings.HasPrefix(v, "tun") {
			return "", "", false, fmt.Errorf("%w: %s %q on line %d must be tun", ErrOVPNDirectiveDenied, dir, fields[1], lineNo)
		}
	case "route":
		if err := validateOVPNRouteDirective(fields, lineNo, mode); err != nil {
			return "", "", false, err
		}
	case "pull-filter":
		if mode != RoutingFullTunnel {
			// OpenVPN evaluates pull-filter rules first-match-wins; strip user pull-filter lines in
			// split/proxy modes so a user rule cannot defeat the helper's `pull-filter ignore` guards.
			return "", dir, false, nil
		}
	case "redirect-gateway", "redirect-private", "block-outside-dns", "dhcp-option":
		if mode != RoutingFullTunnel {
			return "", dir, false, nil
		}
	case "providers":
		if len(fields) < 2 {
			return "", "", false, fmt.Errorf("%w: providers on line %d requires at least one built-in provider name", ErrOVPNDirectiveDenied, lineNo)
		}
		for _, arg := range fields[1:] {
			switch arg {
			case "legacy", "default", "base", "fips":
			default:
				return "", "", false, fmt.Errorf("%w: providers argument %q on line %d is not a built-in OpenSSL provider (allowed: legacy, default, base, fips)", ErrOVPNDirectiveDenied, arg, lineNo)
			}
		}
	case "cipher":
		legacy := len(fields) >= 2 && isLegacyOpenVPNCipher(fields[1])
		return trimmed, "", legacy, nil
	}

	if insideConnection {
		switch dir {
		case "remote", "port", "proto", "connect-retry", "connect-retry-max", "connect-timeout", "explicit-exit-notify", "float", "nobind", "mssfix", "tun-mtu", "fragment", "server-poll-timeout", "tls-timeout", "hand-window":
		default:
			return "", "", false, fmt.Errorf("%w: directive %q on line %d is not permitted inside <connection>", ErrOVPNDirectiveDenied, dir, lineNo)
		}
	}

	return trimmed, "", false, nil
}

// isValidCryptoBlockLine allows only PEM headers/footers, base64/hex/fingerprint payloads,
// or OpenVPN static key headers inside inline crypto blocks so directives can never be smuggled.
func isValidCryptoBlockLine(trimmed string) bool {
	if strings.HasPrefix(trimmed, "-----BEGIN ") && strings.HasSuffix(trimmed, "-----") {
		return isPrintableASCIIHeader(trimmed)
	}
	if strings.HasPrefix(trimmed, "-----END ") && strings.HasSuffix(trimmed, "-----") {
		return isPrintableASCIIHeader(trimmed)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '=' || c == ':' || c == '-' || c == ' ' || c == '\t' {
			continue
		}
		return false
	}
	return true
}

func isPrintableASCIIHeader(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == ' '
		if !ok {
			return false
		}
	}
	return true
}

func validateOVPNRouteDirective(fields []string, lineNo int, mode string) error {
	if len(fields) < 2 {
		return fmt.Errorf("%w: route on line %d requires a destination", ErrOVPNDirectiveDenied, lineNo)
	}
	dest := fields[1]
	if dest == "vpn_gateway" || dest == "net_gateway" || dest == "remote_host" {
		return nil
	}
	var prefix netip.Prefix
	if p, err := netip.ParsePrefix(dest); err == nil {
		prefix = p.Masked()
	} else if ip, ipErr := netip.ParseAddr(dest); ipErr == nil && ip.Is4() {
		bits := 32
		if len(fields) >= 3 {
			if maskIP, mErr := netip.ParseAddr(fields[2]); mErr == nil && maskIP.Is4() {
				b, ok := ipv4MaskToBits(maskIP)
				if !ok {
					return fmt.Errorf("%w: route mask %q on line %d is not a valid contiguous IPv4 netmask", ErrOVPNDirectiveDenied, fields[2], lineNo)
				}
				bits = b
			}
		}
		prefix = netip.PrefixFrom(ip, bits).Masked()
	} else {
		return fmt.Errorf("%w: route destination %q on line %d must be an IPv4/CIDR or gateway keyword", ErrOVPNDirectiveDenied, dest, lineNo)
	}

	if mode == RoutingFullTunnel {
		return nil
	}
	// Reject default route or split-default (0.0.0.0/0, 0.0.0.0/1, 128.0.0.0/1) in non-full-tunnel modes.
	if prefix.Bits() <= 1 {
		return fmt.Errorf("%w: route %s on line %d would hijack the host default route in %s mode", ErrOVPNDirectiveDenied, prefix, lineNo, mode)
	}
	for _, protected := range protectedRoutePrefixes {
		if prefix.Overlaps(protected) {
			return fmt.Errorf("%w: route %s on line %d overlaps protected range %s", ErrOVPNDirectiveDenied, prefix, lineNo, protected)
		}
	}
	return nil
}

func ipv4MaskToBits(mask netip.Addr) (int, bool) {
	b := mask.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	bits := 0
	seenZero := false
	for i := 31; i >= 0; i-- {
		if (v>>uint(i))&1 == 1 {
			if seenZero {
				return 0, false
			}
			bits++
		} else {
			seenZero = true
		}
	}
	return bits, true
}

func isLegacyOpenVPNCipher(raw string) bool {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		return false
	}
	return !strings.Contains(upper, "GCM") && !strings.Contains(upper, "CHACHA20")
}

// splitOVPNTokens splits an OpenVPN config line respecting single/double quotes and backslash escapes.
func splitOVPNTokens(line string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	var quote rune
	escaped := false
	inTok := false

	for _, r := range line {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			inTok = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			inTok = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		switch r {
		case '"', '\'':
			quote = r
			inTok = true
		case ' ', '\t':
			if inTok {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inTok = false
			}
		case '#', ';':
			if !inTok {
				return tokens, nil
			}
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
			inTok = true
		}
	}
	if escaped || quote != 0 {
		return nil, errors.New("unterminated quote or escape")
	}
	if inTok {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}
