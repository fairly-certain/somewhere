package multivpn

import (
	"fmt"
	"strings"
)

// approvedOVPNAEADCiphers is the exact allowlist of modern AEAD data-channel ciphers.
var approvedOVPNAEADCiphers = map[string]bool{
	"AES-128-GCM":       true,
	"AES-256-GCM":       true,
	"CHACHA20-POLY1305": true,
}

// approvedOVPNAuthDigests is the exact allowlist of SHA-2 digests (rejects MD5, SHA1, none).
var approvedOVPNAuthDigests = map[string]bool{
	"SHA256": true,
	"SHA384": true,
	"SHA512": true,
}

// approvedOVPNTLSGroups is the exact allowlist of OpenSSL 3.5+ hybrid PQ and modern classical groups.
var approvedOVPNTLSGroups = map[string]bool{
	"X25519MLKEM768":     true,
	"SecP256r1MLKEM768":  true,
	"SecP384r1MLKEM1024": true,
	"MLKEM768":           true,
	"MLKEM1024":          true,
	"X25519":             true,
	"secp256r1":          true,
	"secp384r1":          true,
	"secp521r1":          true,
}

// approvedOVPNTLS13CipherSuites is the exact allowlist for `tls-ciphersuites` (TLS 1.3).
var approvedOVPNTLS13CipherSuites = map[string]bool{
	"TLS_AES_256_GCM_SHA384":       true,
	"TLS_AES_128_GCM_SHA256":       true,
	"TLS_CHACHA20_POLY1305_SHA256": true,
}

// approvedOVPNTLS12Ciphers is the exact allowlist for `tls-cipher` (TLS 1.2 ECDHE+AEAD only,
// rejecting aliases such as DEFAULT/HIGH/ALL, CBC/SHA-1 suites, and @SECLEVEL downgrades).
var approvedOVPNTLS12Ciphers = map[string]bool{
	"TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384":       true,
	"TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256":       true,
	"TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256": true,
	"TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384":         true,
	"TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256":         true,
	"TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256":   true,
	"ECDHE-ECDSA-AES256-GCM-SHA384":                 true,
	"ECDHE-ECDSA-AES128-GCM-SHA256":                 true,
	"ECDHE-ECDSA-CHACHA20-POLY1305":                 true,
	"ECDHE-RSA-AES256-GCM-SHA384":                   true,
	"ECDHE-RSA-AES128-GCM-SHA256":                   true,
	"ECDHE-RSA-CHACHA20-POLY1305":                   true,
}

func validateOVPNCryptoDirective(dir string, fields []string, lineNo int) error {
	switch dir {
	case "providers":
		if len(fields) < 2 {
			return fmt.Errorf("%w: providers on line %d requires at least one built-in provider name", ErrOVPNDirectiveDenied, lineNo)
		}
		for _, arg := range fields[1:] {
			switch arg {
			case "default", "base", "fips":
			default:
				return fmt.Errorf("%w: providers argument %q on line %d is not permitted (allowed: default, base, fips)", ErrOVPNDirectiveDenied, arg, lineNo)
			}
		}
	case "cipher":
		if len(fields) != 2 || !approvedOVPNAEADCiphers[strings.ToUpper(fields[1])] {
			val := ""
			if len(fields) >= 2 {
				val = fields[1]
			}
			return fmt.Errorf("%w: cipher %q on line %d is not an approved AEAD cipher (allowed: AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305)", ErrOVPNDirectiveDenied, val, lineNo)
		}
	case "data-ciphers", "ncp-ciphers":
		if len(fields) != 2 {
			return fmt.Errorf("%w: %s on line %d requires a colon-delimited AEAD cipher list", ErrOVPNDirectiveDenied, dir, lineNo)
		}
		for _, p := range strings.Split(fields[1], ":") {
			if p == "" || !approvedOVPNAEADCiphers[strings.ToUpper(p)] {
				return fmt.Errorf("%w: %s entry %q on line %d is not an approved AEAD cipher", ErrOVPNDirectiveDenied, dir, p, lineNo)
			}
		}
	case "auth":
		if len(fields) != 2 || !approvedOVPNAuthDigests[strings.ToUpper(fields[1])] {
			val := ""
			if len(fields) >= 2 {
				val = fields[1]
			}
			return fmt.Errorf("%w: auth %q on line %d is not permitted (allowed: SHA256, SHA384, SHA512)", ErrOVPNDirectiveDenied, val, lineNo)
		}
	case "tls-version-min":
		if len(fields) < 2 || len(fields) > 3 {
			return fmt.Errorf("%w: tls-version-min on line %d requires 1.2 or 1.3", ErrOVPNDirectiveDenied, lineNo)
		}
		if fields[1] != "1.2" && fields[1] != "1.3" {
			return fmt.Errorf("%w: tls-version-min %q on line %d is below the TLS 1.2 floor", ErrOVPNDirectiveDenied, fields[1], lineNo)
		}
		if len(fields) == 3 && fields[2] != "or-highest" {
			return fmt.Errorf("%w: tls-version-min modifier %q on line %d is invalid", ErrOVPNDirectiveDenied, fields[2], lineNo)
		}
	case "tls-groups":
		return validateOVPNTLSGroups(fields, lineNo)
	case "tls-cert-profile":
		if len(fields) != 2 || (fields[1] != "preferred" && fields[1] != "suiteb") {
			val := ""
			if len(fields) >= 2 {
				val = fields[1]
			}
			return fmt.Errorf("%w: tls-cert-profile %q on line %d is not permitted (allowed: preferred, suiteb)", ErrOVPNDirectiveDenied, val, lineNo)
		}
	case "tls-cipher", "tls-ciphersuites":
		if len(fields) != 2 || strings.TrimSpace(fields[1]) == "" {
			return fmt.Errorf("%w: %s on line %d requires a cipher string", ErrOVPNDirectiveDenied, dir, lineNo)
		}
		return validateOVPNTLSCipherExpr(dir, fields[1], lineNo)
	case "allow-compression":
		if len(fields) != 2 || strings.ToLower(fields[1]) != "no" {
			return fmt.Errorf("%w: allow-compression on line %d must be 'no' (compression is disabled)", ErrOVPNDirectiveDenied, lineNo)
		}
	}
	return nil
}

func validateOVPNTLSGroups(fields []string, lineNo int) error {
	if len(fields) != 2 {
		return fmt.Errorf("%w: tls-groups on line %d requires a single colon-delimited group list", ErrOVPNDirectiveDenied, lineNo)
	}
	raw := fields[1]
	if strings.ContainsAny(raw, "?*-!+/ ") {
		return fmt.Errorf("%w: tls-groups %q on line %d contains disallowed OpenSSL group operators", ErrOVPNDirectiveDenied, raw, lineNo)
	}
	seen := make(map[string]bool)
	for _, grp := range strings.Split(raw, ":") {
		if grp == "" {
			return fmt.Errorf("%w: tls-groups on line %d contains an empty group entry", ErrOVPNDirectiveDenied, lineNo)
		}
		if !approvedOVPNTLSGroups[grp] {
			return fmt.Errorf("%w: tls-groups entry %q on line %d is not an approved group", ErrOVPNDirectiveDenied, grp, lineNo)
		}
		if seen[grp] {
			return fmt.Errorf("%w: tls-groups entry %q on line %d is duplicated", ErrOVPNDirectiveDenied, grp, lineNo)
		}
		seen[grp] = true
	}
	return nil
}

func validateOVPNTLSCipherExpr(dir, expr string, lineNo int) error {
	allow := approvedOVPNTLS12Ciphers
	if dir == "tls-ciphersuites" {
		allow = approvedOVPNTLS13CipherSuites
	}
	seen := make(map[string]bool)
	for _, rawPart := range strings.Split(expr, ":") {
		part := strings.TrimSpace(rawPart)
		if part == "" || !allow[part] {
			return fmt.Errorf("%w: %s entry %q on line %d is not an exact approved AEAD suite", ErrOVPNDirectiveDenied, dir, rawPart, lineNo)
		}
		if seen[part] {
			return fmt.Errorf("%w: %s entry %q on line %d is duplicated", ErrOVPNDirectiveDenied, dir, part, lineNo)
		}
		seen[part] = true
	}
	return nil
}
