package multivpn

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOVPNPolicyRejectsDangerousDirectivesAndAllowsRedactedRealConfig(t *testing.T) {
	t.Parallel()

	deniedCases := []struct {
		name string
		cfg  string
	}{
		{"script-security 2", "client\ndev tun\nremote vpn.example 1194\nscript-security 2\n"},
		{"up hook", "client\ndev tun\nremote vpn.example 1194\nup /tmp/evil.sh\n"},
		{"down hook", "client\ndev tun\nremote vpn.example 1194\ndown /tmp/evil.sh\n"},
		{"plugin", "client\ndev tun\nremote vpn.example 1194\nplugin /tmp/evil.so\n"},
		{"connection block smuggling up", "client\ndev tun\n<connection>\nremote vpn.example 1194\nup /tmp/evil.sh\n</connection>\n"},
		{"connection block proxy rejected", "client\ndev tun\n<connection>\nremote vpn.example 1194\nhttp-proxy 1.2.3.4 8080\n</connection>\n"},
		{"ca file path", "client\ndev tun\nremote vpn.example 1194\nca /etc/master.passwd\n"},
		{"cert file path", "client\ndev tun\nremote vpn.example 1194\ncert /etc/passwd\n"},
		{"key file path", "client\ndev tun\nremote vpn.example 1194\nkey /etc/shadow\n"},
		{"auth-user-pass file path", "client\ndev tun\nremote vpn.example 1194\nauth-user-pass /tmp/creds.txt\n"},
		{"config include", "client\ndev tun\nconfig /etc/evil.ovpn\n"},
		{"management override", "client\ndev tun\nmanagement /tmp/sock unix\n"},
		{"dev tap", "client\ndev tap\nremote vpn.example 1194\n"},
		{"unknown directive", "client\ndev tun\nfancy-unknown-option 1\n"},
		{"disallowed inline block", "client\ndev tun\n<script>\n#!/bin/sh\n</script>\n"},
		{"unclosed block", "client\ndev tun\n<ca>\n-----BEGIN CERTIFICATE-----\n"},
		{"unterminated quote", "client\ndev tun\nverify-x509-name \"unclosed\n"},
		{"default route 0/0", "client\ndev tun\nroute 0.0.0.0 0.0.0.0\n"},
		{"split default 0/1", "client\ndev tun\nroute 0.0.0.0 128.0.0.0\n"},
		{"split default 128/1", "client\ndev tun\nroute 128.0.0.0 128.0.0.0\n"},
		{"tailscale cgnat overlap", "client\ndev tun\nroute 100.64.0.0 255.192.0.0\n"},
		{"synthetic prefix overlap", "client\ndev tun\nroute 198.18.0.0 255.255.0.0\n"},
		{"setenv rejected", "client\ndev tun\nsetenv CLIENT_CERT 0\n"},
		{"legacy provider rejected", "client\ndev tun\nremote vpn.example 1194\nproviders legacy default\n"},
		{"legacy cbc cipher rejected", "client\ndev tun\nremote vpn.example 1194\ncipher AES-256-CBC\n"},
		{"weak auth sha1 rejected", "client\ndev tun\nremote vpn.example 1194\nauth SHA1\n"},
		{"weak auth md5 rejected", "client\ndev tun\nremote vpn.example 1194\nauth MD5\n"},
		{"tls 1.1 rejected", "client\ndev tun\nremote vpn.example 1194\ntls-version-min 1.1\n"},
		{"compress rejected", "client\ndev tun\nremote vpn.example 1194\ncompress lz4-v2\n"},
		{"comp-lzo rejected", "client\ndev tun\nremote vpn.example 1194\ncomp-lzo yes\n"},
		{"allow-compression yes rejected", "client\ndev tun\nremote vpn.example 1194\nallow-compression yes\n"},
		{"tls-groups operator rejected", "client\ndev tun\nremote vpn.example 1194\ntls-groups ?X25519MLKEM768:X25519\n"},
		{"tls-groups duplicate rejected", "client\ndev tun\nremote vpn.example 1194\ntls-groups X25519MLKEM768:X25519MLKEM768\n"},
		{"tls-cipher seclevel downgrade rejected", "client\ndev tun\nremote vpn.example 1194\ntls-cipher DEFAULT:@SECLEVEL=0\n"},
		{"cipher smuggled in connection block", "client\ndev tun\n<connection>\nremote vpn.example 1194\ncipher AES-256-GCM\n</connection>\n"},
	}

	for _, tc := range deniedCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ValidateAndNormalizeOVPN(tc.cfg, RoutingSplitGateway)
			if !errors.Is(err, ErrOVPNDirectiveDenied) {
				t.Fatalf("expected ErrOVPNDirectiveDenied for %s, got %v", tc.name, err)
			}
		})
	}

	// Realistic modern corporate config with CRLF, inline blocks, <connection>, pull-filter, verb/mute, and PQC tls-groups.
	validCfg := strings.Join([]string{
		"client\r",
		"dev tun\r",
		"proto udp\r",
		"topology subnet\r",
		"providers default base\r",
		"connect-timeout 15\r",
		"remote vpn.corp.example 1194 udp\r",
		"<connection>\r",
		"remote vpn2.corp.example 443 tcp\r",
		"</connection>\r",
		"redirect-gateway def1\r",
		"block-outside-dns\r",
		"pull-filter accept \"redirect-gateway\"\r",
		"route 10.20.0.0 255.255.0.0\r",
		"auth-user-pass\r",
		"remote-cert-tls server\r",
		"cipher AES-256-GCM\r",
		"tls-version-min 1.3\r",
		"tls-groups X25519MLKEM768:X25519:secp256r1\r",
		"verb 6\r",
		"mute 20\r",
		"<ca>\r",
		"-----BEGIN CERTIFICATE-----\r",
		"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\r",
		"-----END CERTIFICATE-----\r",
		"</ca>\r",
	}, "\n")

	res, err := ValidateAndNormalizeOVPN(validCfg, RoutingSplitGateway)
	if err != nil {
		t.Fatalf("expected valid config to pass, got %v", err)
	}
	if !strings.Contains(res.Normalized, "tls-groups X25519MLKEM768:X25519:secp256r1") {
		t.Fatalf("expected hybrid PQ tls-groups to remain:\n%s", res.Normalized)
	}
	if !strings.Contains(res.Normalized, "allow-compression no") || !strings.Contains(res.Normalized, "auth SHA256") {
		t.Fatalf("expected hardened defaults (allow-compression no, auth SHA256):\n%s", res.Normalized)
	}
	for _, forbidden := range []string{"redirect-gateway", "block-outside-dns", "pull-filter", "verb 6", "mute 20"} {
		if strings.Contains(res.Normalized, forbidden) {
			t.Fatalf("split_gateway should strip %q:\n%s", forbidden, res.Normalized)
		}
	}
	if !strings.Contains(res.Normalized, "<connection>\n  remote vpn2.corp.example 443 tcp\n</connection>") {
		t.Fatalf("expected sanitized <connection> block:\n%s", res.Normalized)
	}
	if !strings.Contains(res.Normalized, "route 10.20.0.0 255.255.0.0") {
		t.Fatalf("expected safe private route to remain:\n%s", res.Normalized)
	}

	// Import sanitizer removes hooks, setenv, rewrites auth-user-pass <file>, and inlines external crypto files.
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "ta.key"), []byte("STATIC-KEY-MATERIAL\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withHooks := strings.Join([]string{
		"client",
		"dev tun",
		"remote vpn.corp.example 1194",
		"script-security 2",
		"up /etc/openvpn/update-resolv-conf",
		"down /etc/openvpn/update-resolv-conf",
		"setenv CLIENT_CERT 0",
		"auth-user-pass /tmp/old-creds.txt",
		"tls-auth ta.key 1",
	}, "\n")
	sanitized, err := SanitizeImportedOVPNWithBaseDir(withHooks, tmpDir, RoutingSplitGateway)
	if err != nil {
		t.Fatalf("SanitizeImportedOVPNWithBaseDir failed: %v", err)
	}
	if strings.Contains(sanitized.Normalized, "script-security") ||
		strings.Contains(sanitized.Normalized, "update-resolv-conf") ||
		strings.Contains(sanitized.Normalized, "/tmp/old-creds.txt") ||
		strings.Contains(sanitized.Normalized, "setenv") {
		t.Fatalf("hooks/paths should be stripped:\n%s", sanitized.Normalized)
	}
	if !strings.Contains(sanitized.Normalized, "<tls-auth>\nSTATIC-KEY-MATERIAL\n</tls-auth>\nkey-direction 1") {
		t.Fatalf("expected inlined tls-auth + key-direction 1:\n%s", sanitized.Normalized)
	}
	if !strings.Contains(sanitized.Normalized, "\nauth-user-pass\n") {
		t.Fatalf("expected bare auth-user-pass:\n%s", sanitized.Normalized)
	}
}

func TestValidateAndNormalizeOVPNBlocksCryptoBlockDesyncAndProvidersRCE(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cfg  string
	}{
		{
			name: "prefix close-tag desync smuggling plugin",
			cfg:  "client\ndev tun\nremote vpn.example 1194\n<ca>\n</ca>x\nplugin /tmp/evil.so\n</ca>\n",
		},
		{
			name: "case-insensitive close tag",
			cfg:  "client\ndev tun\nremote vpn.example 1194\n<ca>\nAAAA\n</CA>\n",
		},
		{
			name: "non-PEM directive line inside crypto block",
			cfg:  "client\ndev tun\nremote vpn.example 1194\n<ca>\nplugin /tmp/evil.so\n</ca>\n",
		},
		{
			name: "line exceeding 255-byte OPTION_LINE_SIZE",
			cfg:  "client\ndev tun\nremote " + strings.Repeat("a", 260) + " 1194\n",
		},
		{
			name: "providers arbitrary shared library path",
			cfg:  "client\ndev tun\nremote vpn.example 1194\nproviders /tmp/evil\n",
		},
		{
			name: "providers unknown module name",
			cfg:  "client\ndev tun\nremote vpn.example 1194\nproviders evilmod\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ValidateAndNormalizeOVPN(tc.cfg, RoutingSplitGateway); !errors.Is(err, ErrOVPNDirectiveDenied) {
				t.Fatalf("expected ErrOVPNDirectiveDenied for %s, got %v", tc.name, err)
			}
		})
	}

	// Modern built-in OpenSSL providers are allowed (legacy is rejected).
	okCfg := "client\ndev tun\nremote vpn.example 1194\nproviders default base\n"
	if _, err := ValidateAndNormalizeOVPN(okCfg, RoutingSplitGateway); err != nil {
		t.Fatalf("expected built-in providers default base to pass, got %v", err)
	}
}
