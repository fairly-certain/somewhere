package netenv

import (
	"fmt"
	"strings"
)

// DefaultGuestCAPath is the system CA file path written inside Linux guests.
const DefaultGuestCAPath = "/usr/local/share/ca-certificates/forge-corporate-ca.crt"

// DefaultGuestProfilePath is the shell profile snippet written inside Linux guests.
const DefaultGuestProfilePath = "/etc/profile.d/forge-netenv.sh"

// GuestProfileScript builds the POSIX shell snippet exported in /etc/profile.d/forge-netenv.sh
// for Node, Python, OpenSSL/curl, and HTTP proxy consumers.
func GuestProfileScript(caPath string, proxy ProxyEnv) string {
	var b strings.Builder
	b.WriteString("# Managed by Forge corporate network environment propagation.\n")
	if caPath != "" {
		q := shellSingleQuote(caPath)
		fmt.Fprintf(&b, "export NODE_EXTRA_CA_CERTS=%s\n", q)
		fmt.Fprintf(&b, "export REQUESTS_CA_BUNDLE=%s\n", q)
		fmt.Fprintf(&b, "export SSL_CERT_FILE=%s\n", q)
		fmt.Fprintf(&b, "export CURL_CA_BUNDLE=%s\n", q)
	}
	if proxy.HTTPProxy != "" {
		q := shellSingleQuote(proxy.HTTPProxy)
		fmt.Fprintf(&b, "export HTTP_PROXY=%s\nexport http_proxy=%s\n", q, q)
	}
	if proxy.HTTPSProxy != "" {
		q := shellSingleQuote(proxy.HTTPSProxy)
		fmt.Fprintf(&b, "export HTTPS_PROXY=%s\nexport https_proxy=%s\n", q, q)
	}
	if proxy.NoProxy != "" {
		q := shellSingleQuote(proxy.NoProxy)
		fmt.Fprintf(&b, "export NO_PROXY=%s\nexport no_proxy=%s\n", q, q)
	}
	return b.String()
}

// GuestInstallScript builds an idempotent Linux guest provisioning script that
// installs the sanitized corporate CA bundle (system trust store + JVM cacerts
// when keytool is available) and writes /etc/profile.d/forge-netenv.sh.
func GuestInstallScript(caPEM []byte, proxy ProxyEnv) string {
	hasCA := len(caPEM) > 0
	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -eu\n")
	caPath := ""
	if hasCA {
		caPath = DefaultGuestCAPath
		b.WriteString("mkdir -p /usr/local/share/ca-certificates\n")
		fmt.Fprintf(&b, "cat <<'FORGE_CA_EOF' > %s\n", shellSingleQuote(caPath))
		b.Write(caPEM)
		if caPEM[len(caPEM)-1] != '\n' {
			b.WriteByte('\n')
		}
		b.WriteString("FORGE_CA_EOF\n")
		fmt.Fprintf(&b, "chmod 0644 %s\n", shellSingleQuote(caPath))
		b.WriteString("if command -v update-ca-certificates >/dev/null 2>&1; then update-ca-certificates >/dev/null 2>&1 || true; fi\n")
		b.WriteString("if command -v keytool >/dev/null 2>&1 && [ -n \"${JAVA_HOME:-}\" ] && [ -f \"${JAVA_HOME}/lib/security/cacerts\" ]; then\n")
		b.WriteString("  keytool -delete -alias forge-corporate-ca -keystore \"${JAVA_HOME}/lib/security/cacerts\" -storepass changeit >/dev/null 2>&1 || true\n")
		fmt.Fprintf(&b, "  keytool -importcert -noprompt -trustcacerts -alias forge-corporate-ca -file %s -keystore \"${JAVA_HOME}/lib/security/cacerts\" -storepass changeit >/dev/null 2>&1 || true\n", shellSingleQuote(caPath))
		b.WriteString("fi\n")
	}
	if hasCA || !proxy.Empty() {
		b.WriteString("mkdir -p /etc/profile.d\n")
		fmt.Fprintf(&b, "cat <<'FORGE_NETENV_EOF' > %s\n", shellSingleQuote(DefaultGuestProfilePath))
		b.WriteString(GuestProfileScript(caPath, proxy))
		b.WriteString("FORGE_NETENV_EOF\n")
		fmt.Fprintf(&b, "chmod 0644 %s\n", shellSingleQuote(DefaultGuestProfilePath))
	}
	return b.String()
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
