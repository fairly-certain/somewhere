// Package httpui contains shared HTTP safety, not application features.
package httpui

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// ContentSecurityPolicy restricts dashboard pages to same-origin scripts/styles and blocks framing.
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'"

type allowedHostsContextKey struct{}

// SetSecurityHeaders applies baseline response hardening headers to every dashboard response.
func SetSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", ContentSecurityPolicy)
}

// WithAllowedHosts attaches explicit non-loopback allowed hostnames to r's context so
// downstream handlers such as Action validate Origin against the same host allowlist.
func WithAllowedHosts(r *http.Request, extraAllowed []string) *http.Request {
	if len(extraAllowed) == 0 {
		return r
	}
	copied := append([]string(nil), extraAllowed...)
	return r.WithContext(context.WithValue(r.Context(), allowedHostsContextKey{}, copied))
}

// AllowedHostsFromContext returns any explicit non-loopback allowed hosts attached by the server.
func AllowedHostsFromContext(ctx context.Context) []string {
	hosts, _ := ctx.Value(allowedHostsContextKey{}).([]string)
	return hosts
}

// NormalizeHost parses a Host header or host[:port] value into a lowercase hostname without port.
func NormalizeHost(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n/@\\") {
		return "", false
	}
	host := raw
	if h, port, err := net.SplitHostPort(raw); err == nil {
		if port == "" {
			return "", false
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", false
		}
		host = h
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = raw[1 : len(raw)-1]
	} else if strings.Contains(raw, ":") {
		// Reject bare IPv6 without brackets or malformed host:port values.
		return "", false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return "", false
	}
	return host, true
}

// IsLoopbackHost reports whether hostname is a canonical loopback host.
func IsLoopbackHost(hostname string) bool {
	return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
}

// HostAllowed reports whether rawHost matches loopback or an explicitly allowlisted host.
func HostAllowed(rawHost string, extraAllowed []string) bool {
	hostname, ok := NormalizeHost(rawHost)
	if !ok {
		return false
	}
	if IsLoopbackHost(hostname) {
		return true
	}
	for _, candidate := range extraAllowed {
		allowed, ok := NormalizeHost(candidate)
		if !ok || allowed == "0.0.0.0" || allowed == "::" || allowed == "*" {
			continue
		}
		if hostname == allowed {
			return true
		}
	}
	return false
}

// CheckHost rejects requests whose Host header is not loopback or explicitly allowlisted.
// This prevents DNS-rebinding pages from reading dashboard data or reaching mutating routes.
func CheckHost(w http.ResponseWriter, r *http.Request, extraAllowed []string) bool {
	if !HostAllowed(r.Host, extraAllowed) {
		http.Error(w, "cross-origin host refused", http.StatusForbidden)
		return false
	}
	return true
}

func JSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func Error(w http.ResponseWriter, status int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
func Action(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Sw-Action") != "1" {
		http.Error(w, "missing action header", http.StatusForbidden)
		return false
	}
	extra := AllowedHostsFromContext(r.Context())
	if !HostAllowed(r.Host, extra) {
		http.Error(w, "cross-origin action refused", http.StatusForbidden)
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") ||
			parsed.User != nil ||
			!HostAllowed(parsed.Host, extra) ||
			!strings.EqualFold(parsed.Host, r.Host) {
			http.Error(w, "cross-origin action refused", http.StatusForbidden)
			return false
		}
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" {
		http.Error(w, "cross-site action refused", http.StatusForbidden)
		return false
	}
	return true
}
