package netenv

import (
	"net"
	"net/url"
	"strings"
)

// ProxyEnv holds non-secret HTTP/HTTPS proxy settings prepared for a Linux guest.
type ProxyEnv struct {
	HTTPProxy  string
	HTTPSProxy string
	NoProxy    string
}

// Empty reports whether no proxy variables are configured.
func (p ProxyEnv) Empty() bool {
	return p.HTTPProxy == "" && p.HTTPSProxy == "" && p.NoProxy == ""
}

// DetectProxy reads HTTP_PROXY, HTTPS_PROXY, and NO_PROXY (upper or lower case)
// via lookup and rewrites loopback proxy hosts (localhost, 127.0.0.1, ::1) to
// guestHost when guestHost is non-empty so host-local corporate proxies remain
// reachable from inside VMs and containers.
func DetectProxy(lookup func(string) (string, bool), guestHost string) ProxyEnv {
	get := func(upper, lower string) string {
		if v, ok := lookup(upper); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		if v, ok := lookup(lower); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return ""
	}
	p := ProxyEnv{
		HTTPProxy:  rewriteProxyHost(get("HTTP_PROXY", "http_proxy"), guestHost),
		HTTPSProxy: rewriteProxyHost(get("HTTPS_PROXY", "https_proxy"), guestHost),
		NoProxy:    get("NO_PROXY", "no_proxy"),
	}
	if p.HTTPProxy != "" || p.HTTPSProxy != "" {
		p.NoProxy = mergeNoProxy(p.NoProxy, "localhost", "127.0.0.1", "::1", ".forge.internal")
	}
	return p
}

func rewriteProxyHost(raw, guestHost string) string {
	if raw == "" || strings.TrimSpace(guestHost) == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	host := u.Hostname()
	if !isLoopbackHost(host) {
		return raw
	}
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(guestHost, port)
	} else {
		u.Host = guestHost
	}
	return u.String()
}

func isLoopbackHost(host string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "localhost" {
		return true
	}
	ip := net.ParseIP(lower)
	return ip != nil && ip.IsLoopback()
}

func mergeNoProxy(existing string, defaults ...string) string {
	seen := map[string]bool{}
	var out []string
	add := func(item string) {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			return
		}
		key := strings.ToLower(trimmed)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, trimmed)
	}
	for item := range strings.SplitSeq(existing, ",") {
		add(item)
	}
	for _, item := range defaults {
		add(item)
	}
	return strings.Join(out, ",")
}
