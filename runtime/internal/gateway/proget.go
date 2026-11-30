package gateway

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// probeHostPattern bounds a probe URL's host to letters, digits, dot, dash and
// underscore. The leading character plus the {0,252} tail give a maximum total
// length of 253, the longest a DNS name can be in presentation form. It is not
// a hostname grammar; it only guarantees the value carries no shell,
// /etc/hosts or ssh-option punctuation. net/url gives no such guarantee: it
// accepts ; $ & > < ' " * ( ) in a URL host and returns them verbatim. It
// mirrors config.probeHostPattern, which rejects the same values at load time;
// the two must stay in step, bound included.
var probeHostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// registryHost extracts the host from the registry probe URL, returning "" for
// anything the pattern above rejects, which drops the /etc/hosts pin and the
// resolve call rather than passing the value on. A port is ignored (Hostname()
// strips it); an IPv4 literal is accepted and an IPv6 literal is not, since
// its colons survive Hostname(). Configuration validation refuses such a URL
// up front, so this is defence in depth: it is the one choke point both
// callers share, so neither can act on a value the other would have refused.
func registryHost(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	host := parsed.Hostname()
	if !probeHostPattern.MatchString(host) {
		return ""
	}
	return host
}

// resolveScript reads one host name from "$1" and prints its IPv4. The name is
// never interpolated into this text: it arrives as a positional parameter, so
// no value of it can be read as shell grammar.
const resolveScript = `dscacheutil -q host -a name "$1" 2>/dev/null | awk '$1=="ip_address:" && $2 ~ /^[0-9.]+$/ {print $2; exit}'; getent ahostsv4 "$1" 2>/dev/null | awk '$1 ~ /^[0-9.]+$/ {print $1; exit}'`

// resolveThroughMac asks the Mac for a host's IPv4 (macOS dscacheutil, with
// getent as a fallback for other hosts). It returns "" when unknown.
//
// sshd joins the arguments after the destination and hands them to the remote
// login shell, so that one round of parsing is quoted for explicitly and the
// host travels as argv rather than as script text. Configuration validation
// already rejects a host name carrying shell punctuation; this keeps the
// command safe by construction rather than by that check alone, because
// net/url happily accepts ; $ & > < ' " * ( ) inside a URL host.
func (s Service) resolveThroughMac(ctx context.Context, host string) string {
	if host == "" || s.Runner == nil {
		return ""
	}
	remote := strings.Join([]string{"sh", "-c", runner.ShellQuote(resolveScript), "forge-resolve", runner.ShellQuote(host)}, " ")
	result, err := s.Runner.Run(ctx, runner.Command{Name: "ssh", Args: []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=5", s.Config.MacSSHTarget, remote}})
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(result.Stdout), "\n") {
		if ip := net.ParseIP(strings.TrimSpace(line)); ip != nil && ip.To4() != nil {
			return ip.String()
		}
	}
	return ""
}
