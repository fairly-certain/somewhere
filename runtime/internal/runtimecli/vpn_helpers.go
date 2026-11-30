package runtimecli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	defaultGatewayTarget = "sw-work-vpn.example.ts.net"
	resolverMarker       = "# Managed by Forge work VPN"
	oauthAccount         = "oauth-client"
	tailscaleAPIBase     = "https://api.tailscale.com"
)

func stepSlug(name string) string {
	var b strings.Builder
	hyphen := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9' && b.Len() > 0:
			if hyphen && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r)
			hyphen = false
		default:
			hyphen = true
		}
	}
	return b.String()
}

func setupSubject(step string) string { return "vpn-setup:" + stepSlug(step) }

func copyAction(command string) *kernel.Action {
	return &kernel.Action{Kind: kernel.ActionCopy, Title: "Copy " + command, Args: []string{command}}
}

func shortCommit(value string) string {
	if len(value) > 7 {
		return value[:7]
	}
	return value
}

func readVPNTTY(cmd *cobra.Command, prompt string, hidden bool) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("run this command in your own terminal") //nolint:gocritic // debt(cause): drops /dev/tty open error
	}
	defer func() { _ = tty.Close() }()
	_, _ = fmt.Fprint(cmd.ErrOrStderr(), prompt)
	var value []byte
	if hidden {
		value, err = term.ReadPassword(int(tty.Fd()))
		_, _ = fmt.Fprintln(cmd.ErrOrStderr())
	} else {
		var line string
		line, err = bufio.NewReader(tty).ReadString('\n')
		value = []byte(line)
	}
	return strings.TrimSpace(string(value)), err
}

func forgeBinary() (string, error) {
	binary, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(binary)
}

type launchAgent struct {
	Label    string
	Args     []string
	Log      string
	Throttle time.Duration
}

func (a launchAgent) paths() (plist, log, domain string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", a.Label+".plist"), filepath.Join(home, "Library", "Logs", a.Log), fmt.Sprintf("gui/%d", os.Getuid()), nil
}

func (a launchAgent) install(ctx context.Context) (string, error) {
	plist, logPath, domain, err := a.paths()
	if err != nil {
		return "", err
	}
	r := runner.ExecRunner{}
	_, _ = r.Run(ctx, runner.Command{Name: "launchctl", Args: []string{"bootout", domain + "/" + a.Label}, DiscardOutput: true})
	content := a.document(logPath)
	if err := atomicfile.Write(plist, []byte(content), 0o644, 0o755); err != nil {
		return "", err
	}
	if _, err := r.Run(ctx, runner.Command{Name: "launchctl", Args: []string{"bootstrap", domain, plist}}); err != nil {
		return "", err
	}
	return logPath, nil
}

func (a launchAgent) document(logPath string) string {
	var program strings.Builder
	for _, arg := range a.Args {
		fmt.Fprintf(&program, "\t\t<string>%s</string>\n", xmlEscape(arg))
	}
	throttle := ""
	if a.Throttle > 0 {
		throttle = fmt.Sprintf("\t<key>ThrottleInterval</key>\n\t<integer>%d</integer>\n", int(a.Throttle.Seconds()))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
%s	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, a.Label, program.String(), throttle, xmlEscape(logPath), xmlEscape(logPath))
}

func (a launchAgent) remove(ctx context.Context) error {
	plist, _, domain, err := a.paths()
	if err != nil {
		return err
	}
	_, _ = runner.ExecRunner{}.Run(ctx, runner.Command{Name: "launchctl", Args: []string{"bootout", domain + "/" + a.Label}, DiscardOutput: true})
	if err := os.Remove(plist); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func xmlEscape(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(value)
}

func printHealth(w io.Writer, h *workvpn.Health) error {
	state := "ok"
	if len(h.Problems) > 0 {
		state = "problems: " + strings.Join(h.Problems, "; ")
	}
	if _, err := fmt.Fprintf(w, "health: %s\nwork DNS through VPN: %s\n", state, h.VPNDNS); err != nil {
		return err
	}
	if h.AddressPool != nil {
		p := h.AddressPool
		if _, err := fmt.Fprintf(w, "address pool (%s): %d/%d (%d%%, %d active, %d evicted)\n", p.Prefix, p.Used, p.Capacity, p.UtilizationPct, p.ActiveFlows, p.Evictions); err != nil {
			return err
		}
	}
	if h.DNS != nil && (h.DNS.AssignFailed > 0 || h.DNS.UpstreamFailed > 0 || h.DNS.BlockedNeedsCode > 0) {
		if _, err := fmt.Fprintf(w, "dns errors: %d assign, %d upstream, %d blocked (needs-code)\n", h.DNS.AssignFailed, h.DNS.UpstreamFailed, h.DNS.BlockedNeedsCode); err != nil {
			return err
		}
		recentDNS := h.DNS.Recent
		if len(recentDNS) > 5 {
			recentDNS = recentDNS[len(recentDNS)-5:]
		}
		for _, f := range recentDNS {
			from := ""
			if f.Client != "" {
				from = " (from " + f.Client + ")"
			}
			if _, err := fmt.Fprintf(w, "  %s [%s] %s%s: %s\n", f.Time.Local().Format(time.TimeOnly), f.Stage, f.Host, from, f.Reason); err != nil {
				return err
			}
		}
	}
	if h.Proxy == nil {
		return nil
	}
	if _, err := fmt.Fprintf(w, "proxy since %s: %d proxied, %d failed\n", h.Proxy.Started.Local().Format(time.DateTime), h.Proxy.Proxied, h.Proxy.Failed); err != nil {
		return err
	}
	recent := h.Proxy.Recent
	if len(recent) > 5 {
		recent = recent[len(recent)-5:]
	}
	for _, f := range recent {
		target := f.Host
		if f.Port != 0 {
			target = fmt.Sprintf("%s:%d", f.Host, f.Port)
		}
		if _, err := fmt.Fprintf(w, "  %s %s %s\n", f.Time.Local().Format(time.TimeOnly), target, f.Reason); err != nil {
			return err
		}
	}
	return nil
}

func storeOAuthClient(ctx context.Context, run runner.Runner, service, label, id, secret string) error {
	if !workvpn.ValidOAuthClient(id, secret) {
		return errors.New("this is not a Tailscale OAuth client ID and secret (tskey-client-...)")
	}
	line := fmt.Sprintf("add-generic-password -U -s %s -a %s -l %q -w %s:%s\n", service, oauthAccount, label, id, secret)
	if _, err := run.Run(ctx, runner.Command{Name: "security", Args: []string{"-i"}, Stdin: strings.NewReader(line), DiscardOutput: true}); err != nil {
		return errors.New("the Keychain did not accept the OAuth client") //nolint:gocritic // debt(cause): secret travels on stdin
	}
	return nil
}

func loadOAuthClientFor(ctx context.Context, run runner.Runner, service string, missing error) (*workvpn.TailscaleAPI, error) {
	result, err := run.Run(ctx, runner.Command{Name: "security", Args: []string{"find-generic-password", "-s", service, "-a", oauthAccount, "-w"}})
	id, secret, found := strings.Cut(strings.TrimSpace(string(result.Stdout)), ":")
	if err != nil || !found || !workvpn.ValidOAuthClient(id, secret) {
		return nil, missing
	}
	return workvpn.NewTailscaleAPI(ctx, tailscaleAPIBase, &http.Client{Timeout: 30 * time.Second}, id, secret)
}

func loadNativeOAuthClient(ctx context.Context, run runner.Runner, missing error) (*workvpn.TailscaleAPI, error) {
	return loadOAuthClientFor(ctx, run, nativeOAuthService, missing)
}

// guardFilesForScope selects the /etc/resolver guard files for scope:
// "off" installs no guards; "all" guards strict and prefer-vpn domains;
// "strict-only" (or empty) guards only strict domains and direct exceptions under them.
func guardFilesForScope(rules workvpn.Rules, suffixes []string, scope string) (map[string]string, error) {
	if scope == "off" {
		return map[string]string{}, nil
	}
	if rules.DNSAddress == "" {
		return nil, errors.New("cannot find the gateway's DNS address; check that it is running")
	}
	files := map[string]string{}
	if len(suffixes) == 0 {
		suffixes = append([]string{}, rules.ProxyDomains...)
		if scope == "all" {
			suffixes = append(suffixes, rules.PreferDomains...)
		}
		for _, name := range rules.DirectDomains {
			files[name] = rules.DirectDNSServer
		}
	}
	for _, suffix := range suffixes {
		files[suffix] = rules.DNSAddress
	}
	if len(files) == 0 {
		return nil, errors.New("the gateway has no hostname rules to guard")
	}
	for name, server := range files {
		if addr, err := netip.ParseAddr(server); !workvpn.ValidSuffix(name) || err != nil || !addr.Is4() {
			return nil, fmt.Errorf("guard %q needs a lower-case DNS suffix and an IPv4 nameserver", name)
		}
	}
	return files, nil
}

func guardContent(server, gateway string) string {
	note := "Rule names fail when the gateway is unreachable."
	if server != gateway {
		note = "Exception resolved publicly, outside the gateway."
	}
	return fmt.Sprintf("%s. %s\nnameserver %s\n", resolverMarker, note, server)
}

func guardScript(files map[string]string, gateway string) (string, error) {
	var b strings.Builder
	b.WriteString("set -e\n/bin/mkdir -p /etc/resolver\n")
	for _, name := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join("/etc/resolver", name)
		if existing, err := os.ReadFile(path); err == nil && !strings.HasPrefix(string(existing), resolverMarker) { // #nosec G304 -- validated DNS suffix under /etc/resolver
			return "", fmt.Errorf("%s exists and is not managed by Forge; leaving it unchanged", path)
		}
		fmt.Fprintf(&b, "/bin/cat > %s <<'FORGE_GUARD'\n%sFORGE_GUARD\n", shellQuote(path), guardContent(files[name], gateway))
	}
	b.WriteString("/usr/bin/dscacheutil -flushcache\n/usr/bin/killall -HUP mDNSResponder\n")
	return b.String(), nil
}

func guardsDiffer(files map[string]string) []string {
	var differ []string
	for _, name := range slices.Sorted(maps.Keys(files)) {
		data, err := os.ReadFile(filepath.Join("/etc/resolver", name))
		if err != nil || !strings.Contains(string(data), "\nnameserver "+files[name]+"\n") {
			differ = append(differ, name)
		}
	}
	return differ
}

func writeGuards(ctx context.Context, out, errOut io.Writer, files map[string]string, gateway string, remove bool) error {
	names := slices.Sorted(maps.Keys(files))
	r := runner.ExecRunner{}
	sudo := func(stdin []byte, args ...string) error {
		command := runner.Command{Name: "sudo", Args: args, Stdout: io.Discard, Stderr: errOut, Interactive: true}
		if stdin != nil {
			command.Stdin = bytes.NewReader(stdin)
		}
		if _, err := r.Run(ctx, command); err != nil {
			return fmt.Errorf("sudo %s failed: %w", args[0], err)
		}
		return nil
	}
	if tty, err := os.Open("/dev/tty"); err != nil {
		return errors.New("sudo needs a terminal for its password; run this command in a terminal window, not through a non-interactive shell") //nolint:gocritic // debt(cause): drops /dev/tty open error
	} else {
		_ = tty.Close()
	}
	if _, err := r.Run(ctx, runner.Command{Name: "sudo", Args: []string{"-v"}, Stdin: os.Stdin, Stdout: io.Discard, Stderr: errOut, Interactive: true}); err != nil {
		return fmt.Errorf("sudo authentication failed: %w", err)
	}
	if !remove {
		if err := sudo(nil, "/bin/mkdir", "-p", "/etc/resolver"); err != nil {
			return err
		}
	}
	for _, name := range names {
		path := filepath.Join("/etc/resolver", name)
		existing, readErr := os.ReadFile(path)
		if readErr == nil && !strings.HasPrefix(string(existing), resolverMarker) {
			return fmt.Errorf("%s exists and is not managed by Forge; leaving it unchanged", path)
		}
		if remove {
			if readErr == nil {
				if err := sudo(nil, "/bin/rm", "-f", path); err != nil {
					return err
				}
			}
			continue
		}
		if err := sudo([]byte(guardContent(files[name], gateway)), "/usr/bin/tee", path); err != nil {
			return err
		}
	}
	if err := sudo(nil, "/usr/bin/dscacheutil", "-flushcache"); err != nil {
		return err
	}
	if err := sudo(nil, "/usr/bin/killall", "-HUP", "mDNSResponder"); err != nil {
		return err
	}
	action := "Installed"
	if remove {
		action = "Removed"
	}
	_, err := fmt.Fprintf(out, "%s resolver guards for %s and flushed the DNS cache.\n", action, strings.Join(names, ", "))
	return err
}
