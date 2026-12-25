package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

// machineBrowserOpener launches a URL in the user's browser; tests override it.
var machineBrowserOpener = func() BrowserOpener {
	return hostBrowserOpener(exec.LookPath)
}

// boatPreviewAPIBase is the base URL for Boat.dev preview-host token lookups;
// tests override it with an httptest.Server URL.
var boatPreviewAPIBase = "https://boat.dev/api/v1"

// boatPreviewHTTPClient is the HTTP client used for remote preview URL lookups.
var boatPreviewHTTPClient = &http.Client{Timeout: 15 * time.Second}

// machineURLResult is the structured payload emitted by `forge machine url`.
type machineURLResult struct {
	Machine          string `json:"machine" yaml:"machine"`
	Provider         string `json:"provider,omitempty" yaml:"provider,omitempty"`
	ProviderInstance string `json:"provider_instance,omitempty" yaml:"provider_instance,omitempty"`
	ExternalID       string `json:"external_id,omitempty" yaml:"external_id,omitempty"`
	Port             int    `json:"port" yaml:"port"`
	URL              string `json:"url" yaml:"url"`
	TokenProtected   bool   `json:"token_protected,omitempty" yaml:"token_protected,omitempty"`
	TokenIncluded    bool   `json:"token_included,omitempty" yaml:"token_included,omitempty"`
	Opened           bool   `json:"opened,omitempty" yaml:"opened,omitempty"`

	// requiresForward marks an address that only opens with the provider's own auth headers,
	// which stay in swd, so the CLI cannot try it itself.
	requiresForward bool
}

func newMachineURL(options *globalOptions, daemon daemonPaths) *cobra.Command {
	port := 30000
	openBrowser := false
	includeToken := false
	host := ""
	var wait time.Duration
	command := &cobra.Command{
		Use:   "url <name>",
		Short: "Print or open a machine's browser URL across local and remote compute providers",
		Long: "Resolves a machine's HTTP/HTTPS endpoint from swd's machines View for any compute provider\n" +
			"(Firecracker, Apple, Docker, Boat.dev, or other remote providers).\n\n" +
			"For token-protected remote previews (such as Boat.dev edge HTTPS), the default output strips\n" +
			"the preview token so credentials never leak into logs or transcripts. Pass --open to launch\n" +
			"the authenticated URL directly in your browser, or --token to print it explicitly.\n\n" +
			"A machine that has only just started can have no address yet. --wait DURATION holds until it\n" +
			"has one, and with --port until something answers there. An HTTP 502, 503 or 504 does not count\n" +
			"as an answer, because a provider's edge sends those while nothing listens.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if port < 1 || port > 65535 {
				return clierror.New("SW_MACHINE_URL_PORT_INVALID", fmt.Sprintf("port %d must be between 1 and 65535", port))
			}
			if wait < 0 {
				return clierror.New("SW_MACHINE_URL_WAIT_INVALID", fmt.Sprintf("--wait %s must not be negative", wait))
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			lookup := machineURLLookup{
				access: access, name: args[0], host: host, localHost: localHostName(options.config),
				port: port, open: openBrowser, token: includeToken,
			}
			var result machineURLResult
			var launchURL string
			if wait > 0 {
				result, launchURL, err = lookup.waitFor(cmd.Context(), wait, cmd.Flags().Changed("port"))
			} else {
				result, launchURL, _, err = lookup.resolve(cmd.Context())
			}
			if err != nil {
				return err
			}
			if openBrowser && launchURL != "" {
				opened, openErr := machineBrowserOpener()(cmd.Context(), launchURL)
				if openErr != nil {
					return clierror.New("SW_MACHINE_URL_OPEN_FAILED", "cannot open URL in browser").WithCause(openErr)
				}
				result.Opened = opened
				if !opened && !structured(options.format) {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "sw: no graphical browser available in this session; re-run with --token locally to copy the authenticated URL")
				}
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.URL)
			if err != nil {
				return err
			}
			if result.TokenProtected && !result.TokenIncluded && !result.Opened {
				if result.Provider == "daytona" || result.Provider == "e2b" {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "note: %s previews require auth headers; run `sw machine forward %s %d` to open http://127.0.0.1:%d locally through swd\n", result.Provider, args[0], port, port)
				} else {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "note: preview is token-protected; run `sw machine url %s --port %d --open` on a desktop or pass `--token` locally\n", args[0], port)
				}
			}
			return nil
		},
	}
	command.Flags().IntVar(&port, "port", 30000, "Guest TCP port to open or print")
	command.Flags().BoolVar(&openBrowser, "open", false, "Open the resolved URL in the default browser (uses a short-lived token without printing it)")
	command.Flags().BoolVar(&includeToken, "token", false, "Include the short-lived preview token in stdout for token-protected remote previews")
	command.Flags().DurationVar(&wait, "wait", 0, "Hold until the address exists, and with --port until something answers there (such as 30s or 2m)")
	command.Flags().StringVar(&host, "host", "", "Host the machine is on, as sw fleet names it, when its name is on more than one")
	return command
}

func resolveServerPreviewURL(ctx context.Context, client daemonClient, row viewMachine, port int, wantToken bool) (machineURLResult, string, bool, error) {
	args := map[string]any{
		"machine":  row.Machine,
		"port":     port,
		"instance": row.ProviderInstance,
	}
	// Instance names (especially "local") can be identical on different hosts.
	// Keep the selected catalogue owner even when the user omitted --host.
	if !isLocalMachineRow(row) {
		if !authorityEntry(row.Owner) || !strings.HasPrefix(row.Source, row.Owner+"/") {
			return machineURLResult{}, "", false, clierror.New("SW_FLEET_HOST_INVALID", "Cannot verify which host owns this workspace. Refresh the fleet and try again.")
		}
		args["owner"] = row.Owner
	}
	reqBody, err := json.Marshal(args)
	if err != nil {
		return machineURLResult{}, "", false, err
	}
	var env struct {
		Preview struct {
			Machine          string `json:"machine"`
			Provider         string `json:"provider"`
			ProviderInstance string `json:"provider_instance"`
			ExternalID       string `json:"external_id"`
			Port             int    `json:"port"`
			URL              string `json:"url"`
			LaunchURL        string `json:"launch_url"`
			TokenProtected   bool   `json:"token_protected"`
			RequiresForward  bool   `json:"requires_forward"`
			Access           string `json:"access"`
		} `json:"preview"`
	}
	status, err := client.do(ctx, http.MethodPost, "/v1/preview/url", reqBody, &env)
	if err != nil {
		// Fall back to local View synthesis ONLY when the daemon lacks /v1/preview/url.
		// Propagate real daemon refusals (such as HTTP 422 SW_MACHINE_NOT_RUNNING) directly.
		if isLocalMachineRow(row) && (status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented) {
			return machineURLResult{}, "", false, nil
		}
		return machineURLResult{}, "", false, refusedAt(err)
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented || strings.TrimSpace(env.Preview.URL) == "" {
		if !isLocalMachineRow(row) {
			return machineURLResult{}, "", false, clierror.New("SW_FLEET_HOST_INVALID", "The selected host did not return a preview URL. Check its connection and version.")
		}
		return machineURLResult{}, "", false, nil
	}
	p := env.Preview
	launch := p.URL
	if p.LaunchURL != "" {
		launch = p.LaunchURL
	}
	res := machineURLResult{
		Machine:          cmpOr(row.Fleet.Name, p.Machine),
		Provider:         p.Provider,
		ProviderInstance: p.ProviderInstance,
		ExternalID:       p.ExternalID,
		Port:             p.Port,
		URL:              p.URL,
		TokenProtected:   p.TokenProtected,
		requiresForward:  p.RequiresForward,
	}
	if wantToken && p.LaunchURL != "" {
		res.URL = p.LaunchURL
		res.TokenIncluded = true
	}
	return res, launch, true, nil
}

func resolveMachineURL(ctx context.Context, row viewMachine, port int, wantOpen, wantToken bool) (machineURLResult, string, error) {
	if state := strings.TrimSpace(cmpOr(row.Observed, row.Fleet.State)); state != "" && state != "running" {
		return machineURLResult{}, "", clierror.New(
			"SW_MACHINE_NOT_RUNNING",
			fmt.Sprintf("machine %q is not running (state: %s)", cmpOr(row.Fleet.Name, row.Machine), state),
		)
	}
	provider := row.Fleet.Provider
	if provider == "" {
		if kind, _, ok := strings.Cut(row.Machine, "/"); ok {
			provider = kind
		}
	}
	res := machineURLResult{
		Machine:          row.Fleet.Name,
		Provider:         provider,
		ProviderInstance: row.ProviderInstance,
		ExternalID:       row.ExternalID,
		Port:             port,
	}
	addr := strings.TrimSpace(cmpOr(row.Address, row.Fleet.Address))

	// Boat.dev sandboxes serve edge HTTPS previews via POST /sandboxes/{id}/host.
	if provider == "boat" {
		res.TokenProtected = true
		cleanBase := stripURLToken(addr)
		needAPI := wantOpen || wantToken || cleanBase == "" || !strings.HasPrefix(cleanBase, "http") || !boatURLMatchesPort(cleanBase, port)
		if needAPI && row.ExternalID != "" {
			rawURL, err := fetchBoatPreviewURL(ctx, row.ExternalID, port)
			if err != nil {
				if !wantOpen && !wantToken && cleanBase != "" && strings.HasPrefix(cleanBase, "http") {
					res.URL = cleanBase
					return res, cleanBase, nil
				}
				return machineURLResult{}, "", err
			}
			stripped := stripURLToken(rawURL)
			res.TokenProtected = stripped != rawURL
			if wantToken {
				res.URL = rawURL
				res.TokenIncluded = res.TokenProtected
			} else {
				res.URL = stripped
			}
			return res, rawURL, nil
		}
		if cleanBase == "" {
			return machineURLResult{}, "", clierror.New("SW_MACHINE_URL_UNAVAILABLE", fmt.Sprintf("machine %q has no exposed URL yet (state: %s)", row.Fleet.Name, row.Observed))
		}
		res.URL = cleanBase
		return res, cleanBase, nil
	}

	// Header-authenticated port-prefixed edge providers (Daytona, E2B): rewrite the
	// `<port>-<id>.<domain>` prefix when `--port` differs from the cached default port,
	// and mark TokenProtected so callers know to use `forge machine forward` (handled in
	// forged without exposing provider keys to the CLI).
	if provider == "daytona" || provider == "e2b" {
		rewritten := rewritePortPrefixedEdgeURL(addr, row.ExternalID, provider, port)
		if rewritten != "" {
			res.URL = rewritten
			res.TokenProtected = true
			res.requiresForward = true
			return res, rewritten, nil
		}
	}

	// Generic remote provider advertising an HTTP(S) address directly.
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		clean := stripURLToken(addr)
		res.TokenProtected = clean != addr
		if wantToken {
			res.URL = addr
			res.TokenIncluded = res.TokenProtected
		} else {
			res.URL = clean
		}
		return res, addr, nil
	}

	// Local or direct-IP providers (Firecracker, Apple, Docker, LAN/Tailscale).
	switch {
	case port == 30000 && row.Fleet.FrontendURL != "":
		res.URL = row.Fleet.FrontendURL
	case port == 8080 && row.Fleet.MISURL != "":
		res.URL = row.Fleet.MISURL
	case !replicated(row.Source) && isLocalComputeProvider(row.Fleet.Provider):
		res.URL = fmt.Sprintf("http://%s.sw.localhost:%d/", row.Fleet.Name, port)
	case addr != "":
		res.URL = fmt.Sprintf("http://%s:%d/", addr, port)
	default:
		res.URL = fmt.Sprintf("http://%s.sw.localhost:%d/", row.Fleet.Name, port)
	}
	return res, res.URL, nil
}

func boatURLMatchesPort(raw string, port int) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return strings.Contains(u.Hostname(), fmt.Sprintf("-%d.", port))
}

func stripURLToken(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	if !q.Has("_token") {
		return strings.TrimRight(raw, "/")
	}
	q.Del("_token")
	u.RawQuery = q.Encode()
	return strings.TrimRight(u.String(), "/")
}

func fetchBoatPreviewURL(ctx context.Context, sandboxID string, port int) (string, error) {
	apiKey := readBoatAPIKey()
	if apiKey == "" {
		return "", clierror.New("SW_PROVIDER_CREDENTIALS_MISSING", "BOAT_API_KEY is not set in the environment or ~/.config/somewhere/secrets.env").
			WithHint("Set BOAT_API_KEY or add it to ~/.config/somewhere/secrets.env to mint a Boat.dev preview URL.")
	}
	payload, err := json.Marshal(map[string]int{"port": port})
	if err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(boatPreviewAPIBase, "/") + "/sandboxes/" + url.PathEscape(sandboxID) + "/host"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := boatPreviewHTTPClient.Do(req)
	if err != nil {
		return "", clierror.New("SW_MACHINE_URL_LOOKUP_FAILED", "cannot reach boat.dev preview endpoint").WithCause(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", clierror.New("SW_MACHINE_URL_LOOKUP_FAILED", fmt.Sprintf("boat.dev preview lookup returned HTTP %d", resp.StatusCode))
	}
	var parsed struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || strings.TrimSpace(parsed.URL) == "" {
		return "", clierror.New("SW_MACHINE_URL_LOOKUP_FAILED", "boat.dev preview response did not contain a url")
	}
	return strings.TrimSpace(parsed.URL), nil
}

// readBoatAPIKey reads BOAT_API_KEY from the process environment or the user's
// private secrets.env file. Never returns or logs the key in errors.
func readBoatAPIKey() string {
	return readSecretEnvKey("BOAT_API_KEY")
}

// readSecretEnvKey reads a single secret variable from the process environment or
// ~/.config/somewhere/secrets.env. Never logs or returns secret values in errors.
func readSecretEnvKey(envVar string) string {
	if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	f, err := os.Open(filepath.Join(home, ".config", "somewhere", "secrets.env"))
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != envVar {
			continue
		}
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		if v != "" {
			return v
		}
	}
	return ""
}

// rewritePortPrefixedEdgeURL returns `https://<port>-<externalID>.<domain>` for
// port-prefixed remote providers (Daytona and E2B), preserving the observed domain
// when available and never contacting provider APIs directly from the CLI.
func rewritePortPrefixedEdgeURL(addr, externalID, provider string, port int) string {
	clean := stripURLToken(addr)
	if strings.HasPrefix(clean, "https://") || strings.HasPrefix(clean, "http://") {
		if u, err := url.Parse(clean); err == nil && u.Host != "" {
			host := u.Hostname()
			if dash := strings.IndexByte(host, '-'); dash > 0 && isAllDigits(host[:dash]) {
				u.Host = fmt.Sprintf("%d%s", port, host[dash:])
				return strings.TrimRight(u.String(), "/")
			}
			return clean
		}
	}
	if externalID != "" && provider == "e2b" {
		return fmt.Sprintf("https://%d-%s.e2b.app", port, externalID)
	}
	return ""
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
