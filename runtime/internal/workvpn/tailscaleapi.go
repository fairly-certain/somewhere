package workvpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Forge creates keys for and deletes devices under these tags only.
const (
	BoatTag            = "tag:forge-boat"
	NativeTag          = "tag:forge-native"
	NativeOAuthService = "forge-vpn-native-oauth"
	OAuthAccount       = "oauth-client"
	TailscaleAPIBase   = "https://api.tailscale.com"
)

// ErrNoNativeOAuth reports that the login Keychain holds no native gateway OAuth client.
var ErrNoNativeOAuth = errors.New("no Tailscale OAuth client in the Keychain; run sw vpn setup (or sw-machined vpn native oauth)")

var (
	oauthIDPattern     = regexp.MustCompile(`^[A-Za-z0-9]{6,64}$`)
	oauthSecretPattern = regexp.MustCompile(`^tskey-client-[A-Za-z0-9-]{10,200}$`)
	boatDevicePattern  = regexp.MustCompile(`^boat-([a-z0-9]{4,32})(-[0-9]+)?$`)
	suffixPattern      = regexp.MustCompile(`^-[0-9]+$`)
)

// ValidOAuthClient accepts a Tailscale OAuth client ID and secret. The patterns also
// keep them safe to pass inside a Keychain command on stdin.
func ValidOAuthClient(id, secret string) bool {
	return oauthIDPattern.MatchString(id) && oauthSecretPattern.MatchString(secret)
}

// TailscaleAPI calls the Tailscale v2 API with an OAuth client's access token.
type TailscaleAPI struct {
	Base   string
	Client *http.Client
	token  string
}

// NewTailscaleAPIWithToken builds a TailscaleAPI client authenticated with an
// explicit API key or short-lived OAuth access token (for example a policy_file-scoped
// token passed to sw vpn tailnet sync).
func NewTailscaleAPIWithToken(base string, client *http.Client, token string) (*TailscaleAPI, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil, errors.New("tailscale API token is empty")
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &TailscaleAPI{Base: strings.TrimSuffix(base, "/"), Client: client, token: trimmed}, nil
}

// NewTailscaleAPI exchanges the OAuth client credentials for a short-lived access token.
func NewTailscaleAPI(ctx context.Context, base string, client *http.Client, id, secret string) (*TailscaleAPI, error) {
	api := &TailscaleAPI{Base: strings.TrimSuffix(base, "/"), Client: client}
	form := url.Values{"client_id": {id}, "client_secret": {secret}}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := api.call(ctx, http.MethodPost, "/api/v2/oauth/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()), &token); err != nil {
		return nil, fmt.Errorf("tailscale OAuth login failed: %w", err)
	}
	if token.AccessToken == "" {
		return nil, errors.New("tailscale OAuth login returned no token")
	}
	api.token = token.AccessToken
	return api, nil
}

func (a *TailscaleAPI) call(ctx context.Context, method, path, contentType string, body io.Reader, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, a.Base+path, body)
	if err != nil {
		return err
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if a.token != "" {
		request.Header.Set("Authorization", "Bearer "+a.token)
	}
	response, err := a.Client.Do(request)
	if err != nil {
		return fmt.Errorf("the Tailscale API is unreachable: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return err
	}
	if response.StatusCode/100 != 2 {
		var problem struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &problem)
		return fmt.Errorf("tailscale API %s %s returned %d %s", method, strings.SplitN(path, "?", 2)[0], response.StatusCode, problem.Message)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("the Tailscale API returned invalid JSON: %w", err)
	}
	return nil
}

// TailnetDevice is the part of a device record that pruning needs.
type TailnetDevice struct {
	NodeID    string    `json:"nodeId"`
	Name      string    `json:"name"`
	Tags      []string  `json:"tags"`
	LastSeen  time.Time `json:"lastSeen"`
	Expires   time.Time `json:"expires"`
	Connected bool      `json:"connectedToControl"`
}

// Label is the device's tailnet name without the tailnet suffix.
func (d TailnetDevice) Label() string { return strings.SplitN(d.Name, ".", 2)[0] }

// BoatSandbox returns the sandbox ID a Forge Boat device belongs to. Only devices
// tagged exactly tag:forge-boat with a boat- name qualify, so nothing else is ever deleted.
func (d TailnetDevice) BoatSandbox() (string, bool) {
	match := boatDevicePattern.FindStringSubmatch(d.Label())
	if match == nil || !slices.Equal(d.Tags, []string{BoatTag}) {
		return "", false
	}
	return "bx_" + match[1], true
}

// Devices lists the tailnet's devices.
func (a *TailscaleAPI) Devices(ctx context.Context) ([]TailnetDevice, error) {
	var list struct {
		Devices []TailnetDevice `json:"devices"`
	}
	err := a.call(ctx, http.MethodGet, "/api/v2/tailnet/-/devices?fields=all", "", nil, &list)
	return list.Devices, err
}

// DeleteBoatDevice deletes one device, refusing any that is not a Forge Boat device.
func (a *TailscaleAPI) DeleteBoatDevice(ctx context.Context, device TailnetDevice) error {
	if _, ok := device.BoatSandbox(); !ok || device.NodeID == "" {
		return fmt.Errorf("refusing to delete %s: not a Forge Boat device", device.Name)
	}
	return a.call(ctx, http.MethodDelete, "/api/v2/device/"+url.PathEscape(device.NodeID), "", nil, nil)
}

// NativeGateway reports whether the device is the native gateway node named hostname:
// tagged exactly tag:forge-native, under that name or Tailscale's suffixed form of it.
func (d TailnetDevice) NativeGateway(hostname string) bool {
	rest, ok := strings.CutPrefix(d.Label(), hostname)
	return ok && hostname != "" && (rest == "" || suffixPattern.MatchString(rest)) && slices.Equal(d.Tags, []string{NativeTag})
}

// DeleteNativeDevice deletes one native gateway node, refusing any other device.
func (a *TailscaleAPI) DeleteNativeDevice(ctx context.Context, device TailnetDevice, hostname string) error {
	if !device.NativeGateway(hostname) || device.NodeID == "" {
		return fmt.Errorf("refusing to delete %s: not the Forge native gateway %s", device.Name, hostname)
	}
	return a.call(ctx, http.MethodDelete, "/api/v2/device/"+url.PathEscape(device.NodeID), "", nil, nil)
}

// BoatAuthKey creates a single-use, pre-approved tag:forge-boat key valid for ten minutes.
func (a *TailscaleAPI) BoatAuthKey(ctx context.Context, sandbox string) ([]byte, error) {
	return a.authKey(ctx, BoatTag, false, "forge boat "+strings.TrimPrefix(sandbox, "bx_"))
}

// NativeAuthKey creates a single-use, pre-approved tag:forge-native key valid for ten
// minutes. Its node is ephemeral, so Tailscale also removes it soon after it goes offline.
func (a *TailscaleAPI) NativeAuthKey(ctx context.Context, hostname string) ([]byte, error) {
	return a.authKey(ctx, NativeTag, true, "forge native "+hostname)
}

func (a *TailscaleAPI) authKey(ctx context.Context, tag string, ephemeral bool, description string) ([]byte, error) {
	request := map[string]any{
		"capabilities": map[string]any{"devices": map[string]any{"create": map[string]any{
			"reusable": false, "ephemeral": ephemeral, "preauthorized": true, "tags": []string{tag},
		}}},
		"expirySeconds": 600,
		"description":   description,
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	var key struct {
		Key string `json:"key"`
	}
	if err := a.call(ctx, http.MethodPost, "/api/v2/tailnet/-/keys", "application/json", bytes.NewReader(body), &key); err != nil {
		return nil, err
	}
	if !ValidAuthKey(key.Key) {
		return nil, errors.New("the Tailscale API returned an invalid auth key")
	}
	return []byte(key.Key), nil
}

// StaleBoatDevices picks Forge Boat devices to delete: expired ones, and offline ones
// whose sandbox no longer exists. An online device is kept unless expired, so a sandbox
// outside the listed Boat account is never cut off.
func StaleBoatDevices(devices []TailnetDevice, sandboxes map[string]bool, now time.Time) []TailnetDevice {
	var stale []TailnetDevice
	for _, d := range devices {
		id, ok := d.BoatSandbox()
		if !ok {
			continue
		}
		expired := !d.Expires.IsZero() && d.Expires.Before(now)
		offline := !d.Connected && now.Sub(d.LastSeen) > 15*time.Minute
		if expired || (offline && !sandboxes[id]) {
			stale = append(stale, d)
		}
	}
	return stale
}

// SplitDNS returns the tailnet's split DNS: each domain and the nameservers that answer it.
func (a *TailscaleAPI) SplitDNS(ctx context.Context) (map[string][]string, error) {
	var out map[string][]string
	return out, a.call(ctx, http.MethodGet, "/api/v2/tailnet/-/dns/split-dns", "", nil, &out)
}

// SetSplitDNS points each domain at its nameservers, leaving other domains as they are.
func (a *TailscaleAPI) SetSplitDNS(ctx context.Context, domains map[string][]string) error {
	data, err := json.Marshal(domains)
	if err != nil {
		return err
	}
	return a.call(ctx, http.MethodPatch, "/api/v2/tailnet/-/dns/split-dns", "application/json", bytes.NewReader(data), nil)
}

// LoadOAuthClient reads a Tailscale OAuth client ID and secret from the login Keychain
// service entry and exchanges them for a TailscaleAPI client.
func LoadOAuthClient(ctx context.Context, run runner.Runner, service string, missing error) (*TailscaleAPI, error) {
	result, err := run.Run(ctx, runner.Command{
		Name: "security",
		Args: []string{"find-generic-password", "-s", service, "-a", OAuthAccount, "-w"},
	})
	id, secret, found := strings.Cut(strings.TrimSpace(string(result.Stdout)), ":")
	if err != nil || !found || !ValidOAuthClient(id, secret) {
		return nil, missing
	}
	return NewTailscaleAPI(ctx, TailscaleAPIBase, &http.Client{Timeout: 30 * time.Second}, id, secret)
}

// LoadNativeOAuthClient loads the native gateway's Tailscale OAuth client from the login Keychain.
func LoadNativeOAuthClient(ctx context.Context, run runner.Runner) (*TailscaleAPI, error) {
	return LoadOAuthClient(ctx, run, NativeOAuthService, ErrNoNativeOAuth)
}

// DeleteNativeNodes deletes the gateway's tag:forge-native nodes. Before a run it
// leaves online ones alone, so it never cuts off a gateway that is still serving.
func DeleteNativeNodes(ctx context.Context, log io.Writer, api *TailscaleAPI, hostname string, includeOnline bool) error {
	devices, err := api.Devices(ctx)
	if err != nil {
		return err
	}
	var deleted []string
	for _, d := range devices {
		if !d.NativeGateway(hostname) {
			continue
		}
		if d.Connected && !includeOnline {
			return fmt.Errorf("%s is already online; stop that gateway first", d.Label())
		}
		if err := api.DeleteNativeDevice(ctx, d, hostname); err != nil {
			return err
		}
		deleted = append(deleted, d.Label())
	}
	if len(deleted) > 0 {
		_, _ = fmt.Fprintln(log, "deleted tailnet nodes: "+strings.Join(deleted, ", "))
	}
	return nil
}
