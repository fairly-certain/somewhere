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
)

// Forge creates keys for and deletes devices under these tags only.
const (
	BoatTag   = "tag:forge-boat"
	NativeTag = "tag:forge-native"
)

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
// token passed to forge vpn tailnet sync).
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

// HasACLTests parses a Tailscale HuJSON policy (stripping comments and trailing commas)
// and reports whether it declares a non-empty top-level "tests" array.
func HasACLTests(policy []byte) (bool, error) {
	cleaned := stripHuJSON(policy)
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &doc); err != nil {
		return false, fmt.Errorf("parse HuJSON policy: %w", err)
	}
	raw, ok := doc["tests"]
	if !ok {
		return false, nil
	}
	var tests []json.RawMessage
	if err := json.Unmarshal(raw, &tests); err != nil {
		return false, fmt.Errorf("parse policy \"tests\" array: %w", err)
	}
	return len(tests) > 0, nil
}

// stripHuJSON converts HuJSON (// comments, /* */ comments, trailing commas) into strict JSON.
func stripHuJSON(in []byte) []byte {
	var noComments []byte
	inString := false
	escaped := false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inString {
			noComments = append(noComments, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			noComments = append(noComments, c)
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '/' {
			for i < len(in) && in[i] != '\n' {
				i++
			}
			if i < len(in) {
				noComments = append(noComments, '\n')
			}
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '*' {
			i += 2
			for i+1 < len(in) && (in[i] != '*' || in[i+1] != '/') {
				i++
			}
			i++
			continue
		}
		noComments = append(noComments, c)
	}
	// Strip trailing commas before '}' or ']'.
	out := make([]byte, 0, len(noComments))
	inString = false
	escaped = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\r' || noComments[j] == '\n') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func aclTailnet(tailnet string) string {
	trimmed := strings.TrimSpace(tailnet)
	if trimmed == "" {
		return "-"
	}
	return url.PathEscape(trimmed)
}

// GetACL fetches the live Tailscale policy file in HuJSON form together with its ETag.
func (a *TailscaleAPI) GetACL(ctx context.Context, tailnet string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	path := "/api/v2/tailnet/" + aclTailnet(tailnet) + "/acl"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.Base+path, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/hujson")
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := a.Client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("the Tailscale API is unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode/100 != 2 {
		var problem struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &problem)
		return nil, "", fmt.Errorf("tailscale API GET %s returned %d %s", path, resp.StatusCode, strings.TrimSpace(problem.Message))
	}
	return data, strings.TrimSpace(resp.Header.Get("ETag")), nil
}

// ValidateACL runs Tailscale's server-side policy syntax and "tests" validation without mutating the tailnet.
func (a *TailscaleAPI) ValidateACL(ctx context.Context, tailnet string, policy []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	path := "/api/v2/tailnet/" + aclTailnet(tailnet) + "/acl/validate"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Base+path, bytes.NewReader(policy))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/hujson")
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := a.Client.Do(req)
	if err != nil {
		return fmt.Errorf("the Tailscale API is unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	var body struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(data, &body)
	if resp.StatusCode/100 != 2 || strings.TrimSpace(body.Message) != "" {
		msg := strings.TrimSpace(body.Message)
		if msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		return fmt.Errorf("tailscale ACL validation failed (%d): %s", resp.StatusCode, msg)
	}
	return nil
}

// SetACL updates the live Tailscale policy with optimistic concurrency locking via If-Match ETag.
func (a *TailscaleAPI) SetACL(ctx context.Context, tailnet string, policy []byte, etag string) (string, error) {
	if strings.TrimSpace(etag) == "" {
		return "", errors.New("refusing to update Tailscale ACL without an If-Match ETag")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	path := "/api/v2/tailnet/" + aclTailnet(tailnet) + "/acl"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Base+path, bytes.NewReader(policy))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/hujson")
	req.Header.Set("If-Match", etag)
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := a.Client.Do(req)
	if err != nil {
		return "", fmt.Errorf("the Tailscale API is unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusPreconditionFailed {
		return "", errors.New("tailscale ACL changed concurrently (412 ETag mismatch); re-run sw vpn tailnet sync")
	}
	if resp.StatusCode/100 != 2 {
		var problem struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &problem)
		return "", fmt.Errorf("tailscale API POST %s returned %d %s", path, resp.StatusCode, strings.TrimSpace(problem.Message))
	}
	return strings.TrimSpace(resp.Header.Get("ETag")), nil
}
