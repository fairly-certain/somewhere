package workvpn

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBoatSandboxOnlyMatchesForgeBoatDevices(t *testing.T) {
	for _, tc := range []struct {
		name string
		tags []string
		want string
	}{
		{"boat-example1.example.ts.net", []string{BoatTag}, "bx_example1"},
		{"boat-example1-1.example.ts.net", []string{BoatTag}, "bx_example1"},
		{"boat-example1.example.ts.net", []string{BoatTag, "tag:forge-vpn"}, ""},
		{"boat-example1.example.ts.net", nil, ""},
		{"sw-work-vpn.example.ts.net", []string{BoatTag}, ""},
		{"macbook.example.ts.net", nil, ""},
	} {
		got, ok := TailnetDevice{Name: tc.name, Tags: tc.tags}.BoatSandbox()
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s %v = %q, %v", tc.name, tc.tags, got, ok)
		}
	}
}

func TestNativeGatewayOnlyMatchesItsOwnTaggedNode(t *testing.T) {
	for _, tc := range []struct {
		name string
		tags []string
		want bool
	}{
		{"forge-native.example.ts.net", []string{NativeTag}, true},
		{"forge-native-2.example.ts.net", []string{NativeTag}, true},
		{"forge-native-spare.example.ts.net", []string{NativeTag}, false},
		{"forge-native.example.ts.net", nil, false},
		{"forge-native.example.ts.net", []string{NativeTag, "tag:forge-vpn"}, false},
		{"sw-work-vpn.example.ts.net", []string{NativeTag}, false},
	} {
		if got := (TailnetDevice{Name: tc.name, Tags: tc.tags}).NativeGateway("forge-native"); got != tc.want {
			t.Errorf("%s %v = %v", tc.name, tc.tags, got)
		}
	}
	if (TailnetDevice{Name: "x.t.ts.net", Tags: []string{NativeTag}}).NativeGateway("") {
		t.Error("an empty hostname matched")
	}
}

func TestStaleBoatDevicesKeepsLiveAndUnknownOnlineDevices(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	device := func(name string, connected bool, lastSeen, expires time.Duration) TailnetDevice {
		d := TailnetDevice{NodeID: "n" + name, Name: name + ".example.ts.net", Tags: []string{BoatTag}, Connected: connected, LastSeen: now.Add(-lastSeen)}
		if expires != 0 {
			d.Expires = now.Add(expires)
		}
		return d
	}
	devices := []TailnetDevice{
		device("boat-live1234", false, time.Hour, 0),          // sandbox exists, stopped: keep
		device("boat-gone1234", false, time.Hour, 0),          // sandbox deleted, offline: delete
		device("boat-other123", true, 0, 0),                   // not listed but online: keep
		device("boat-recent12", false, time.Minute, 0),        // not listed, just went offline: keep
		device("boat-logout12", false, time.Hour, -time.Hour), // logged out, expired: delete
		{NodeID: "nmac", Name: "mac.example.ts.net", LastSeen: now.Add(-48 * time.Hour)},
	}
	var names []string
	for _, d := range StaleBoatDevices(devices, map[string]bool{"bx_live1234": true, "bx_logout12": true}, now) {
		names = append(names, d.Label())
	}
	if strings.Join(names, ",") != "boat-gone1234,boat-logout12" {
		t.Fatalf("stale = %v", names)
	}
}

func TestTailscaleAPIUsesOAuthTokenAndRefusesOtherDevices(t *testing.T) {
	var mu sync.Mutex
	var deleted []string
	var keyRequest map[string]any
	var splitPatch map[string][]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/api/v2/oauth/token" {
			if r.FormValue("client_id") != "kTEST123" || r.FormValue("client_secret") != "tskey-client-kTEST123-secretsecret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"access-1"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer access-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tailnet/-/devices":
			_, _ = w.Write([]byte(`{"devices":[{"nodeId":"nB","name":"boat-abcd1234.t.ts.net","tags":["tag:forge-boat"]}]}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v2/device/"):
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/api/v2/device/"))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tailnet/-/dns/split-dns":
			_, _ = w.Write([]byte(`{"acme.example":["100.64.0.1"]}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v2/tailnet/-/dns/split-dns":
			_ = json.NewDecoder(r.Body).Decode(&splitPatch)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/tailnet/-/keys":
			_ = json.NewDecoder(r.Body).Decode(&keyRequest)
			_, _ = w.Write([]byte(`{"key":"tskey-auth-kNEW-abcdefghijklmnop"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	ctx := context.Background()
	if _, err := NewTailscaleAPI(ctx, server.URL, server.Client(), "kTEST123", "tskey-client-kTEST123-wrongwrong"); err == nil {
		t.Fatal("wrong secret accepted")
	}
	api, err := NewTailscaleAPI(ctx, server.URL, server.Client(), "kTEST123", "tskey-client-kTEST123-secretsecret")
	if err != nil {
		t.Fatal(err)
	}
	devices, err := api.Devices(ctx)
	if err != nil || len(devices) != 1 {
		t.Fatalf("devices = %v, %v", devices, err)
	}
	if err := api.DeleteBoatDevice(ctx, devices[0]); err != nil {
		t.Fatal(err)
	}
	if err := api.DeleteBoatDevice(ctx, TailnetDevice{NodeID: "nGW", Name: "forge-work-vpn.t.ts.net", Tags: []string{"tag:forge-vpn"}}); err == nil {
		t.Fatal("deleted a device that is not a Forge Boat device")
	}
	key, err := api.BoatAuthKey(ctx, "bx_abcd1234")
	if err != nil || string(key) != "tskey-auth-kNEW-abcdefghijklmnop" {
		t.Fatalf("key = %q, %v", key, err)
	}
	if err := api.DeleteNativeDevice(ctx, devices[0], "boat-abcd1234"); err == nil {
		t.Fatal("deleted a Boat device as a native gateway")
	}
	if err := api.DeleteNativeDevice(ctx, TailnetDevice{NodeID: "nN", Name: "forge-native.t.ts.net", Tags: []string{NativeTag}}, "forge-native"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	create := keyRequest["capabilities"].(map[string]any)["devices"].(map[string]any)["create"].(map[string]any)
	mu.Unlock()
	if create["reusable"] != false || create["ephemeral"] != false || create["preauthorized"] != true || keyRequest["expirySeconds"] != float64(600) {
		t.Fatalf("boat key request = %v", keyRequest)
	}
	if _, err := api.NativeAuthKey(ctx, "forge-native"); err != nil {
		t.Fatal(err)
	}
	split, err := api.SplitDNS(ctx)
	if err != nil || split["acme.example"][0] != "100.64.0.1" {
		t.Fatalf("split DNS %v, %v", split, err)
	}
	if err := api.SetSplitDNS(ctx, map[string][]string{"acme.example": {"100.64.0.3"}}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if splitPatch["acme.example"][0] != "100.64.0.3" {
		t.Fatalf("patch %v", splitPatch)
	}
	create = keyRequest["capabilities"].(map[string]any)["devices"].(map[string]any)["create"].(map[string]any)
	if create["reusable"] != false || create["ephemeral"] != true || create["preauthorized"] != true || create["tags"].([]any)[0] != NativeTag {
		t.Fatalf("native key request = %v", keyRequest)
	}
	if strings.Join(deleted, ",") != "nB,nN" {
		t.Fatalf("deleted = %v", deleted)
	}
}

func TestHasACLTestsParsesHuJSONAndRequiresNonEmptyTests(t *testing.T) {
	withTests := []byte(`{
		// Tailnet policy comment
		"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"],}],
		/* block comment */
		"tests": [
			{"src": "user@example.com", "accept": ["198.19.0.1:443"],},
		],
	}`)
	ok, err := HasACLTests(withTests)
	if err != nil || !ok {
		t.Fatalf("HasACLTests(withTests) = (%v, %v), want (true, nil)", ok, err)
	}
	noTests := []byte(`{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`)
	ok, err = HasACLTests(noTests)
	if err != nil || ok {
		t.Fatalf("HasACLTests(noTests) = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestTailscaleAPIACLGetValidateSetAndETagLocking(t *testing.T) {
	var mu sync.Mutex
	currentETag := `"etag-v1"`
	livePolicy := []byte(`{"grants": [], "tests": [{"src": "a", "accept": ["1.2.3.4:443"]}]}`)
	validated := false

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tskey-api-policy" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tailnet/-/acl":
			w.Header().Set("ETag", currentETag)
			_, _ = w.Write(livePolicy)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/tailnet/-/acl/validate":
			validated = true
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/tailnet/-/acl":
			if r.Header.Get("If-Match") != currentETag {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = w.Write([]byte(`{"message":"etag mismatch"}`))
				return
			}
			currentETag = `"etag-v2"`
			w.Header().Set("ETag", currentETag)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	api, err := NewTailscaleAPIWithToken(server.URL, server.Client(), "tskey-api-policy")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	raw, etag, err := api.GetACL(ctx, "-")
	if err != nil || etag != `"etag-v1"` || len(raw) == 0 {
		t.Fatalf("GetACL = (%d bytes, %q, %v)", len(raw), etag, err)
	}
	if err := api.ValidateACL(ctx, "-", raw); err != nil || !validated {
		t.Fatalf("ValidateACL = %v, validated=%v", err, validated)
	}
	if _, err := api.SetACL(ctx, "-", raw, ""); err == nil {
		t.Fatal("expected error on empty ETag")
	}
	if _, err := api.SetACL(ctx, "-", raw, `"stale-etag"`); err == nil || !strings.Contains(err.Error(), "412") {
		t.Fatalf("expected 412 error on stale ETag, got %v", err)
	}
	nextETag, err := api.SetACL(ctx, "-", raw, etag)
	if err != nil || nextETag != `"etag-v2"` {
		t.Fatalf("SetACL = (%q, %v), want etag-v2", nextETag, err)
	}
}
