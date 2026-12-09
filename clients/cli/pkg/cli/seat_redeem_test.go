package cli

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// seatRedeemHost is a host's tailnet listener answering POST /v1/devices/seat/redeem as swd
// does: X-Sw-API, a fresh timestamp, and a P-256 signature by the presented SPKI over
// sw-seat-pair-v1 for a token it minted.
type seatRedeemHost struct {
	server *httptest.Server
	pin    string
	mu     sync.Mutex
	spent  map[string]bool
	keys   []string
}

func newSeatRedeemHost(t *testing.T, now time.Time) *seatRedeemHost {
	t.Helper()
	h := &seatRedeemHost{spent: map[string]bool{}}
	h.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refuse := func(status int, reason, msg string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"reason": reason, "message": msg}})
		}
		if r.URL.Path != seatRedeemPath || r.Header.Get("X-Sw-API") != "1" {
			refuse(http.StatusForbidden, "SW_REQUEST_HEADER", "not a redemption")
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Token, ControllerKeyID, SPKI, Label, Sig string
			TS                                       int64
		}
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		body.Token, _ = m["token"].(string)
		body.ControllerKeyID, _ = m["controller_key_id"].(string)
		body.SPKI, _ = m["controller_spki_b64"].(string)
		body.Label, _ = m["label"].(string)
		body.Sig, _ = m["signature_b64"].(string)
		if ts, ok := m["timestamp_unix_s"].(float64); ok {
			body.TS = int64(ts)
		}
		spki, _ := base64.StdEncoding.DecodeString(body.SPKI)
		sum := sha256.Sum256(spki)
		if "p256:"+hex.EncodeToString(sum[:]) != body.ControllerKeyID {
			refuse(http.StatusForbidden, "SW_SEAT_REQUEST_SIGNATURE", "key ID mismatch")
			return
		}
		pub, err := x509.ParsePKIXPublicKey(spki)
		key, ok := pub.(*ecdsa.PublicKey)
		if err != nil || !ok {
			refuse(http.StatusForbidden, "SW_SEAT_REQUEST_SIGNATURE", "not P-256")
			return
		}
		sig, _ := base64.StdEncoding.DecodeString(body.Sig)
		digest := sha256.Sum256(fmt.Appendf(nil, "sw-seat-pair-v1\n%s\n%s\n%d", body.Token, body.ControllerKeyID, body.TS))
		if !ecdsa.VerifyASN1(key, digest[:], sig) || body.TS != now.Unix() {
			refuse(http.StatusForbidden, "SW_SEAT_REQUEST_SIGNATURE", "bad signature")
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if body.Token != "tok_abc" || h.spent[body.Token] {
			refuse(http.StatusForbidden, "SW_SEAT_PAIR_TOKEN", "the pairing token is unknown, expired or already redeemed")
			return
		}
		h.spent[body.Token] = true
		h.keys = append(h.keys, body.ControllerKeyID)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"grant_id": "sgr_01", "controller_key_id": body.ControllerKeyID, "client_device_id": "cdv_01", "label": body.Label,
		})
	}))
	h.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	h.server.StartTLS()
	t.Cleanup(h.server.Close)
	leaf := h.server.Certificate()
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	h.pin = hex.EncodeToString(sum[:])
	return h
}

func (h *seatRedeemHost) uri(pin string, addrs ...string) string {
	u, _ := url.Parse(h.server.URL)
	if len(addrs) == 0 {
		addrs = []string{u.Host}
	}
	return "sw://pair?daemon=dmn_01HOST&token=tok_abc&tls_pin=" + pin + "&addrs=" + strings.Join(addrs, ",")
}

func TestSeatRedeemSignsWithALocalKeyAndPinsTheHost(t *testing.T) {
	now := time.Unix(1796832000, 0)
	origNow, origHome := seatNow, seatHome
	t.Cleanup(func() { seatNow, seatHome = origNow, origHome })
	home := t.TempDir()
	seatNow = func() time.Time { return now }
	seatHome = func() (string, error) { return home, nil }
	host := newSeatRedeemHost(t, now)
	f := newFakeForged(t)

	// A wrong pin never sends the token.
	if _, _, err := runCLIWithFake(t, f, nil, "admin", "seat", "redeem", host.uri(strings.Repeat("00", 32))); err == nil {
		t.Fatal("a mismatched TLS pin was accepted")
	}
	// An unreachable first route falls through to the next.
	u, _ := url.Parse(host.server.URL)
	stdout, stderr, err := runCLIWithFake(t, f, nil, "admin", "seat", "redeem", host.uri(host.pin, "127.0.0.1:1", u.Host), "--label", "desk")
	if err != nil {
		t.Fatalf("redeem: %v\n%s", err, stderr)
	}
	keyPath := filepath.Join(home, ".somewhere", seatControllerKeyFile)
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("controller key %s: %v %v", keyPath, info, err)
	}
	if len(host.keys) != 1 || !strings.Contains(stdout, "Redeemed pairing with dmn_01HOST as "+host.keys[0]+" [sgr_01]") {
		t.Fatalf("redeem output %q, keys %v", stdout, host.keys)
	}
	// The key persists: a second machine identity is not minted, and the spent token is refused.
	key, err := loadOrCreateSeatKey(keyPath)
	if err != nil || key.keyID != host.keys[0] {
		t.Fatalf("reloaded key %v, %v", key.keyID, err)
	}
	_, _, err = runCLIWithFake(t, f, nil, "admin", "seat", "redeem", host.uri(host.pin), "-o", "json")
	if err == nil || !strings.Contains(err.Error(), "already redeemed") {
		t.Fatalf("a spent token: %v", err)
	}
	// An iroh-only URI names no route this CLI can dial.
	if _, _, err := runCLIWithFake(t, f, nil, "admin", "seat", "redeem", "sw://pair?daemon=d&token=t&iroh=abc"); err == nil {
		t.Error("an iroh-only URI was redeemed")
	}
	if _, _, err := runCLIWithFake(t, f, nil, "admin", "seat", "redeem", "https://pair?daemon=x&token=y"); err == nil {
		t.Error("a non-sw:// URI was redeemed")
	}
}
