package workvpn

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// WebStateFile holds paired controller devices, the pending pairing code and the alert topic.
const WebStateFile = StateDirectory + "/web.json"

// WebDevice is one paired browser. Only a hash of its credential is stored.
type WebDevice struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Login     string    `json:"login"`
	TokenHash string    `json:"token_sha256"`
	Created   time.Time `json:"created"`
	LastSeen  time.Time `json:"last_seen"`
}

// WebPairing is a short-lived, single-use code for adding one device.
type WebPairing struct {
	CodeHash string    `json:"code_sha256"`
	Name     string    `json:"name"`
	Expires  time.Time `json:"expires"`
	Failures int       `json:"failures"`
}

// WebState is the gateway's private controller state.
type WebState struct {
	Devices   []WebDevice `json:"devices"`
	Pairing   *WebPairing `json:"pairing,omitempty"`
	NtfyTopic string      `json:"ntfy_topic,omitempty"`
}

const (
	pairingLifetime    = 10 * time.Minute
	pairingMaxFailures = 5
	codeAlphabet       = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
)

func digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func randomToken(bytes int) (string, error) {
	data := make([]byte, bytes)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return strings.TrimRight(base32.StdEncoding.EncodeToString(data), "="), nil
}

// pairingCode returns ten unambiguous characters as XXXXX-XXXXX.
func pairingCode() (string, error) {
	data := make([]byte, 10)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	var b strings.Builder
	for i, v := range data {
		if i == 5 {
			b.WriteByte('-')
		}
		b.WriteByte(codeAlphabet[int(v)%len(codeAlphabet)])
	}
	return b.String(), nil
}

func normalCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

// WebStore reads and updates WebState under an exclusive file lock.
type WebStore struct{ Path string }

// Update runs change on the current state and saves it when change succeeds.
func (s WebStore) Update(change func(*WebState) error) error {
	lock, err := os.OpenFile(s.Path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	state, err := s.read()
	if err != nil {
		return err
	}
	if err := change(&state); err != nil {
		return err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return atomicfile.Write(s.Path, data, 0o600, 0o700)
}

// Read returns the current state without locking; readers tolerate a concurrent update.
func (s WebStore) Read() (WebState, error) { return s.read() }

func (s WebStore) read() (WebState, error) {
	var state WebState
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("invalid web controller state: %w", err)
	}
	return state, nil
}

// StartPairing replaces any pending pairing and returns the new code.
func (s WebStore) StartPairing(name string, now time.Time) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 || strings.ContainsAny(name, "\r\n\x00<>\"'&") {
		return "", errors.New("device name must be 1 to 40 plain characters")
	}
	code, err := pairingCode()
	if err != nil {
		return "", err
	}
	err = s.Update(func(state *WebState) error {
		state.Pairing = &WebPairing{CodeHash: digest(normalCode(code)), Name: name, Expires: now.Add(pairingLifetime)}
		return nil
	})
	return code, err
}

var errPairing = errors.New("pairing code is wrong or expired; create a new one with sw vpn web pair")

// CompletePairing turns a valid code into a device credential bound to login.
func (s WebStore) CompletePairing(code, login string, now time.Time) (string, WebDevice, error) {
	var token string
	var device WebDevice
	err := s.Update(func(state *WebState) error {
		p := state.Pairing
		if p == nil || now.After(p.Expires) || p.Failures >= pairingMaxFailures {
			state.Pairing = nil
			return errPairing
		}
		if subtle.ConstantTimeCompare([]byte(digest(normalCode(code))), []byte(p.CodeHash)) != 1 {
			p.Failures++
			return nil
		}
		var err error
		if token, err = randomToken(32); err != nil {
			return err
		}
		id, err := randomToken(5)
		if err != nil {
			return err
		}
		device = WebDevice{ID: strings.ToLower(id), Name: p.Name, Login: login, TokenHash: digest(token), Created: now, LastSeen: now}
		state.Devices = append(state.Devices, device)
		state.Pairing = nil
		return nil
	})
	if err == nil && token == "" {
		err = errPairing
	}
	return token, device, err
}

// Authenticate finds the device for token and login, refreshing its last-seen time hourly.
func (s WebStore) Authenticate(token, login string, now time.Time) (WebDevice, bool) {
	if token == "" || login == "" {
		return WebDevice{}, false
	}
	state, err := s.Read()
	if err != nil {
		return WebDevice{}, false
	}
	hash := digest(token)
	for _, d := range state.Devices {
		if subtle.ConstantTimeCompare([]byte(d.TokenHash), []byte(hash)) == 1 && d.Login == login {
			if now.Sub(d.LastSeen) > time.Hour {
				_ = s.Update(func(state *WebState) error {
					for i := range state.Devices {
						if state.Devices[i].ID == d.ID {
							state.Devices[i].LastSeen = now
						}
					}
					return nil
				})
			}
			return d, true
		}
	}
	return WebDevice{}, false
}

// Revoke removes one paired device.
func (s WebStore) Revoke(id string) error {
	return s.Update(func(state *WebState) error {
		before := len(state.Devices)
		state.Devices = slices.DeleteFunc(state.Devices, func(d WebDevice) bool { return d.ID == id })
		if len(state.Devices) == before {
			return errors.New("no paired device with that id")
		}
		return nil
	})
}

// PublicDevice is a device without its credential hash.
type PublicDevice struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Login    string    `json:"login"`
	Created  time.Time `json:"created"`
	LastSeen time.Time `json:"last_seen"`
}

// Devices lists paired devices without credential hashes.
func (s WebStore) Devices() ([]PublicDevice, error) {
	state, err := s.Read()
	if err != nil {
		return nil, err
	}
	devices := []PublicDevice{}
	for _, d := range state.Devices {
		devices = append(devices, PublicDevice{ID: d.ID, Name: d.Name, Login: d.Login, Created: d.Created, LastSeen: d.LastSeen})
	}
	return devices, nil
}

// SetAlerts enables alerts with a new random topic, or disables them.
func (s WebStore) SetAlerts(enable bool) (string, error) {
	topic := ""
	if enable {
		token, err := randomToken(15)
		if err != nil {
			return "", err
		}
		topic = "forge-vpn-" + strings.ToLower(token)
	}
	return topic, s.Update(func(state *WebState) error {
		state.NtfyTopic = topic
		return nil
	})
}

// AlertFor maps a VPN state to the message that needs a person, if any.
func AlertFor(state string, desired bool) string {
	switch state {
	case "needs-code":
		return "The work VPN needs a fresh code."
	case "authentication-failed":
		return "The work VPN rejected the code. Enter a fresh one."
	case "manual-renewal-required":
		return "The work VPN needs manual renewal. See the gateway runbook."
	case "disconnected":
		if desired {
			return "The work VPN disconnected."
		}
	case "unreachable":
		return "The work VPN gateway is unreachable over Tailscale."
	}
	return ""
}
