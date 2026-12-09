package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

// sw admin seat redeem redeems another host's sw://pair URI as this machine's controller: it
// holds a software P-256 controller key (PKCS#8, 0600) beside the CLI's state, signs the
// single-use token with it (sw-seat-pair-v1), and posts the redemption straight to the host
// on the URI's direct routes, pinning the host's TLS key by the URI's tls_pin. The host then
// grants and enrols this key (p256:<sha256 of its SPKI>).

const (
	// seatPairDomain is the frozen domain separator of a redemption signature.
	seatPairDomain = "sw-seat-pair-v1"
	// seatControllerKeyFile is the controller key's file name under ~/.somewhere.
	seatControllerKeyFile = "seat-controller.pk8"
	seatRedeemTimeout     = 10 * time.Second
)

var (
	// seatNow and seatHome are the clock and home directory redemption uses; tests replace them.
	seatNow  = time.Now
	seatHome = os.UserHomeDir
)

// seatControllerKey is this machine's P-256 controller identity.
type seatControllerKey struct {
	key     *ecdsa.PrivateKey
	spkiDER []byte
	keyID   string
}

func newSeatControllerKey(key *ecdsa.PrivateKey) (seatControllerKey, error) {
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return seatControllerKey{}, err
	}
	sum := sha256.Sum256(spki)
	return seatControllerKey{key: key, spkiDER: spki, keyID: "p256:" + hex.EncodeToString(sum[:])}, nil
}

// sign is ECDSA-P256-SHA256 over message, ASN.1 DER, standard Base64.
func (k seatControllerKey) sign(message string) (string, error) {
	digest := sha256.Sum256([]byte(message))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// defaultSeatKeyPath is ~/.somewhere/seat-controller.pk8.
func defaultSeatKeyPath() (string, error) {
	home, err := seatHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".somewhere", seatControllerKeyFile), nil
}

// loadOrCreateSeatKey reads the PKCS#8 P-256 key at path, or writes a fresh one (0600 in a
// 0700 directory) when there is none.
func loadOrCreateSeatKey(path string) (seatControllerKey, error) {
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		parsed, perr := x509.ParsePKCS8PrivateKey(raw)
		if perr != nil {
			return seatControllerKey{}, fmt.Errorf("%s is not a PKCS#8 key: %w", path, perr)
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok || key.Curve != elliptic.P256() {
			return seatControllerKey{}, fmt.Errorf("%s is not a P-256 key", path)
		}
		return newSeatControllerKey(key)
	case !errors.Is(err, fs.ErrNotExist):
		return seatControllerKey{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return seatControllerKey{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return seatControllerKey{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return seatControllerKey{}, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return seatControllerKey{}, err
	}
	if _, err := f.Write(der); err != nil {
		_ = f.Close()
		return seatControllerKey{}, err
	}
	if err := f.Close(); err != nil {
		return seatControllerKey{}, err
	}
	return newSeatControllerKey(key)
}

// seatPinnedTLS accepts only a TLS 1.3 leaf whose SPKI (or whole DER) hashes to pin.
func seatPinnedTLS(serverName, pin string) (*tls.Config, error) {
	want, err := hex.DecodeString(strings.TrimSpace(pin))
	if err != nil || len(want) != sha256.Size {
		return nil, clierror.New("SW_SEAT_PAIR_URI", "the pairing URI's tls_pin is not 64 hex digits")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         serverName,
		InsecureSkipVerify: true, // #nosec G402 -- the leaf is pinned in VerifyConnection below.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the host presented no certificate")
			}
			leaf := cs.PeerCertificates[0]
			spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			whole := sha256.Sum256(leaf.Raw)
			if !bytes.Equal(spki[:], want) && !bytes.Equal(whole[:], want) {
				return errors.New("the host's TLS key does not match the pairing URI's tls_pin")
			}
			return nil
		},
	}, nil
}

// seatRedeemBody is the signed POST /v1/devices/seat/redeem body.
func seatRedeemBody(key seatControllerKey, token, label string, now time.Time) (map[string]any, error) {
	ts := now.Unix()
	sig, err := key.sign(fmt.Sprintf("%s\n%s\n%s\n%d", seatPairDomain, token, key.keyID, ts))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"token":               token,
		"controller_key_id":   key.keyID,
		"controller_spki_b64": base64.StdEncoding.EncodeToString(key.spkiDER),
		"label":               label,
		"timestamp_unix_s":    ts,
		"signature_b64":       sig,
	}, nil
}

// redeemSeatPair posts the signed redemption to each of the URI's direct routes in turn.
func redeemSeatPair(ctx context.Context, uri seatPairURI, body map[string]any) (map[string]any, error) {
	if uri.TLSPin == "" || len(uri.Addrs) == 0 {
		return nil, clierror.New("SW_SEAT_PAIR_URI",
			"the pairing URI names no direct route with a TLS pin (addrs and tls_pin); redeem an iroh-only URI in the Somewhere app")
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var last error
	for _, addr := range uri.Addrs {
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			last = fmt.Errorf("route %q is not host:port: %w", addr, splitErr)
			continue
		}
		cfg, err := seatPinnedTLS(host, uri.TLSPin)
		if err != nil {
			return nil, err
		}
		client := &http.Client{
			Timeout:   seatRedeemTimeout,
			Transport: &http.Transport{TLSClientConfig: cfg, Proxy: nil, ForceAttemptHTTP2: false},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+seatRedeemPath, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Sw-API", "1")
		resp, err := client.Do(req)
		if err != nil {
			last = fmt.Errorf("%s: %w", addr, err)
			continue
		}
		answer, err := readSeatRedeemAnswer(resp)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		return answer, nil
	}
	return nil, clierror.New("SW_SEAT_UNREACHABLE", "no route in the pairing URI reached the host").WithCause(last)
}

func readSeatRedeemAnswer(resp *http.Response) (map[string]any, error) {
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	answer := map[string]any{}
	_ = json.Unmarshal(raw, &answer)
	if resp.StatusCode/100 == 2 {
		return answer, nil
	}
	reason, message := "SW_SEAT_REDEEM_REFUSED", strings.TrimSpace(string(raw))
	if e, ok := answer["error"].(map[string]any); ok {
		if r := seatString(e, "reason"); r != "" {
			reason = r
		}
		if m := seatString(e, "message"); m != "" {
			message = m
		}
	}
	return nil, clierror.New(reason, fmt.Sprintf("the host refused the redemption (%d): %s", resp.StatusCode, message))
}

func newSeatRedeemCommand(options *globalOptions, _ daemonPaths) *cobra.Command {
	var label, keyPath string
	cmd := &cobra.Command{
		Use:   "redeem <pair-uri>",
		Short: "Redeem another host's sw://pair URI with this machine's P-256 controller key",
		Long: `Redeems a pairing URI minted on another host (sw admin seat pair). This machine's controller
key (a software P-256 key in ~/.somewhere/seat-controller.pk8, created 0600 on first use) signs the
single-use token, and the redemption goes straight to that host on the URI's direct routes, pinning
its TLS key by the URI's tls_pin. The host grants the key the seat the URI was minted for.`,
		Example:     `  sw admin seat redeem 'sw://pair?daemon=dmn_…&token=…&tls_pin=…&addrs=100.64.1.10:7443' --label desk`,
		Args:        cobra.ExactArgs(1),
		Annotations: seatAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			uri, err := parseSeatPairURI(args[0])
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			l := strings.TrimSpace(label)
			if l == "" {
				l, _ = os.Hostname()
				if l = strings.TrimSpace(l); l == "" {
					l = "sw admin seat redeem"
				}
			}
			path := strings.TrimSpace(keyPath)
			if path == "" {
				if path, err = defaultSeatKeyPath(); err != nil {
					return printRefusal(cmd, options.format, clierror.New("SW_SEAT_KEY", "no home directory for the controller key").WithCause(err))
				}
			}
			key, err := loadOrCreateSeatKey(path)
			if err != nil {
				return printRefusal(cmd, options.format, clierror.New("SW_SEAT_KEY", "the controller key").WithCause(err))
			}
			body, err := seatRedeemBody(key, uri.Token, l, seatNow())
			if err != nil {
				return printRefusal(cmd, options.format, clierror.New("SW_SEAT_KEY", "signing the redemption").WithCause(err))
			}
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			answer, err := redeemSeatPair(ctx, uri, body)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if _, ok := answer["controller_key_id"]; !ok {
				answer["controller_key_id"] = key.keyID
			}
			return writeSeatAnswer(cmd, options, answer, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "Redeemed pairing with %s as %s%s\n", uri.Daemon, key.keyID, grantIDSuffix(answer))
				return err
			})
		},
	}
	cmd.Flags().StringVar(&label, "label", "", "A name for this machine on the other host (default: the host name)")
	cmd.Flags().StringVar(&keyPath, "key", "", "The controller key file (PKCS#8 P-256; default ~/.somewhere/seat-controller.pk8)")
	return cmd
}
