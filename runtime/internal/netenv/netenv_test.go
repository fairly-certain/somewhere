package netenv

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func selfSignedTestCert(t *testing.T, cn string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestSanitizeCABundleValidatesCertsAndRejectsPrivateKeys(t *testing.T) {
	cert1, key1 := selfSignedTestCert(t, "Corp Root CA")
	cert2, _ := selfSignedTestCert(t, "Corp Intermediate CA")

	bundle, count, err := SanitizeCABundle(append(append([]byte{}, cert1...), cert2...))
	if err != nil {
		t.Fatalf("SanitizeCABundle valid: %v", err)
	}
	if count != 2 || !strings.Contains(string(bundle), "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected bundle count=%d", count)
	}

	if _, _, err := SanitizeCABundle(append(append([]byte{}, cert1...), key1...)); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("expected private key rejection, got %v", err)
	}
	if _, _, err := SanitizeCABundle([]byte("not a pem")); err == nil {
		t.Fatal("expected error for non-PEM input")
	}

	caPath := filepath.Join(t.TempDir(), "corp-ca.pem")
	if err := os.WriteFile(caPath, cert1, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, loadedCount, err := LoadCABundle(caPath)
	if err != nil || loadedCount != 1 || !strings.Contains(string(loaded), "BEGIN CERTIFICATE") {
		t.Fatalf("LoadCABundle valid: count=%d err=%v", loadedCount, err)
	}
	if _, _, err := LoadCABundle(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("expected error loading missing CA bundle")
	}
}

func TestDetectProxyRewritesLoopbackAndGeneratesGuestScript(t *testing.T) {
	env := map[string]string{
		"HTTP_PROXY":  "http://127.0.0.1:9000",
		"https_proxy": "http://localhost:9443",
		"NO_PROXY":    ".corp.internal",
	}
	proxy := DetectProxy(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}, "172.31.240.1")
	if proxy.HTTPProxy != "http://172.31.240.1:9000" {
		t.Fatalf("HTTPProxy = %q, want http://172.31.240.1:9000", proxy.HTTPProxy)
	}
	if proxy.HTTPSProxy != "http://172.31.240.1:9443" {
		t.Fatalf("HTTPSProxy = %q, want http://172.31.240.1:9443", proxy.HTTPSProxy)
	}
	if !strings.Contains(proxy.NoProxy, ".corp.internal") || !strings.Contains(proxy.NoProxy, ".forge.internal") {
		t.Fatalf("NoProxy = %q", proxy.NoProxy)
	}

	cert, _ := selfSignedTestCert(t, "Corp Proxy CA")
	script := GuestInstallScript(cert, proxy)
	for _, want := range []string{
		DefaultGuestCAPath,
		"update-ca-certificates",
		"keytool",
		"NODE_EXTRA_CA_CERTS=",
		"REQUESTS_CA_BUNDLE=",
		"SSL_CERT_FILE=",
		"HTTP_PROXY='http://172.31.240.1:9000'",
		"HTTPS_PROXY='http://172.31.240.1:9443'",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("guest install script missing %q:\n%s", want, script)
		}
	}
}

func TestIsIPv6Socket(t *testing.T) {
	t.Parallel()

	cases := []struct {
		network string
		address string
		want    bool
	}{
		{network: "tcp4", address: "10.0.0.1:443", want: false},
		{network: "udp4", address: "10.0.0.53:53", want: false},
		{network: "tcp6", address: "[fd42::9]:443", want: true},
		{network: "udp6", address: "[fd42::53]:53", want: true},
		{network: "tcp6", address: "10.0.0.1:443", want: true},
		{network: "tcp", address: "[fd42::9]:443", want: true},
		{network: "udp", address: "fd42::53", want: true},
		{network: "tcp", address: "10.0.0.1:443", want: false},
		{network: "tcp", address: "[::ffff:10.0.0.1]:443", want: false},
		{network: "tcp", address: "api.corp.example:443", want: false},
	}
	for _, tc := range cases {
		if got := isIPv6Socket(tc.network, tc.address); got != tc.want {
			t.Errorf("isIPv6Socket(%q, %q) = %v, want %v", tc.network, tc.address, got, tc.want)
		}
	}
}
