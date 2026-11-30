// Package netenv reads opt-in host corporate CA certificates and HTTP/HTTPS proxy
// settings and produces non-secret, idempotent Linux guest provisioning scripts.
package netenv

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SanitizeCABundle validates a PEM certificate bundle, returning a normalized bundle
// containing only parseable X.509 CERTIFICATE blocks and the certificate count.
// Any private key block is rejected so secrets can never propagate into guests.
func SanitizeCABundle(raw []byte) ([]byte, int, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, 0, errors.New("CA bundle is empty")
	}
	var out bytes.Buffer
	count := 0
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		upper := strings.ToUpper(strings.TrimSpace(block.Type))
		if strings.Contains(upper, "PRIVATE KEY") {
			return nil, 0, fmt.Errorf("refusing CA bundle containing private key block %q", block.Type)
		}
		if upper != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, 0, fmt.Errorf("invalid X.509 certificate in CA bundle: %w", err)
		}
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}); err != nil {
			return nil, 0, fmt.Errorf("encode CA certificate: %w", err)
		}
		count++
	}
	if count == 0 {
		return nil, 0, errors.New("CA bundle contains no valid X.509 CERTIFICATE blocks")
	}
	return out.Bytes(), count, nil
}

// LoadCABundle reads and sanitizes a PEM CA bundle file from disk.
func LoadCABundle(path string) ([]byte, int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("read CA bundle %s: %w", path, err)
	}
	return SanitizeCABundle(raw)
}
