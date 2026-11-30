//go:build linux

package baseinputs

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the actual ssh-keygen public format: -y may include its comment.
// Key type/material and the activation policy's textual digest remain binding.
func TestCloneIdentityKeyComparisonAcceptsCommentsAndRejectsForeignMaterial(t *testing.T) {
	generate := func(name string) ([]byte, []byte) {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		cmd := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "original comment", "-f", path)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("generate real SSH fixture: %v %s", err, out)
		}
		public, err := os.ReadFile(path + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		derived, err := exec.CommandContext(t.Context(), "ssh-keygen", "-y", "-f", path).Output()
		if err != nil {
			t.Fatal(err)
		}
		return public, derived
	}
	public, derived := generate("first")
	_, foreign := generate("second")
	fields := strings.Fields(string(public))
	canonical := fields[0] + " " + fields[1]
	hash := sha256.Sum256([]byte(canonical))
	digest := hex.EncodeToString(hash[:])
	for _, tc := range []struct {
		name            string
		public, derived []byte
		digest          string
		want            bool
	}{
		{"actual commented output", public, derived, digest, true},
		{"different public comment", []byte(canonical + " another comment\n"), derived, digest, true},
		{"no comment", []byte(canonical), []byte(canonical), digest, true},
		{"foreign private key", public, foreign, digest, false},
		{"wrong activation digest", public, derived, strings.Repeat("0", 64), false},
		{"truncated derivation", public, []byte(fields[0]), digest, false},
		{"different algorithm", public, []byte("ssh-rsa " + fields[1]), digest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchingClonePublicKey(tc.public, tc.derived, tc.digest); got != tc.want {
				t.Fatalf("key comparison=%t want %t", got, tc.want)
			}
		})
	}
}
