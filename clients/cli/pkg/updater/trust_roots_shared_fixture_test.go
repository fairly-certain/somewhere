package updater

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

type trustRootsFixtureFile struct {
	SchemaVersion int                   `json:"schema_version"`
	Cases         []trustRootsFixtureTC `json:"cases"`
}

type trustRootsFixtureTC struct {
	Name       string           `json:"name"`
	Now        string           `json:"now"`
	TrustRoots TrustRootsConfig `json:"trust_roots"`
	Manifest   string           `json:"manifest"`
	Signature  string           `json:"signature"`
	Expected   string           `json:"expected"`
}

func TestSharedTrustRootsFixtures(t *testing.T) {
	t.Parallel()
	fixturePath := filepath.Join("testdata", "trust_roots_fixtures.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read shared fixture %s: %v", fixturePath, err)
	}
	var fixture trustRootsFixtureFile
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("parse shared fixture: %v", err)
	}
	if fixture.SchemaVersion != 1 || len(fixture.Cases) == 0 {
		t.Fatalf("unexpected fixture metadata: schema=%d cases=%d", fixture.SchemaVersion, len(fixture.Cases))
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			now, err := time.Parse(time.RFC3339, tc.Now)
			if err != nil {
				t.Fatalf("parse now %q: %v", tc.Now, err)
			}
			roots := tc.TrustRoots
			_, verifyErr := VerifySignedManifest([]byte(tc.Manifest), []byte(tc.Signature), VerifyManifestOptions{
				TrustRoots: &roots,
				Clock:      fixedClock{now: now},
			})
			switch tc.Expected {
			case "allow":
				if verifyErr != nil {
					t.Fatalf("expected allow, got error: %v", verifyErr)
				}
			case "reject_revoked":
				assertCLIErrorCode(t, verifyErr, "SW_UPDATE_SIGNER_REVOKED")
			case "reject_expired":
				assertCLIErrorCode(t, verifyErr, "SW_UPDATE_SIGNER_EXPIRED")
			case "reject_unknown":
				assertCLIErrorCode(t, verifyErr, "SW_UPDATE_SIGNER_UNKNOWN")
			case "reject_invalid_config":
				assertCLIErrorCode(t, verifyErr, "SW_UPDATE_TRUST_ROOTS_INVALID")
			default:
				t.Fatalf("unknown expected outcome %q", tc.Expected)
			}
		})
	}
}

func assertCLIErrorCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %s, got nil", wantCode)
	}
	var coded *clierror.Error
	if !errors.As(err, &coded) {
		t.Fatalf("expected *clierror.Error with code %s, got %T: %v", wantCode, err, err)
	}
	if coded.Code != wantCode {
		t.Fatalf("expected error code %s, got %s (%s)", wantCode, coded.Code, coded.Message)
	}
}
