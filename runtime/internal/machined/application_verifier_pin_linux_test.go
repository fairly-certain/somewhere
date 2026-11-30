package machined

import (
	"errors"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

// The refresh CLI starts a new operation when a refusal says the plan pins
// another companion; it matches "pins companion sha256:".
func TestCompanionPinRefusalNamesBothDigests(t *testing.T) {
	err := companionPinRefusal(strings.Repeat("1", 64), strings.Repeat("2", 64))
	if !errors.Is(err, basework.ErrWork) || !strings.Contains(err.Error(), "pins companion sha256:"+strings.Repeat("1", 64)) || !strings.Contains(err.Error(), "verifies with sha256:"+strings.Repeat("2", 64)) {
		t.Fatal(err)
	}
	if detail := stepRefusalError("public-build-conflict", ErrPublicBuild.Error(), errors.Join(ErrPublicBuild, err), ErrPublicBuild, basework.ErrWork).Detail; !strings.HasPrefix(detail, "the plan pins companion sha256:") {
		t.Fatalf("refusal detail %q", detail)
	}
}
