//go:build linux

package baseinputs

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestPackRegistrationHooksFailClosedWhenUnset(t *testing.T) {
	t.Cleanup(func() {
		RegisterDataProvisioner(nil)
		RegisterSealingDataVerifier(nil)
	})

	called := false
	RegisterDataProvisioner(func(context.Context, string, string, string, string, io.Reader, io.Writer, *os.File) error {
		called = true
		return nil
	})
	if err := ProvisionData(t.Context(), "", "", "", "", nil, nil); err != nil {
		t.Fatalf("registered DataProvisioner returned %v", err)
	}
	if !called {
		t.Fatal("registered DataProvisioner was not called")
	}
	RegisterDataProvisioner(nil)
	if err := ProvisionData(t.Context(), "", "", "", "", nil, nil); !errors.Is(err, ErrDataPackUnavailable) {
		t.Fatalf("unregistered ProvisionData = %v, want %v", err, ErrDataPackUnavailable)
	}

	RegisterSealingDataVerifier(func(context.Context, SealingPlan, string, string, *os.File) (string, error) {
		return "16", nil
	})
	RegisterSealingDataVerifier(nil)

	if err := (dataRunner{}).Replace(runner.Command{Name: "bash"}); err == nil {
		t.Fatal("expected dataRunner.Replace to refuse interactive replacement")
	}
}
