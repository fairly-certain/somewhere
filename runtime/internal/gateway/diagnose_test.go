package gateway

import (
	"context"
	"errors"
	"testing"
)

// Diagnose resolves each destination and reports the route the probes select, with
// nothing reachable here: no forward route runs, so the mode is down and no Mac is asked.
func TestDiagnoseResolvesEachDestinationAndChangesNothing(t *testing.T) {
	s := Service{
		Config:    Config{DatabaseHost: "db.test", DatabasePort: 5432, GitSSHHost: "git.test", GitSSHPort: 22, RegistryProbeURL: "https://registry.test/health", StateDir: t.TempDir()},
		Dial:      func(context.Context, string) error { return errors.New("unreachable") },
		HTTPProbe: func(context.Context, string, string) error { return errors.New("unreachable") },
		Lookup: func(_ context.Context, host string) ([]string, error) {
			if host == "git.test" {
				return nil, errors.New("no such host")
			}
			return []string{"10.0.0.1"}, nil
		},
	}
	d := s.Diagnose(context.Background())
	if d.Mode != ModeDown || len(d.Destinations) != 3 {
		t.Fatalf("diagnosis %+v", d)
	}
	for _, dest := range d.Destinations {
		if dest.Name == "git" && (dest.Resolved || dest.ResolveError == "") || dest.Name == "registry" && (!dest.Resolved || dest.Host != "registry.test") {
			t.Fatalf("destination %+v", dest)
		}
	}
}
