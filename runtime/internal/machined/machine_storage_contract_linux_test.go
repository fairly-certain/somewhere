package machined

import (
	"errors"
	"strings"
	"testing"
)

func TestColdStartRefusesUnknownRetainedMachineFields(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"known", "spec-volumes", "record-spec-volumes", "record-layout"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			r, machine, host, network, dns, firewall, _ := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			var statement string
			switch field {
			case "spec-volumes":
				statement = `UPDATE machines SET spec=json_set(spec,'$.volumes',json('[{"id":"unaccounted"}]')) WHERE id=?`
			case "record-spec-volumes":
				statement = `UPDATE machines SET record=json_set(record,'$.spec.volumes',json('[{"id":"unaccounted"}]')) WHERE id=?`
			case "record-layout":
				statement = `UPDATE machines SET record=json_set(record,'$.storage_layout',2) WHERE id=?`
			}
			if statement != "" {
				if _, err := r.db.ExecContext(t.Context(), statement, machine.ID); err != nil {
					t.Fatal(err)
				}
			}
			var specBefore, recordBefore string
			if err := r.db.QueryRowContext(t.Context(), "SELECT spec,record FROM machines WHERE id=?", machine.ID).Scan(&specBefore, &recordBefore); err != nil {
				t.Fatal(err)
			}
			creates, dnsCalls, firewallCalls := network.creates, dns.calls, firewall.calls
			attempt, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("e", 32), 123)
			if field == "known" {
				if err != nil || attempt.Stage != "running" || !attempt.Process.ControlReady || host.activations != 1 {
					t.Fatal("known machine could not start", attempt, err)
				}
				return
			}
			if !errors.Is(err, ErrDefinitionConflict) {
				t.Fatalf("unknown retained field %s did not refuse cold start: %+v %v", field, attempt, err)
			}
			attempts, err := r.Launches(t.Context())
			if err != nil || len(attempts) != 0 || host.preparations != 0 || host.activations != 0 || network.creates != creates || dns.calls != dnsCalls || firewall.calls != firewallCalls {
				t.Fatal("unsupported machine reached preparation or native effects", attempts, err)
			}
			var specAfter, recordAfter string
			if err := r.db.QueryRowContext(t.Context(), "SELECT spec,record FROM machines WHERE id=?", machine.ID).Scan(&specAfter, &recordAfter); err != nil {
				t.Fatal(err)
			}
			if specBefore != specAfter || recordBefore != recordAfter {
				t.Fatal("refusal rewrote the unsupported machine")
			}
		})
	}
}
