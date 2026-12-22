package tsgateway

import (
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

type fixedStatuses struct {
	TunnelRouter
	list []multivpn.TunnelStatus
}

func (f fixedStatuses) List() []multivpn.TunnelStatus { return f.list }

// With sharing on, the tailnet sends every lookup under a work domain to this gateway. While the VPN
// is off, refusing them would take the organisation's public sites away from every device.
func TestSharedDomainsStayReachableWhileTheVPNIsOff(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		state multivpn.TunnelState
		mode  string
		want  workvpn.RulePolicy
	}{
		"off":                        {multivpn.StateDisconnected, "auto", workvpn.RuleDirect},
		"failed":                     {multivpn.StateFailed, "auto", workvpn.RuleDirect},
		"on":                         {multivpn.StateConnected, "auto", workvpn.RuleStrict},
		"signing in":                 {multivpn.StateNeedsCode, "auto", workvpn.RuleStrict},
		"reconnecting":               {multivpn.StateConnecting, "auto", workvpn.RuleStrict},
		"off, answers only over VPN": {multivpn.StateDisconnected, "vpn_only", workvpn.RuleStrict},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, err := NewBridge(fixedStatuses{list: []multivpn.TunnelStatus{{
				ID: "work", State: tc.state, Enabled: true, Domains: []string{"corp.example"},
				Endpoint: "vpn.corp.example:1194", DNS: []string{"10.0.0.2"},
			}}}, Options{DNSMode: tc.mode, StateDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			cfg := b.WorkVPNConfig()
			if got, _ := cfg.RuleFor("www.corp.example"); got != tc.want {
				t.Errorf("www.corp.example: rule %v, want %v", got, tc.want)
			}
			if got, _ := cfg.RuleFor("vpn.corp.example"); got != workvpn.RuleDirect {
				t.Errorf("the VPN server's own name: rule %v, want direct", got)
			}
		})
	}
}
