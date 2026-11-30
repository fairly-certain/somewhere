package workvpn

import (
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// The check's verdict is the contract's closed set plus a reason: a known verdict keeps the
// explanation after it as its reason, and a verdict outside the set reads as partial, never
// as safe, with the whole text as its reason.
func TestTheHostnameCheckVerdictIsAClosedSetAndUnknownReadsAsPartial(t *testing.T) {
	for _, c := range []struct {
		verdict string
		want    contract.HostnameCheckVerdict
		reason  string
	}{
		{"via-gateway", contract.HostnameCheckVerdictViaGateway, ""},
		{"via-work-route", contract.HostnameCheckVerdictViaWorkRoute, ""},
		{"partial: system DNS mixes gateway and other addresses", contract.HostnameCheckVerdictPartial, "system DNS mixes gateway and other addresses"},
		{"not-protected: system DNS returns addresses outside the gateway and work routes", contract.HostnameCheckVerdictNotProtected, "system DNS returns addresses outside the gateway and work routes"},
		{"not-routed: approve and accept the gateway's Tailscale routes", contract.HostnameCheckVerdictNotRouted, "approve and accept the gateway's Tailscale routes"},
		{"blocked: name does not resolve", contract.HostnameCheckVerdictBlocked, "name does not resolve"},
		{"via-satellite: a verdict a newer forge wrote", contract.HostnameCheckVerdictPartial, "via-satellite: a verdict a newer forge wrote"},
		{"", contract.HostnameCheckVerdictPartial, ""},
	} {
		got := HostnameCheckContract(HostnamePath{Host: "a.example.test", Verdict: c.verdict})
		reason := ""
		if got.Reason != nil {
			reason = *got.Reason
		}
		if got.Verdict != c.want || reason != c.reason || got.Addresses == nil {
			t.Errorf("%q: %s %q %v", c.verdict, got.Verdict, reason, got.Addresses)
		}
	}
}
