package workvpn

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestRulesFromContractAndRowDocuments(t *testing.T) {
	dnsAddr := "100.64.0.2"
	prefix := "100.127.0.0/16"
	directDNS := "1.1.1.1"
	fromContract := RulesFromContract(contract.HostnameRules{
		ProxyDomains:    []string{"a.example"},
		DirectDomains:   []string{"b.example"},
		DirectDNSServer: directDNS,
		DNSDomains:      []string{"c.example"},
		Routes:          []string{"10.0.0.0/8"},
		SyntheticPrefix: prefix,
		DNSAddress:      &dnsAddr,
	})
	if fromContract.DNSAddress != dnsAddr || !slices.Equal(fromContract.ProxyDomains, []string{"a.example"}) {
		t.Fatalf("RulesFromContract = %+v", fromContract)
	}

	raw, err := json.Marshal(contract.HostnameRuleRow{
		Kind:            contract.HostnameRuleRowKindGateway,
		Name:            "gateway",
		SyntheticPrefix: &prefix,
		DirectDNSServer: &directDNS,
		DNSAddress:      &dnsAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	fromDocs := RulesFromRowDocuments([]json.RawMessage{raw})
	if fromDocs.SyntheticPrefix != prefix || fromDocs.DNSAddress != dnsAddr {
		t.Fatalf("RulesFromRowDocuments = %+v", fromDocs)
	}

	missingSock := filepath.Join(t.TempDir(), "missing.sock")
	if _, err := AddressesAt(t.Context(), missingSock); err == nil {
		t.Fatal("expected AddressesAt to fail on missing socket")
	}
	if _, err := PruneAddressesAt(t.Context(), missingSock, PruneAddressesRequest{}); err == nil {
		t.Fatal("expected PruneAddressesAt to fail on missing socket")
	}
}
