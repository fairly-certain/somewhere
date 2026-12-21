package workvpn

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestThreeTierRulePrecedenceAndPreferVPNFallback(t *testing.T) {
	c := hostnameConfig()
	c.ProxyDomains = []string{"tools.acme.example", "corp.example.com"}
	c.PreferDomains = []string{"acme.example"}
	c.DirectDomains = []string{"secure-access-office.tools.acme.example"}
	if err := c.Validate(); err != nil {
		t.Fatalf("three-tier config rejected: %v", err)
	}

	// Longest-suffix precedence: direct > strict > prefer-vpn.
	for host, want := range map[string]RulePolicy{
		"secure-access-office.tools.acme.example": RuleDirect,
		"gitlab.tools.acme.example":               RuleStrict,
		"demo.acme.example":                       RulePreferVPN,
		"qa.corp.example.com":                     RuleStrict,
		"example.org":                             RuleNone,
	} {
		if got, _ := c.RuleFor(host); got != want {
			t.Errorf("RuleFor(%q) = %q, want %q", host, got, want)
		}
	}

	book, err := LoadAddressBook("", netip.MustParsePrefix(DefaultSyntheticPrefix))
	if err != nil {
		t.Fatal(err)
	}
	tunnelUp := false
	blockedCount := 0
	responder := Responder{
		Config: c,
		Lookup: func(context.Context, string) (Answer, error) {
			if !tunnelUp {
				return Answer{}, errors.New("tunnel down")
			}
			return Answer{RCode: dnsmessage.RCodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.10")}}, nil
		},
		Assign: book.Assign,
		Public: func(context.Context, string) (Answer, error) {
			return Answer{RCode: dnsmessage.RCodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.7")}}, nil
		},
		OnBlocked: func(string) { blockedCount++ },
	}

	ask := func(host string) dnsmessage.Message {
		t.Helper()
		q, err := (&dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 9, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(host + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		}).Pack()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := responder.Respond(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(raw); err != nil {
			t.Fatal(err)
		}
		return reply
	}

	// Tunnel down: strict fails closed (SERVFAIL + OnBlocked); prefer-vpn falls back to public DNS (30s TTL).
	strictDown := ask("gitlab.tools.acme.example")
	if strictDown.RCode != dnsmessage.RCodeServerFailure || blockedCount != 1 {
		t.Fatalf("strict while down: rcode=%v blocked=%d", strictDown.RCode, blockedCount)
	}
	preferDown := ask("tenant.acme.example")
	if preferDown.RCode != dnsmessage.RCodeSuccess || len(preferDown.Answers) != 1 || preferDown.Answers[0].Header.TTL != directTTL {
		t.Fatalf("prefer-vpn while down: %+v", preferDown)
	}
	if ip := netip.AddrFrom4(preferDown.Answers[0].Body.(*dnsmessage.AResource).A); ip != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("prefer-vpn public fallback IP = %s, want 198.51.100.7", ip)
	}
	if blockedCount != 1 {
		t.Fatalf("prefer-vpn fallback wrongly triggered OnBlocked: %d", blockedCount)
	}

	// Direct exceptions (such as the VPN server's own FQDN) must be answered via public DNS
	// rather than REFUSED when Public is configured.
	directReply := ask("secure-access-office.tools.acme.example")
	if directReply.RCode != dnsmessage.RCodeSuccess || len(directReply.Answers) != 1 || directReply.Answers[0].Header.TTL != directTTL {
		t.Fatalf("direct exception reply: %+v", directReply)
	}
	if ip := netip.AddrFrom4(directReply.Answers[0].Body.(*dnsmessage.AResource).A); ip != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("direct exception public IP = %s, want 198.51.100.7", ip)
	}

	// Tunnel up: both strict and prefer-vpn get synthetic addresses.
	tunnelUp = true
	for _, host := range []string{"gitlab.tools.acme.example", "tenant.acme.example"} {
		up := ask(host)
		if up.RCode != dnsmessage.RCodeSuccess || len(up.Answers) != 1 || up.Answers[0].Header.TTL != proxyTTL {
			t.Fatalf("%s while up: %+v", host, up)
		}
		ip := netip.AddrFrom4(up.Answers[0].Body.(*dnsmessage.AResource).A)
		if !netip.MustParsePrefix(DefaultSyntheticPrefix).Contains(ip) {
			t.Fatalf("%s while up got %s outside synthetic prefix", host, ip)
		}
	}
}

func TestRuleSetParsesThreeTierPoliciesAndLegacyFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	content := `rules:
  - name: tools.acme.example
    policy: strict
    why: Private tools.
  - name: corp.example.com
    why: Legacy entry defaults to strict.
  - name: acme.example
    policy: prefer-vpn
    why: Public prod sites stay usable during MFA.
  - name: direct-inline.acme.example
    policy: direct
    why: Direct bypass via policy field.
exceptions:
  - name: secure-access-office.tools.acme.example
    why: Legacy exception format.
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := LoadRuleSet(path)
	if err != nil {
		t.Fatal(err)
	}
	desired := set.Desired()
	if !slices.Equal(desired.ProxyDomains, []string{"corp.example.com", "tools.acme.example"}) {
		t.Fatalf("proxy_domains = %v", desired.ProxyDomains)
	}
	if !slices.Equal(desired.PreferDomains, []string{"acme.example"}) {
		t.Fatalf("prefer_domains = %v", desired.PreferDomains)
	}
	if !slices.Equal(desired.DirectDomains, []string{"direct-inline.acme.example", "secure-access-office.tools.acme.example"}) {
		t.Fatalf("direct_domains = %v", desired.DirectDomains)
	}

	// Invalid policy is rejected.
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("rules:\n  - name: a.example.com\n    policy: maybe\n    why: bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuleSet(bad); err == nil {
		t.Fatal("unknown policy accepted")
	}
}
