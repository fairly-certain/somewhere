package workvpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fairly-certain/somewhere/runtime/internal/testutil/wait"
)

func validConfig() Config {
	return Config{Username: "developer", Routes: []string{"10.101.134.75/32", "8.8.8.8/32"}, DNSServer: "8.8.8.8", DNSDomains: []string{"tools.example.test"}}
}

func hostnameConfig() Config {
	c := validConfig()
	c.Routes = append(c.Routes, "10.54.98.209/32")
	c.ProxyDomains = []string{"example.com"}
	return c
}

func TestHostnameRulesMatchSuffixesAndRefuseUnsafeRules(t *testing.T) {
	c := hostnameConfig()
	for name, want := range map[string]bool{"example.com": true, "A.App.Example.COM.": true, "notexample.com": false, "example.com.evil.test": false, "18.65.194.12": false, "": false} {
		if _, ok := c.ProxyRule(name); ok != want {
			t.Errorf("ProxyRule(%q) = %v, want %v", name, ok, want)
		}
	}
	for _, rules := range [][]string{{"Example.com"}, {"com"}, {"example.com", "example.com"}, {"example.ts.net"}} {
		bad := hostnameConfig()
		bad.ProxyDomains = rules
		if bad.Validate() == nil {
			t.Errorf("hostname rules %v accepted", rules)
		}
	}
}

func TestDNSConfigSendsHostnameRulesToTheResponderOnly(t *testing.T) {
	c := hostnameConfig()
	c.DNSDomains = []string{"tools.example.test", "example.com"}
	text := c.DNSConfig()
	if !strings.Contains(text, "server=/example.com/127.0.0.1#5353\n") || strings.Contains(text, "server=/example.com/8.8.8.8") || !strings.Contains(text, "server=/tools.example.test/8.8.8.8\n") {
		t.Fatalf("unexpected dnsmasq rules:\n%s", text)
	}
	firewall := c.Firewall()
	for _, rule := range []string{`meta mark 0x46000000 oifname != "forge-vpn0" drop`, `iifname "forge-vpn0" ct state established,related accept`, `iifname "forge-vpn0" drop`, `iifname != "tailscale0" tcp dport 15001 drop`, `iifname "tailscale0" ip daddr 198.18.0.0/16 meta l4proto tcp redirect to :15001`} {
		if !strings.Contains(firewall, rule) {
			t.Errorf("firewall lacks %q", rule)
		}
	}
}

func TestEditRulesAddsRemovesAndValidates(t *testing.T) {
	c := validConfig()
	c, err := EditRules(c, "add", " Example.COM. ")
	if err != nil || len(c.ProxyDomains) != 1 || c.ProxyDomains[0] != "example.com" {
		t.Fatalf("add: %v %v", c.ProxyDomains, err)
	}
	if again, err := EditRules(c, "add", "example.com"); err != nil || len(again.ProxyDomains) != 1 {
		t.Fatal("adding an existing rule must be idempotent")
	}
	if _, err := EditRules(c, "add", "bad_name.test"); err == nil {
		t.Fatal("invalid suffix accepted")
	}
	c.DNSDomains = append(c.DNSDomains, "example.com")
	if rules := c.Rules(); len(rules.DNSDomains) != 1 || rules.DNSDomains[0] != "tools.example.test" {
		t.Fatalf("a replaced suffix is still listed as DNS only: %v", rules.DNSDomains)
	}
	if c, err = EditRules(c, "remove", "example.com"); err != nil || len(c.ProxyDomains) != 0 {
		t.Fatalf("remove: %v %v", c.ProxyDomains, err)
	}
	if _, err := EditRules(c, "remove", "example.com"); err == nil {
		t.Fatal("removing a missing rule must fail")
	}
}

func aRecord(name string, addr string) dnsmessage.Resource {
	n := dnsmessage.MustNewName(name)
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: netip.MustParseAddr(addr).As4()}}
}

func ask(t *testing.T, r Responder, name string, qtype dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	query, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	data, err := r.Respond(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(data); err != nil {
		t.Fatal(err)
	}
	if reply.ID != 7 || !reply.Response {
		t.Fatal("reply does not match query")
	}
	return reply
}

func TestResponderGivesEveryNameItsOwnProxyAddress(t *testing.T) {
	answers := map[string]Answer{
		"app.example.com.":  {Records: []dnsmessage.Resource{aRecord("app.example.com.", "18.65.194.12"), aRecord("app.example.com.", "18.65.194.56")}},
		"db.example.com.":   {Records: []dnsmessage.Resource{aRecord("db.example.com.", "10.54.98.209")}},
		"none.example.com.": {RCode: dnsmessage.RCodeNameError},
	}
	for name, answer := range answers {
		for _, record := range answer.Records {
			answer.Addrs = append(answer.Addrs, netip.AddrFrom4(record.Body.(*dnsmessage.AResource).A))
		}
		answers[name] = answer
	}
	book, err := LoadAddressBook("", netip.MustParsePrefix(DefaultSyntheticPrefix))
	if err != nil {
		t.Fatal(err)
	}
	r := Responder{Config: hostnameConfig(), Assign: book.Assign, Lookup: func(_ context.Context, name string) (Answer, error) {
		if name == "down.example.com." {
			return Answer{}, errors.New("VPN down")
		}
		return answers[name], nil
	}}
	reply := ask(t, r, "app.example.com.", dnsmessage.TypeA)
	assigned, _ := book.Assign("app.example.com")
	if len(reply.Answers) != 1 || reply.Answers[0].Body.(*dnsmessage.AResource).A != assigned.As4() || !book.prefix.Contains(assigned) {
		t.Fatalf("public name did not get its synthetic address: %+v", reply.Answers)
	}
	answers["other.example.com."] = answers["app.example.com."]
	if other := ask(t, r, "other.example.com.", dnsmessage.TypeA); other.Answers[0].Body.(*dnsmessage.AResource).A == assigned.As4() {
		t.Fatal("two hostnames share one address, so browsers could reuse one connection for both")
	}
	reply = ask(t, r, "db.example.com.", dnsmessage.TypeA)
	if db, _ := book.Assign("db.example.com"); len(reply.Answers) != 1 || reply.Answers[0].Body.(*dnsmessage.AResource).A != db.As4() {
		t.Fatal("name on an approved route did not get its synthetic address")
	}
	for _, qtype := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS, dnsmessage.TypeSVCB, dnsmessage.TypeTXT} {
		if reply := ask(t, r, "app.example.com.", qtype); reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 0 {
			t.Errorf("type %v returned records or an error", qtype)
		}
	}
	if reply := ask(t, r, "none.example.com.", dnsmessage.TypeA); reply.RCode != dnsmessage.RCodeNameError {
		t.Fatal("missing name did not return NXDOMAIN")
	}
	if reply := ask(t, r, "down.example.com.", dnsmessage.TypeA); reply.RCode != dnsmessage.RCodeServerFailure || len(reply.Answers) != 0 {
		t.Fatal("unavailable VPN DNS must fail instead of answering")
	}
	if reply := ask(t, r, "other.test.", dnsmessage.TypeA); reply.RCode != dnsmessage.RCodeRefused {
		t.Fatal("name outside the rules was answered")
	}
}

func TestResponderFollowsRulesThatChangeWhileItServes(t *testing.T) {
	book, err := LoadAddressBook("", netip.MustParsePrefix(DefaultSyntheticPrefix))
	if err != nil {
		t.Fatal(err)
	}
	rules := hostnameConfig()
	r := Responder{Config: hostnameConfig(), Rules: func() Config { return rules }, Assign: book.Assign,
		Lookup: func(context.Context, string) (Answer, error) { return Answer{RCode: dnsmessage.RCodeNameError}, nil }}
	if reply := ask(t, r, "app.other.test.", dnsmessage.TypeA); reply.RCode != dnsmessage.RCodeRefused {
		t.Fatal("a name outside the rules was answered")
	}
	rules.ProxyDomains = append(rules.ProxyDomains, "other.test")
	if reply := ask(t, r, "app.other.test.", dnsmessage.TypeA); reply.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("a name under a new rule got %v", reply.RCode)
	}
}

func TestUpstreamLookupReadsCurrentAnswers(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	var mu sync.Mutex
	current := "18.65.194.12"
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, peer, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil {
				continue
			}
			mu.Lock()
			addr := current
			mu.Unlock()
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true}, Questions: query.Questions, Answers: []dnsmessage.Resource{aRecord(query.Questions[0].Name.String(), addr)}}
			data, _ := reply.Pack()
			_, _ = server.WriteTo(data, peer)
		}
	}()
	u := Upstream{Server: netip.MustParseAddrPort(server.LocalAddr().String()), Dial: (&net.Dialer{}).DialContext}
	first, err := u.LookupA(context.Background(), "app.example.com")
	if err != nil || len(first.Addrs) != 1 || first.Addrs[0].String() != "18.65.194.12" {
		t.Fatalf("first lookup: %+v %v", first, err)
	}
	mu.Lock()
	current = "108.138.217.7"
	mu.Unlock()
	second, err := u.LookupA(context.Background(), "app.example.com")
	if err != nil || second.Addrs[0].String() != "108.138.217.7" {
		t.Fatalf("changed answer not used: %+v %v", second, err)
	}
}

// proxyFixture maps documentation addresses that DNS returns onto loopback test servers.
// Its Original function treats the listener's own port as the redirected destination.
type proxyFixture struct {
	mu      sync.Mutex
	book    *AddressBook
	target  netip.Addr
	answer  []netip.Addr
	servers map[netip.Addr]string
	dialed  []netip.AddrPort
}

func (f *proxyFixture) proxy() Proxy {
	return Proxy{Config: hostnameConfig(), Name: f.book.Name,
		Original: func(net.Conn) (netip.AddrPort, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return netip.AddrPortFrom(f.target, 5432), nil
		},
		Resolve: func(context.Context, string) (Answer, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return Answer{Addrs: append([]netip.Addr{}, f.answer...)}, nil
		},
		Dial: func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
			f.mu.Lock()
			f.dialed = append(f.dialed, address)
			target, ok := f.servers[address.Addr()]
			f.mu.Unlock()
			if !ok {
				return nil, errors.New("unreachable")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", target)
		}}
}

func (f *proxyFixture) listen(t *testing.T, p Proxy) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go p.Handle(context.Background(), conn)
		}
	}()
	return listener.Addr().String()
}

// echoServer answers each line with its name and the line, like a non-web protocol.
func echoServer(t *testing.T, name string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				_, _ = fmt.Fprintf(conn, "%s:%s", name, line)
			}()
		}
	}()
	return listener.Addr().String()
}

func exchange(address, line string) (string, error) {
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, line+"\n"); err != nil {
		return "", err
	}
	reply, err := io.ReadAll(conn)
	return strings.TrimSpace(string(reply)), err
}

func TestProxyMapsSyntheticAddressesToHostnamesOnAnyPort(t *testing.T) {
	book, err := LoadAddressBook("", netip.MustParsePrefix(DefaultSyntheticPrefix))
	if err != nil {
		t.Fatal(err)
	}
	db, _ := book.Assign("db.example.com")
	fixture := &proxyFixture{book: book, target: db, answer: []netip.Addr{netip.MustParseAddr("203.0.113.1")}, servers: map[netip.Addr]string{
		netip.MustParseAddr("203.0.113.1"): echoServer(t, "first"),
		netip.MustParseAddr("203.0.113.2"): echoServer(t, "second"),
	}}
	p := fixture.proxy()
	p.Stats = &ProxyStats{}
	address := fixture.listen(t, p)
	if reply, err := exchange(address, "hello"); err != nil || reply != "first:hello" {
		t.Fatalf("first answer: %q %v", reply, err)
	}
	fixture.mu.Lock()
	fixture.answer = []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("203.0.113.2")}
	fixture.mu.Unlock()
	if reply, err := exchange(address, "again"); err != nil || reply != "second:again" {
		t.Fatalf("changed answer with a failed first address: %q %v", reply, err)
	}
	fixture.mu.Lock()
	if last := fixture.dialed[len(fixture.dialed)-1]; last.Port() != 5432 {
		t.Fatalf("proxy dialled port %d, want the original 5432", last.Port())
	}
	dialed := len(fixture.dialed)
	fixture.answer = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("169.254.169.254"), db}
	fixture.mu.Unlock()
	if reply, _ := exchange(address, "x"); reply != "" {
		t.Fatal("protected or synthetic upstream addresses were used")
	}
	refuse := func(target netip.Addr, why string) {
		fixture.mu.Lock()
		fixture.target = target
		fixture.answer = []netip.Addr{netip.MustParseAddr("203.0.113.1")}
		fixture.mu.Unlock()
		if reply, _ := exchange(address, "x"); reply != "" {
			t.Fatal(why)
		}
	}
	refuse(netip.MustParseAddr("198.18.200.200"), "an unassigned synthetic address was proxied")
	refuse(netip.MustParseAddr("203.0.113.1"), "a destination outside the synthetic prefix was proxied")
	removed, _ := book.Assign("old.removed.test")
	refuse(removed, "a name no longer covered by a rule was proxied")
	if proxied, failed := p.Stats.Counts(); proxied < 2 || failed < 4 {
		t.Fatalf("proxy outcomes not counted: %d proxied, %d failed", proxied, failed)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if len(fixture.dialed) != dialed {
		t.Fatalf("refused connections still dialled %v", fixture.dialed[dialed:])
	}
}

func TestAddressBookKeepsAddressesStableAndSeparate(t *testing.T) {
	path := t.TempDir() + "/hostnames.json"
	prefix := netip.MustParsePrefix("198.18.0.0/24")
	book, err := LoadAddressBook(path, prefix)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[netip.Addr]string{}
	for i := range 254 {
		name := fmt.Sprintf("host%d.example.com", i)
		addr, err := book.Assign(name)
		if err != nil {
			t.Fatalf("assign %s: %v", name, err)
		}
		if owner, taken := seen[addr]; taken || addr == prefix.Addr() || addr == netip.MustParseAddr("198.18.0.255") {
			t.Fatalf("%s got %s, already used by %q or reserved", name, addr, owner)
		}
		seen[addr] = name
	}
	if _, err := book.Assign("one-too-many.example.com"); err == nil {
		t.Fatal("a full prefix accepted another name")
	}
	again, _ := book.Assign("HOST7.example.com.")
	reloaded, err := LoadAddressBook(path, prefix)
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := reloaded.Name(again); !ok || name != "host7.example.com" {
		t.Fatalf("saved assignment lost: %q %v", name, ok)
	}
	if moved, err := LoadAddressBook(path, netip.MustParsePrefix("198.19.0.0/24")); err != nil || len(moved.byName) != 0 {
		t.Fatal("assignments for an old prefix were kept")
	}
	// Without a saved table, a name still starts from the same hashed address.
	one, _ := LoadAddressBook("", netip.MustParsePrefix(DefaultSyntheticPrefix))
	two, _ := LoadAddressBook("", netip.MustParsePrefix(DefaultSyntheticPrefix))
	if a, _ := one.Assign("app.example.com"); a != func() netip.Addr { b, _ := two.Assign("app.example.com"); return b }() {
		t.Fatal("a name's first address is not deterministic")
	}
	if c := hostnameConfig(); !slices.Contains(c.TailnetRoutes(), DefaultSyntheticPrefix) || slices.Contains(c.AdvertisedRoutes(), DefaultSyntheticPrefix) {
		t.Fatal("the synthetic prefix must be advertised but never count as a work route")
	}
	for _, bad := range []string{"10.0.0.0/16", "198.18.0.0/8", "198.18.0.1/16", "198.18.0.0/25"} {
		c := hostnameConfig()
		c.SyntheticPrefix = bad
		if c.Validate() == nil {
			t.Errorf("synthetic prefix %s accepted", bad)
		}
	}
}

func TestRulesCoverSubdomainsAndKeepExceptionsDirect(t *testing.T) {
	c := hostnameConfig()
	c.DNSDomains = []string{"tools.acme.example", "corp.example.com"}
	c.ProxyDomains = []string{"acme.example", "corp.example.com"}
	c.DirectDomains = []string{"secure-access-office.tools.acme.example"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"acme.example": true, "www.acme.example": true, "gitlab.tools.acme.example": true,
		"secure-access-office.tools.acme.example": false, "x.secure-access-office.tools.acme.example": false,
		"corp.example.com": true, "app.qa.corp.example.com": true, "notacme.example": false,
	} {
		if _, ok := c.ProxyRule(name); ok != want {
			t.Errorf("ProxyRule(%q) = %v, want %v", name, ok, want)
		}
	}
	text := c.DNSConfig()
	for _, line := range []string{"server=/acme.example/127.0.0.1#5353\n", "server=/secure-access-office.tools.acme.example/1.1.1.1\n", "server=/corp.example.com/127.0.0.1#5353\n"} {
		if !strings.Contains(text, line) {
			t.Errorf("dnsmasq lacks %q", line)
		}
	}
	// A longer plain VPN suffix inside a rule would win in dnsmasq and bypass the rule.
	if strings.Contains(text, "server=/tools.acme.example/") || strings.Contains(text, "server=/corp.example.com/8.8.8.8") {
		t.Fatalf("covered VPN DNS suffix still forwarded:\n%s", text)
	}
	if rules := c.Rules(); len(rules.DNSDomains) != 0 || rules.DirectDNSServer != "1.1.1.1" {
		t.Fatalf("rules view: %+v", rules)
	}
	for _, bad := range []Config{
		func() Config { b := c; b.DirectDomains = []string{"corp.example.com"}; return b }(),
		func() Config { b := c; b.ProxyDomains = []string{"*.acme.example"}; return b }(),
		func() Config { b := c; b.ProxyDomains = []string{"example.ts.net"}; return b }(),
		func() Config { b := c; b.DirectDNSServer = "8.8.8.8"; return b }(),
		func() Config { b := c; b.DirectDNSServer = "10.0.0.1"; return b }(),
	} {
		if bad.Validate() == nil {
			t.Errorf("invalid rules accepted: %+v %+v %q", bad.ProxyDomains, bad.DirectDomains, bad.DirectDNSServer)
		}
	}
}

func TestEndpointStaysDirectWhenARuleCoversIt(t *testing.T) {
	c := validConfig()
	c, err := EditRules(c, "add", "acme.example")
	if err != nil {
		t.Fatal(err)
	}
	protected, changed := ProtectEndpoint(c, "Secure-Access-Office.tools.acme.example")
	if !changed || len(protected.DirectDomains) != 1 || protected.DirectDomains[0] != "secure-access-office.tools.acme.example" {
		t.Fatalf("endpoint not excluded: %+v", protected.DirectDomains)
	}
	if _, again := ProtectEndpoint(protected, "secure-access-office.tools.acme.example"); again {
		t.Fatal("endpoint excluded twice")
	}
	if _, changed := ProtectEndpoint(c, "vpn.example.net"); changed {
		t.Fatal("endpoint outside the rules was excluded")
	}
	if c, err = EditRules(protected, "unexclude", "secure-access-office.tools.acme.example"); err != nil || len(c.DirectDomains) != 0 {
		t.Fatalf("unexclude: %v %v", c.DirectDomains, err)
	}
	if _, err := EditRules(c, "exclude", "acme.example"); err == nil {
		t.Fatal("a name cannot be both a rule and an exception")
	}
}

func TestRuleSetFileDrivesTheGatewayRules(t *testing.T) {
	path := t.TempDir() + "/rules.yaml"
	write := func(text string) {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("rules:\n  - name: CORP.example.com\n    why: QA\n  - name: acme.example\n    why: tools\nexceptions:\n  - name: secure-access-office.tools.acme.example\n    why: VPN server\n")
	set, err := LoadRuleSet(path)
	if err != nil {
		t.Fatal(err)
	}
	desired := set.Desired()
	if !slices.Equal(desired.ProxyDomains, []string{"acme.example", "corp.example.com"}) || !slices.Equal(desired.DirectDomains, []string{"secure-access-office.tools.acme.example"}) {
		t.Fatalf("desired rules: %+v", desired)
	}
	current := Rules{ProxyDomains: []string{"old.example.com", "corp.example.com"}, DirectDomains: []string{}}
	changes := Diff(current, desired)
	want := []RuleChange{{"add", "acme.example"}, {"remove", "old.example.com"}, {"exclude", "secure-access-office.tools.acme.example"}}
	if !slices.Equal(changes, want) {
		t.Fatalf("diff = %+v, want %+v", changes, want)
	}
	c, err := ReplaceRules(validConfig(), desired)
	if err != nil || len(Diff(c.Rules(), desired)) != 0 {
		t.Fatalf("replace did not converge: %v %+v", err, Diff(c.Rules(), desired))
	}
	for _, bad := range []string{"rules:\n  - name: a.example.com\n", "rules: []\n", "rules:\n  - name: a.example.com\n    why: x\n    port: 1\n"} {
		write(bad)
		if _, err := LoadRuleSet(path); err == nil {
			t.Errorf("rules file accepted:\n%s", bad)
		}
	}
}

func TestCheckedInRulesFileIsValid(t *testing.T) {
	path := t.TempDir() + "/rules.yaml"
	sample := "rules:\n  - name: git.corp.example\n    why: internal code host\n  - name: internal.example\n    why: internal services\n"
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := LoadRuleSet(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReplaceRules(validConfig(), set.Desired()); err != nil {
		t.Fatalf("rules do not validate: %v", err)
	}
}

// A gateway the person turned off answers rule names as the public resolver does, with a
// short TTL, so they go direct; the work DNS and the address book are not consulted. Turned
// on again, the same name gets its synthetic address. Names outside the rules stay refused.
func TestAGatewayTurnedOffAnswersRuleNamesPublicly(t *testing.T) {
	book, err := LoadAddressBook(t.TempDir()+"/addresses.json", netip.MustParsePrefix(DefaultSyntheticPrefix))
	if err != nil {
		t.Fatal(err)
	}
	off, lookups := true, 0
	public := netip.MustParseAddr("203.0.113.9")
	r := Responder{Config: hostnameConfig(), Assign: book.Assign,
		Lookup: func(context.Context, string) (Answer, error) {
			lookups++
			return Answer{Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.9")}}, nil
		},
		Direct: func() bool { return off },
		Public: func(context.Context, string) (Answer, error) { return Answer{Addrs: []netip.Addr{public}}, nil }}
	reply := ask(t, r, "app.example.com.", dnsmessage.TypeA)
	if len(reply.Answers) != 1 || reply.Answers[0].Body.(*dnsmessage.AResource).A != public.As4() || reply.Answers[0].Header.TTL != directTTL || lookups != 0 {
		t.Fatalf("off: %+v, %d work lookups", reply.Answers, lookups)
	}
	if reply := ask(t, r, "other.test.", dnsmessage.TypeA); reply.RCode != dnsmessage.RCodeRefused {
		t.Fatal("a name outside the rules was answered while off")
	}
	off = false
	reply = ask(t, r, "app.example.com.", dnsmessage.TypeA)
	if assigned, _ := book.Assign("app.example.com"); len(reply.Answers) != 1 || reply.Answers[0].Body.(*dnsmessage.AResource).A != assigned.As4() {
		t.Fatalf("on: %+v", reply.Answers)
	}
}

func TestProxyAsksWorkDNSAgainAfterOneLostQuery(t *testing.T) {
	book, err := LoadAddressBook("", netip.MustParsePrefix(DefaultSyntheticPrefix))
	if err != nil {
		t.Fatal(err)
	}
	db, _ := book.Assign("db.example.com")
	fixture := &proxyFixture{book: book, target: db, answer: []netip.Addr{netip.MustParseAddr("203.0.113.1")}, servers: map[netip.Addr]string{
		netip.MustParseAddr("203.0.113.1"): echoServer(t, "first"),
	}}
	p := fixture.proxy()
	p.Stats = &ProxyStats{}
	resolve := p.Resolve
	var queries, lost atomic.Int32
	var everyQueryLost atomic.Bool
	p.Resolve = func(ctx context.Context, name string) (Answer, error) {
		if queries.Add(1)%2 == 1 || everyQueryLost.Load() {
			lost.Add(1)
			return Answer{}, errors.New("i/o timeout")
		}
		return resolve(ctx, name)
	}
	address := fixture.listen(t, p)
	if reply, err := exchange(address, "hello"); err != nil || reply != "first:hello" {
		t.Fatalf("one lost query still proxied: %q %v", reply, err)
	}
	if _, failed := p.Stats.Counts(); queries.Load() != 2 || lost.Load() != 1 || failed != 0 {
		t.Fatalf("queries=%d lost=%d failed=%d", queries.Load(), lost.Load(), failed)
	}
	everyQueryLost.Store(true)
	if reply, _ := exchange(address, "again"); reply != "" {
		t.Fatal("two lost queries still proxied:", reply)
	}
	// Handle records the failure before it closes the client, but only the lock orders that for the race detector.
	if stats := p.Stats.Copy(); stats.Failed != 1 || !strings.HasPrefix(stats.Recent[0].Reason, "work DNS failed: ") || !strings.Contains(stats.Recent[0].Reason, "i/o timeout") {
		t.Fatalf("second loss not reported: %+v", stats)
	}
}

func TestResponderSkipsUpstreamLookupForNonAQueries(t *testing.T) {
	book, err := LoadAddressBook("", netip.MustParsePrefix(DefaultSyntheticPrefix))
	if err != nil {
		t.Fatal(err)
	}
	var lookups atomic.Int32
	var errorsReported atomic.Int32
	var blockedReported atomic.Int32
	r := Responder{
		Config: hostnameConfig(),
		Assign: book.Assign,
		Lookup: func(context.Context, string) (Answer, error) {
			lookups.Add(1)
			return Answer{}, errors.New("the work VPN is not connected")
		},
		OnErrorFrom: func(string, string, string, error) {
			errorsReported.Add(1)
		},
		OnBlockedFrom: func(string, string) {
			blockedReported.Add(1)
		},
	}
	for _, qtype := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS, dnsmessage.TypeSVCB, dnsmessage.TypeTXT} {
		reply := ask(t, r, "app.example.com.", qtype)
		if reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 0 {
			t.Fatalf("type %v: rcode=%v answers=%d", qtype, reply.RCode, len(reply.Answers))
		}
	}
	if lookups.Load() != 0 || errorsReported.Load() != 0 || blockedReported.Load() != 0 {
		t.Fatalf("non-A queries triggered upstream work: lookups=%d errors=%d blocked=%d", lookups.Load(), errorsReported.Load(), blockedReported.Load())
	}
	reply := ask(t, r, "app.example.com.", dnsmessage.TypeA)
	if reply.RCode != dnsmessage.RCodeServerFailure || lookups.Load() != 1 || errorsReported.Load() != 1 || blockedReported.Load() != 1 {
		t.Fatalf("A query did not fail closed: rcode=%v lookups=%d errors=%d blocked=%d", reply.RCode, lookups.Load(), errorsReported.Load(), blockedReported.Load())
	}
}

func TestUpstreamRetriesOnceOnUDPTimeout(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	var attempts atomic.Int32
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, peer, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			// Drop the first UDP packet so the client hits its first-attempt timeout and retries.
			if attempts.Add(1) == 1 {
				continue
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil {
				continue
			}
			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true},
				Questions: query.Questions,
				Answers:   []dnsmessage.Resource{aRecord(query.Questions[0].Name.String(), "203.0.113.42")},
			}
			data, _ := reply.Pack()
			_, _ = server.WriteTo(data, peer)
		}
	}()
	u := Upstream{Server: netip.MustParseAddrPort(server.LocalAddr().String()), Dial: (&net.Dialer{}).DialContext}
	ans, err := u.LookupA(context.Background(), "retry.example.com")
	if err != nil {
		t.Fatalf("expected retry to succeed after dropped UDP packet, got %v", err)
	}
	if len(ans.Addrs) != 1 || ans.Addrs[0].String() != "203.0.113.42" || attempts.Load() != 2 {
		t.Fatalf("ans=%+v attempts=%d", ans, attempts.Load())
	}
}

func TestUpstreamWithCacheCoalescesConcurrentAndCachesPositiveAnswers(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	var queries atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, peer, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			qnum := queries.Add(1)
			if qnum == 1 {
				select {
				case started <- struct{}{}:
				default:
				}
				<-release
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil {
				continue
			}
			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true},
				Questions: query.Questions,
				Answers:   []dnsmessage.Resource{aRecord(query.Questions[0].Name.String(), "198.51.100.9")},
			}
			data, _ := reply.Pack()
			_, _ = server.WriteTo(data, peer)
		}
	}()
	u := Upstream{Server: netip.MustParseAddrPort(server.LocalAddr().String()), Dial: (&net.Dialer{}).DialContext}.WithCache(15 * time.Second)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ans, err := u.LookupA(context.Background(), "coalesce.example.com")
			if err != nil {
				errs <- err
				return
			}
			if len(ans.Addrs) != 1 || ans.Addrs[0].String() != "198.51.100.9" {
				errs <- fmt.Errorf("unexpected answer %+v", ans)
			}
		}()
	}
	<-started
	if !wait.For(2*time.Second, func() bool {
		u.state.mu.Lock()
		defer u.state.mu.Unlock()
		call := u.state.inflight["coalesce.example.com"]
		return call != nil && call.waiters == 4
	}) {
		t.Fatal("concurrent callers did not coalesce onto the single in-flight lookup")
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if queries.Load() != 1 {
		t.Fatalf("concurrent lookups sent %d upstream queries, want 1", queries.Load())
	}
	// Subsequent lookup hits the short positive cache.
	if ans, err := u.LookupA(context.Background(), "COALESCE.example.com."); err != nil || len(ans.Addrs) != 1 || queries.Load() != 1 {
		t.Fatalf("cache hit failed: ans=%+v err=%v queries=%d", ans, err, queries.Load())
	}
	// Clearing the cache forces a fresh upstream query.
	u.ClearCache()
	if _, err := u.LookupA(context.Background(), "coalesce.example.com"); err != nil || queries.Load() != 2 {
		t.Fatalf("post-clear lookup: err=%v queries=%d", err, queries.Load())
	}
}

func TestResponderPropagatesClientPeerIPOnFailure(t *testing.T) {
	book, err := LoadAddressBook("", netip.MustParsePrefix(DefaultSyntheticPrefix))
	if err != nil {
		t.Fatal(err)
	}
	var errClient, blockedClient string
	var mu sync.Mutex
	r := Responder{
		Config: hostnameConfig(),
		Assign: book.Assign,
		Lookup: func(context.Context, string) (Answer, error) {
			return Answer{}, errors.New("upstream failed")
		},
		OnErrorFrom: func(_, _, client string, _ error) {
			mu.Lock()
			errClient = client
			mu.Unlock()
		},
		OnBlockedFrom: func(_, client string) {
			mu.Lock()
			blockedClient = client
			mu.Unlock()
		},
	}
	udpSock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpSock, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udpSock.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = r.ServeOn(ctx, udpSock, tcpSock) }()

	conn, err := net.Dial("udp4", udpSock.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	query, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 19, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("app.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	if _, err := conn.Read(buf); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if errClient != "127.0.0.1" || blockedClient != "127.0.0.1" {
		t.Fatalf("client peer not recorded: errClient=%q blockedClient=%q", errClient, blockedClient)
	}
}

func TestUpstreamCacheScopesByOwner(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()

	var mu sync.Mutex
	owner := "vpn-a"
	ipByOwner := map[string]string{
		"vpn-a": "203.0.113.10",
		"vpn-b": "203.0.113.20",
	}
	var queries atomic.Int32
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, peer, readErr := server.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			queries.Add(1)
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil {
				continue
			}
			mu.Lock()
			addr := ipByOwner[owner]
			mu.Unlock()
			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true},
				Questions: query.Questions,
				Answers:   []dnsmessage.Resource{aRecord(query.Questions[0].Name.String(), addr)},
			}
			data, _ := reply.Pack()
			_, _ = server.WriteTo(data, peer)
		}
	}()

	u := Upstream{
		Server: netip.MustParseAddrPort(server.LocalAddr().String()),
		Dial:   (&net.Dialer{}).DialContext,
		Owner: func(string) string {
			mu.Lock()
			defer mu.Unlock()
			return owner
		},
	}.WithCache(15 * time.Second)

	// First lookup under vpn-a caches 203.0.113.10.
	ansA1, err := u.LookupA(context.Background(), "app.shared.example")
	if err != nil || len(ansA1.Addrs) != 1 || ansA1.Addrs[0].String() != "203.0.113.10" {
		t.Fatalf("vpn-a first lookup = (%+v, %v)", ansA1, err)
	}
	// Repeat under vpn-a hits cache (still 1 query).
	ansA2, err := u.LookupA(context.Background(), "app.shared.example")
	if err != nil || ansA2.Addrs[0].String() != "203.0.113.10" || queries.Load() != 1 {
		t.Fatalf("vpn-a cached lookup = (%+v, %v, queries=%d)", ansA2, err, queries.Load())
	}
	// Owner switches to vpn-b: MUST miss vpn-a's cached IP and query fresh.
	mu.Lock()
	owner = "vpn-b"
	mu.Unlock()
	ansB, err := u.LookupA(context.Background(), "app.shared.example")
	if err != nil || len(ansB.Addrs) != 1 || ansB.Addrs[0].String() != "203.0.113.20" || queries.Load() != 2 {
		t.Fatalf("vpn-b lookup after owner switch = (%+v, %v, queries=%d), want 203.0.113.20 and 2 queries", ansB, err, queries.Load())
	}
}
