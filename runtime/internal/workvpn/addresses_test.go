package workvpn

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestAddressBookLRUEvictionAndActiveFlowPinning(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	book, err := LoadAddressBook("", netip.MustParsePrefix("198.19.0.0/29")) // 6 usable addresses
	if err != nil {
		t.Fatal(err)
	}
	book.SetClock(func() time.Time { return now })

	addrs := make([]netip.Addr, 6)
	for i := range 6 {
		now = now.Add(time.Second)
		addr, err := book.Assign(string(rune('a'+i)) + ".example.com")
		if err != nil {
			t.Fatalf("assign %d: %v", i, err)
		}
		addrs[i] = addr
	}

	// All 6 entries are < 120s old, so a 7th assignment must fail rather than violate DNS TTL safety.
	if _, err := book.Assign("too-soon.example.com"); err == nil {
		t.Fatal("evicted an entry younger than the DNS TTL safety floor")
	}
	if st := book.Stats(); st.ExhaustedCount != 1 || st.Used != 6 || st.Capacity != 6 || st.UtilizationPct != 100 {
		t.Fatalf("unexpected stats after exhaustion: %+v", st)
	}

	// Advance past evictionMinAge and pin the oldest entry (a.example.com) with an active flow.
	now = now.Add(20 * time.Minute)
	if host, ok := book.Acquire(addrs[0]); !ok || host != "a.example.com" {
		t.Fatalf("acquire pinned host: %q %v", host, ok)
	}
	var evictedName string
	book.SetOnEvict(func(name string, _ netip.Addr) { evictedName = name })

	if _, err := book.Assign("g.example.com"); err != nil {
		t.Fatalf("assign with idle candidates: %v", err)
	}
	if evictedName != "b.example.com" {
		t.Fatalf("evicted %q, want oldest idle b.example.com (a.example.com is pinned)", evictedName)
	}
	if _, ok := book.Name(addrs[0]); !ok {
		t.Fatal("pinned active flow address was evicted")
	}
	if st := book.Stats(); st.Evictions != 1 || st.ActiveFlows != 1 {
		t.Fatalf("unexpected stats after eviction: %+v", st)
	}

	// Pin every remaining entry and confirm exhaustion is reported instead of evicting active flows.
	for _, e := range book.List() {
		addr := netip.MustParseAddr(e.Address)
		if addr != addrs[0] {
			book.Acquire(addr)
		}
	}
	now = now.Add(30 * time.Minute)
	if _, err := book.Assign("all-pinned.example.com"); err == nil {
		t.Fatal("evicted an entry while all addresses had active flows")
	}
	for _, e := range book.List() {
		book.Release(netip.MustParseAddr(e.Address))
	}
	if st := book.Stats(); st.ActiveFlows != 0 {
		t.Fatalf("active flows after release = %d, want 0", st.ActiveFlows)
	}
}

func TestAddressBookLegacyFileAndLivePrune(t *testing.T) {
	path := filepath.Join(t.TempDir(), "addresses.json")
	legacy := `{"prefix":"198.19.0.0/24","names":{"old.staging-ns25.corp.example.com":"198.19.0.10","pinned.staging-ns25.corp.example.com":"198.19.0.11","keep.staging-ns31.corp.example.com":"198.19.0.12"}}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	book, err := LoadAddressBook(path, netip.MustParsePrefix("198.19.0.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	// Legacy entries receive load-time timestamps; advance the fake clock past them and refresh only keep.
	now := book.List()[0].LastUsed
	book.SetClock(func() time.Time { return now })
	now = now.Add(2 * time.Hour)
	if _, ok := book.Acquire(netip.MustParseAddr("198.19.0.11")); !ok {
		t.Fatal("acquire pinned entry failed")
	}
	if _, err := book.Assign("keep.staging-ns31.corp.example.com"); err != nil {
		t.Fatal(err)
	}

	removed, err := book.Prune(time.Hour, "*.staging-ns25.*")
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("pruned %d entries, want 1 (pinned entry must be kept)", removed)
	}
	reloaded, err := LoadAddressBook(path, netip.MustParsePrefix("198.19.0.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	if st := reloaded.Stats(); st.Used != 2 {
		t.Fatalf("reloaded used = %d, want 2", st.Used)
	}
	if _, err := book.Prune(0, "[bad-glob"); err == nil {
		t.Fatal("invalid glob accepted")
	}
}

func TestResponderReportsErrorsAndPoolProblems(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	book, err := LoadAddressBook("", netip.MustParsePrefix("198.19.0.0/29"))
	if err != nil {
		t.Fatal(err)
	}
	book.SetClock(func() time.Time { return now })
	for i := range 6 {
		if _, err := book.Assign(string(rune('a'+i)) + ".example.com"); err != nil {
			t.Fatal(err)
		}
	}
	dnsStats := &DNSStats{}
	cfg := hostnameConfig()
	responder := Responder{
		Config: cfg,
		Lookup: func(context.Context, string) (Answer, error) {
			return Answer{RCode: dnsmessage.RCodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.10")}}, nil
		},
		Assign: book.Assign,
		OnError: func(name, stage string, err error) {
			dnsStats.RecordFailure(name, stage, err.Error())
		},
	}
	query, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("overflow.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := responder.Respond(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	if reply.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("rcode = %v, want SERVFAIL", reply.RCode)
	}
	if snap := dnsStats.Copy(); snap.AssignFailed != 1 || len(snap.Recent) != 1 || snap.Recent[0].Host != "overflow.example.com" {
		t.Fatalf("unexpected DNS stats: %+v", snap)
	}

	st := book.Stats()
	problems := EvaluatePoolProblems(&st, dnsStats.Copy())
	if len(problems) == 0 || !strings.Contains(problems[0], "exhausted") {
		t.Fatalf("expected exhausted pool problem, got %v", problems)
	}

	warn := EvaluatePoolProblems(&AddressPoolStats{Prefix: "198.19.0.0/24", Used: 210, Capacity: 254, UtilizationPct: 82}, nil)
	if len(warn) != 1 || !strings.Contains(warn[0], "82% full") {
		t.Fatalf("expected 82%% full warning, got %v", warn)
	}
}

func TestAddressBookSetEvictionNoneDisablesLRU(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	book, err := LoadAddressBook("", netip.MustParsePrefix("198.19.0.0/30"))
	if err != nil {
		t.Fatal(err)
	}
	book.SetClock(func() time.Time { return now })
	book.SetEviction(EvictionNone, 80, 5*time.Minute)
	if _, err := book.Assign("a.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := book.Assign("b.example.com"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if _, err := book.Assign("c.example.com"); err == nil {
		t.Fatal("expected pool exhaustion when eviction is disabled")
	}
}
