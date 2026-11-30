package native

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// serveRules answers the rule book on a socket, as the gateway's control socket does.
func serveRules(t *testing.T, book *ruleBook) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fnr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "control.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: book}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return socket
}

func TestRuleChangesAreSavedThenUsed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(filepath.Join(dir, "client.conf"), []byte("client\nremote vpn.other.test 1194\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := Settings{Hostname: "forge-native", StateDir: "/tmp/forge-native", Helper: "/var/run/sw-vpn-helper.sock",
		Gateway: workvpn.Config{Username: "someone", Routes: []string{"192.0.2.0/24"}, DNSServer: "192.0.2.53", DNSDomains: []string{"work.test"}, ProxyDomains: []string{"work.test"}, SyntheticPrefix: SyntheticPrefix}}
	book := newRuleBook(path, settings)
	socket := serveRules(t, book)
	ctx := context.Background()

	rules, err := workvpn.RulesAt(ctx, socket)
	if err != nil || !slices.Equal(rules.ProxyDomains, []string{"work.test"}) {
		t.Fatalf("rules %+v, %v", rules, err)
	}
	if rules, err = workvpn.RulesAt(ctx, socket, "add", "Other.Test"); err != nil || !slices.Contains(rules.ProxyDomains, "other.test") {
		t.Fatalf("after add: %+v, %v", rules, err)
	}
	if _, ok := book.Config().ProxyRule("app.other.test"); !ok {
		t.Fatal("the gateway does not use the new rule")
	}
	if !slices.Equal(rules.DirectDomains, []string{"vpn.other.test"}) {
		t.Fatalf("the work VPN server was not kept direct: %+v", rules.DirectDomains)
	}
	saved, err := LoadSettings(path)
	if err != nil || !slices.Contains(saved.Gateway.ProxyDomains, "other.test") || saved.Hostname != "forge-native" {
		t.Fatalf("saved settings %+v, %v", saved, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("settings mode: %v, %v", info, err)
	}

	if _, err := workvpn.RulesAt(ctx, socket, "remove", "missing.test"); err == nil || !strings.Contains(err.Error(), "no matching rule") {
		t.Fatalf("removing a missing rule: %v", err)
	}
	if rules, err = workvpn.ReplaceRulesAt(ctx, socket, workvpn.DesiredRules{ProxyDomains: []string{"work.test"}, DirectDomains: []string{"vpn.work.test"}}); err != nil ||
		len(rules.ProxyDomains) != 1 || !slices.Equal(rules.DirectDomains, []string{"vpn.work.test"}) {
		t.Fatalf("after replace: %+v, %v", rules, err)
	}

	readOnly := serveRules(t, newRuleBook("", settings))
	if _, err := workvpn.RulesAt(ctx, readOnly, "add", "x.test"); err == nil || !strings.Contains(err.Error(), "without a settings file") {
		t.Fatalf("read-only change: %v", err)
	}
}
