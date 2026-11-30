package native

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

// gatewayConf has the shape of the cloud gateway's client.conf, with placeholder values.
const gatewayConf = `remote vpn.example.test 1194 udp
nobind
persist-key
tls-client
ca /etc/sw-vpn/ca.crt
cert /etc/sw-vpn/cert.crt
key /etc/sw-vpn/key.key
tls-auth /etc/sw-vpn/ta.key 1
remote-cert-tls server
auth SHA512
cipher AES-256-CBC
dev forge-vpn0
dev-type tun
route-nopull
auth-user-pass
auth-nocache
auth-retry interact
data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC
data-ciphers-fallback AES-256-CBC
verb 0
log /dev/null
route 10.101.134.75 255.255.255.255 vpn_gateway
`

func TestMacProfileLeavesTheTunnelToTheHelper(t *testing.T) {
	got, err := MacProfile([]byte(gatewayConf), helper.InstallDir)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(got)
	for _, want := range []string{"remote vpn.example.test 1194 udp\n", "ca /usr/local/libexec/sw-vpn/ca.crt\n", "tls-auth /usr/local/libexec/sw-vpn/ta.key 1\n", "auth-user-pass\n", "verb 3\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in:\n%s", want, conf)
		}
	}
	for _, gone := range []string{"forge-vpn0", "dev-type", "log ", "vpn_gateway", "/etc/sw-vpn"} {
		if strings.Contains(conf, gone) {
			t.Errorf("kept %q in:\n%s", gone, conf)
		}
	}
}

func TestMacProfileRefusesUnknownDirectivesAndPaths(t *testing.T) {
	for name, conf := range map[string]string{
		"script":     gatewayConf + "up /tmp/x.sh\n",
		"other path": strings.Replace(gatewayConf, "/etc/sw-vpn/ca.crt", "/tmp/ca.crt", 1),
		"other file": strings.Replace(gatewayConf, "/etc/sw-vpn/ca.crt", "/etc/sw-vpn/../shadow", 1),
	} {
		if _, err := MacProfile([]byte(conf), helper.InstallDir); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := MacProfile([]byte(gatewayConf), "/Library/Application Support/Forge"); err == nil {
		t.Error("a folder with a space accepted")
	}
}

func TestConfigsUseTheWorkRoutesAndTheNativePrefix(t *testing.T) {
	gateway := workvpn.Config{Username: "someone", Routes: []string{"10.101.134.75/32", "10.0.0.2/32"}, DNSServer: "10.0.0.2", DNSDomains: []string{"work.test"}, ProxyDomains: []string{"work.test"}}
	h, s, err := Configs(gateway, helper.InstallDir, StateDir("/Users/someone"), 501)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(h.Routes, ",") != "10.101.134.75/32,10.0.0.2/32" || h.Profile != "/usr/local/libexec/sw-vpn/client.conf" {
		t.Fatalf("helper config: %+v", h)
	}
	if s.Gateway.SyntheticPrefix != SyntheticPrefix || s.Hostname != "forge-gateway" || s.Helper == "" || s.ControlSocket() != "/Users/someone/.local/state/somewhere/vpn-native/control.sock" {
		t.Fatalf("settings: %+v", s)
	}
	if gateway.SyntheticPrefix != "" {
		t.Fatal("the gateway's own configuration was changed")
	}
}

func TestNativeSyntheticPrefixHoldsMoreThanA24(t *testing.T) {
	prefix := netip.MustParsePrefix(SyntheticPrefix)
	if prefix != netip.MustParsePrefix("198.19.0.0/16") {
		t.Fatalf("SyntheticPrefix = %s, want 198.19.0.0/16", prefix)
	}
	book, err := workvpn.LoadAddressBook("", prefix)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 300 {
		addr, err := book.Assign(fmt.Sprintf("tenant%d.qa56-nspace31.corp.example.com", i))
		if err != nil {
			t.Fatalf("assign %d failed: %v", i, err)
		}
		if !prefix.Contains(addr) {
			t.Fatalf("assigned %s outside %s", addr, prefix)
		}
	}
}
