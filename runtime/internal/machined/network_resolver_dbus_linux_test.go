package machined

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type resolvedPeer struct {
	mu        sync.Mutex
	state     resolvedState
	other     []resolvedGlobalDomain
	calls     []string
	failAfter string
	linkPath  dbus.ObjectPath
}
type resolvedPeerProperties struct {
	peer *resolvedPeer
	link bool
}

func (p resolvedPeerProperties) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	p.peer.mu.Lock()
	defer p.peer.mu.Unlock()
	state := p.peer.state
	if !p.link {
		if iface != resolvedManager {
			return nil, dbus.NewError("org.freedesktop.DBus.Error.UnknownInterface", nil)
		}
		domains := append([]resolvedGlobalDomain{}, p.peer.other...)
		for _, domain := range state.Domains {
			domains = append(domains, resolvedGlobalDomain{Index: 17, Name: domain.Name, RoutingOnly: domain.RoutingOnly})
		}
		return map[string]dbus.Variant{"ResolvConfMode": dbus.MakeVariant(state.Mode), "Domains": dbus.MakeVariant(domains)}, nil
	}
	if iface != resolvedLink {
		return nil, dbus.NewError("org.freedesktop.DBus.Error.UnknownInterface", nil)
	}
	return map[string]dbus.Variant{"DNSEx": dbus.MakeVariant(state.DNS), "Domains": dbus.MakeVariant(state.Domains), "DefaultRoute": dbus.MakeVariant(state.DefaultRoute), "LLMNR": dbus.MakeVariant(state.LLMNR), "MulticastDNS": dbus.MakeVariant(state.MDNS), "DNSOverTLS": dbus.MakeVariant(state.TLS), "DNSSEC": dbus.MakeVariant(state.DNSSEC)}, nil
}
func (p *resolvedPeer) GetLink(index int32) (dbus.ObjectPath, *dbus.Error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if index != 17 {
		return "", dbus.NewError("org.freedesktop.resolve1.NoSuchLink", nil)
	}
	if p.linkPath != "" {
		return p.linkPath, nil
	}
	return "/org/freedesktop/resolve1/link/_317", nil
}
func (p *resolvedPeer) change(method string, index int32, value any) *dbus.Error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if index != 17 {
		return dbus.NewError("org.freedesktop.resolve1.NoSuchLink", nil)
	}
	p.calls = append(p.calls, method)
	switch method {
	case "SetLinkDNSEx":
		p.state.DNS = value.([]resolvedDNS)
	case "SetLinkDomains":
		p.state.Domains = value.([]resolvedDomain)
	case "SetLinkDefaultRoute":
		p.state.DefaultRoute = value.(bool)
	case "SetLinkDNSSEC":
		p.state.DNSSEC = value.(string)
	case "SetLinkDNSOverTLS":
		p.state.TLS = value.(string)
	case "SetLinkLLMNR":
		p.state.LLMNR = value.(string)
	case "SetLinkMulticastDNS":
		p.state.MDNS = value.(string)
	}
	if p.failAfter == method {
		p.failAfter = ""
		return dbus.NewError("org.freedesktop.DBus.Error.Failed", []any{"reply lost after effect"})
	}
	return nil
}
func (p *resolvedPeer) SetLinkDNSEx(index int32, value []resolvedDNS) *dbus.Error {
	return p.change("SetLinkDNSEx", index, value)
}
func (p *resolvedPeer) SetLinkDomains(index int32, value []resolvedDomain) *dbus.Error {
	return p.change("SetLinkDomains", index, value)
}
func (p *resolvedPeer) SetLinkDefaultRoute(index int32, value bool) *dbus.Error {
	return p.change("SetLinkDefaultRoute", index, value)
}
func (p *resolvedPeer) SetLinkDNSSEC(index int32, value string) *dbus.Error {
	return p.change("SetLinkDNSSEC", index, value)
}
func (p *resolvedPeer) SetLinkDNSOverTLS(index int32, value string) *dbus.Error {
	return p.change("SetLinkDNSOverTLS", index, value)
}
func (p *resolvedPeer) SetLinkLLMNR(index int32, value string) *dbus.Error {
	return p.change("SetLinkLLMNR", index, value)
}
func (p *resolvedPeer) SetLinkMulticastDNS(index int32, value string) *dbus.Error {
	return p.change("SetLinkMulticastDNS", index, value)
}
func privateResolvedBus(t *testing.T) (string, *dbus.Conn, *dbus.Conn, *resolvedPeer) {
	t.Helper()
	binary, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("private D-Bus wire tests require dbus-daemon")
	}
	address := "unix:path=" + filepath.Join(artifactRuntimeDirectory(t), "bus")
	command := exec.CommandContext(t.Context(), binary, "--session", "--nofork", "--print-address=1", "--address="+address)
	command.Stderr = io.Discard
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	received := make(chan error, 1)
	go func() { _, err := bufio.NewReader(stdout).ReadString('\n'); received <- err }()
	select {
	case err := <-received:
		if err != nil {
			t.Fatal("private bus startup failed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("private bus startup timed out")
	}
	connect := func() *dbus.Conn {
		connection, err := dbus.Connect(address, dbus.WithContext(t.Context()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = connection.Close() })
		return connection
	}
	server, client := connect(), connect()
	peer := &resolvedPeer{state: resolvedState{Mode: "stub", DNS: []resolvedDNS{}, Domains: []resolvedDomain{}, DefaultRoute: true, LLMNR: "yes", MDNS: "resolve", TLS: "opportunistic", DNSSEC: "yes"}, other: []resolvedGlobalDomain{{Index: 9, Name: "company.example", RoutingOnly: true}}}
	for _, item := range []struct {
		value any
		path  dbus.ObjectPath
		iface string
	}{{peer, resolvedPath, resolvedManager}, {resolvedPeerProperties{peer: peer}, resolvedPath, "org.freedesktop.DBus.Properties"}, {resolvedPeerProperties{peer: peer, link: true}, "/org/freedesktop/resolve1/link/_317", "org.freedesktop.DBus.Properties"}} {
		if err := server.Export(item.value, item.path, item.iface); err != nil {
			t.Fatal(err)
		}
	}
	reply, err := server.RequestName(resolvedName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal(reply, err)
	}
	return address, server, client, peer
}
func resolverWirePlan() NetworkResolverPlan {
	return NetworkResolverPlan{NetworkID: strings.Repeat("a", 32), HostBootID: testNetworkBoot, Bridge: networkBridge, BridgeIndex: 17, Gateway: "172.31.240.1", Domain: forgeDNSDomain, DNSGeneration: strings.Repeat("b", 64)}
}
func TestResolvedPrivateBusConfiguresOnlyOwnedLinkAndReplaysPartialEffects(t *testing.T) {
	t.Parallel()
	_, _, connection, peer := privateResolvedBus(t)
	session, err := bindResolved(t.Context(), connection, uint64(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	plan := resolverWirePlan()
	peer.mu.Lock()
	peer.failAfter = "SetLinkDNSEx"
	peer.mu.Unlock()
	guards := 0
	guard := func(context.Context) error { guards++; return nil }
	if _, err := session.configure(t.Context(), plan, guard); err == nil {
		t.Fatal("lost setter reply was reported as success")
	}
	state, err := session.configure(t.Context(), plan, guard)
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr("172.31.240.1").AsSlice()
	if len(state.DNS) != 1 || state.DNS[0].Family != 2 || !reflect.DeepEqual(state.DNS[0].Address, address) || !reflect.DeepEqual(state.Domains, []resolvedDomain{{Name: "forge.test", RoutingOnly: true}}) || state.DefaultRoute || state.TLS != "no" || state.DNSSEC != "no" {
		t.Fatal("wire values changed desired routing policy", state)
	}
	peer.mu.Lock()
	calls := append([]string(nil), peer.calls...)
	other := append([]resolvedGlobalDomain(nil), peer.other...)
	peer.mu.Unlock()
	expected := []string{"SetLinkDefaultRoute", "SetLinkDNSSEC", "SetLinkDNSOverTLS", "SetLinkLLMNR", "SetLinkMulticastDNS", "SetLinkDNSEx", "SetLinkDomains"}
	if !reflect.DeepEqual(calls, expected) || guards != len(calls)+1 {
		t.Fatal("partial replay repeated effects or skipped identity checks", calls, guards)
	}
	if !reflect.DeepEqual(other, []resolvedGlobalDomain{{Index: 9, Name: "company.example", RoutingOnly: true}}) {
		t.Fatal("changed another link")
	}
	if _, err := session.configure(t.Context(), plan, guard); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if len(peer.calls) != len(calls) {
		t.Fatal("ready retry reset host DNS")
	}
}
func TestResolvedPrivateBusRefusesConflictsBeforeAnySetter(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"same-domain", "more-specific-domain", "foreign-link-dns", "foreign-link-domain", "foreign-resolv-conf", "lost-bridge", "foreign-link-path", "nested-link-path"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			_, _, connection, peer := privateResolvedBus(t)
			peer.mu.Lock()
			switch failure {
			case "same-domain":
				peer.other = append(peer.other, resolvedGlobalDomain{Index: 9, Name: "FORGE.TEST.", RoutingOnly: true})
			case "more-specific-domain":
				peer.other = append(peer.other, resolvedGlobalDomain{Index: 0, Name: "ticket.forge.test"})
			case "foreign-link-dns":
				peer.state.DNS = []resolvedDNS{{Family: 2, Address: []byte{8, 8, 8, 8}}}
			case "foreign-link-domain":
				peer.state.Domains = []resolvedDomain{{Name: "company.example", RoutingOnly: true}}
			case "foreign-resolv-conf":
				peer.state.Mode = "foreign"
			case "foreign-link-path":
				peer.linkPath = resolvedPath
			case "nested-link-path":
				peer.linkPath = "/org/freedesktop/resolve1/link/_317/nested"
			}
			peer.mu.Unlock()
			session, err := bindResolved(t.Context(), connection, uint64(os.Geteuid()))
			if err != nil {
				t.Fatal(err)
			}
			guard := func(context.Context) error {
				if failure == "lost-bridge" {
					return errors.New("bridge identity changed")
				}
				return nil
			}
			if _, err := session.configure(t.Context(), resolverWirePlan(), guard); err == nil {
				t.Fatal("accepted conflict", failure)
			}
			peer.mu.Lock()
			defer peer.mu.Unlock()
			if len(peer.calls) != 0 {
				t.Fatal("conflict reached a setter", peer.calls)
			}
		})
	}
}
func TestResolvedPrivateBusPinsServiceOwnerAcrossRestart(t *testing.T) {
	t.Parallel()
	address, server, client, peer := privateResolvedBus(t)
	session, err := bindResolved(t.Context(), client, uint64(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.ReleaseName(resolvedName); err != nil {
		t.Fatal(err)
	}
	replacement, err := dbus.Connect(address, dbus.WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = replacement.Close() }()
	if reply, err := replacement.RequestName(resolvedName, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal(reply, err)
	}
	if _, err := session.configure(t.Context(), resolverWirePlan(), func(context.Context) error { return nil }); err == nil {
		t.Fatal("retargeted a resolver operation to another service")
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if len(peer.calls) != 0 {
		t.Fatal("stale owner received a setter")
	}
}

func TestResolvedPrivateBusRefusesUnexpectedServiceUID(t *testing.T) {
	t.Parallel()
	_, _, client, peer := privateResolvedBus(t)
	if _, err := bindResolved(t.Context(), client, uint64(os.Geteuid())+1); err == nil {
		t.Fatal("accepted a service outside the expected host account")
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if len(peer.calls) != 0 {
		t.Fatal("unexpected service received a setter")
	}
}
