package localgw

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// A Mac connected its VPN and loaded two internal sites. The tunnel's own interface coming
// up then counted as a network change, every site got a new address, and pages failed on a
// healthy VPN until the old address left the browser's cache.
func TestAnOpenSiteKeepsWorkingWhileItsVPNStaysTheOwner(t *testing.T) {
	t.Parallel()

	type dialled struct {
		profile string
		gen     uint64
	}
	dials := make(chan dialled, 8)
	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)
	rt.dialFn = func(_ context.Context, profile string, gen uint64, _, _, _ string) (net.Conn, error) {
		dials <- dialled{profile, gen}
		near, far := net.Pipe()
		t.Cleanup(func() { _ = far.Close() })
		return near, nil
	}
	mgr, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &fakeTUNHandle{name: "sw-local0"}, nil
		},
		DNSAttacher: func(context.Context, string, netip.Addr, []string) (DNSHandle, error) {
			return &fakeDNSHandle{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()
	sync := func(domains ...string) {
		_ = mgr.Sync(context.Background(), DesiredPolicy{Revision: 1, Domains: domains})
	}
	sync("corp.example")
	site, err := mgr.Gateway().AddressBook().Allocate("app.corp.example", "corp", 1, netip.MustParseAddr("10.77.1.20"))
	if err != nil {
		t.Fatal(err)
	}

	port := uint16(47000)
	opens := func() bool {
		t.Helper()
		port++
		gw := mgr.Gateway()
		if !gw.InjectInbound(buildIPv4TCPPacket(DefaultConfig().HostIP, site, port, 443, header.TCPFlagSyn, 1, 0)) {
			t.Fatal("SYN not admitted")
		}
		return hasTCPFlag(waitForOutbound(t, gw, 2*time.Second), header.TCPFlagSyn|header.TCPFlagAck)
	}
	for _, step := range []struct {
		name string
		do   func()
		want dialled
	}{
		{"just connected", func() {}, dialled{"corp", 1}},
		{"its own tunnel changes the network", func() { _ = mgr.HandleNetworkChange(context.Background(), "link_change") }, dialled{"corp", 1}},
		{"its policy is refreshed", func() { rt.setRoute("corp.example", "corp", 2); sync("corp.example") }, dialled{"corp", 2}},
		{"it drops and reconnects", func() {
			rt.dropRoute("corp.example")
			sync()
			rt.setRoute("corp.example", "corp", 3)
			sync("corp.example")
		}, dialled{"corp", 3}},
	} {
		step.do()
		if !opens() {
			t.Fatalf("%s: the site refused a connection", step.name)
		}
		if got := <-dials; got != step.want {
			t.Fatalf("%s: dialled %+v, want %+v", step.name, got, step.want)
		}
	}

	// Another VPN takes the name: the old address must not lead into it.
	rt.setRoute("corp.example", "other", 1)
	if opens() {
		t.Fatal("an address handed out for one VPN opened a connection through another")
	}
}
