package localgw

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// answeringNetwork is a network that answers DNS sent to any address, as a hotel's or a
// CI provider's does. With forward set the query reaches the local responder first.
func answeringNetwork(t *testing.T, forward func([]byte)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if forward != nil {
				forward(append([]byte(nil), buf[:n]...))
			}
			buf[2] |= 0x80
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestHealthCheckNeedsTheLocalResponderToSeeTheQuery(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		reaches bool
		mode    string
	}{
		{"another resolver answered", false, ModeDegraded},
		{"the local responder saw it", true, ModeTUN},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := newFakeRouter()
			rt.setRoute("corp.example", "corp", 1)
			mgr, err := NewManager(ManagerOptions{
				Config: DefaultConfig(),
				Router: rt,
				TUNOpener: func(context.Context, Config) (TUNHandle, error) {
					return &realDeviceFakeTUN{dev: &stubTUNDevice{readBlock: make(chan struct{})}, name: "sw-local0"}, nil
				},
				DNSAttacher: func(context.Context, string, netip.Addr, []string) (DNSHandle, error) {
					return &fakeDNSHandle{}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = mgr.Close() }()

			// Sync dials with its lock held and the gateway up, so the network starts here.
			mgr.dialProbe = func(ctx context.Context, _ string) (net.Conn, error) {
				var forward func([]byte)
				if responder := mgr.gw.DNS(); tc.reaches {
					forward = func(query []byte) { _, _ = responder.HandleQuery(context.Background(), query) }
				}
				return dialHealthProbe(ctx, answeringNetwork(t, forward))
			}

			st := mgr.Sync(context.Background(), DesiredPolicy{Revision: 1, Domains: []string{"corp.example"}})
			if st.Mode != tc.mode || st.Healthy != tc.reaches {
				t.Fatalf("mode=%s healthy=%v reason=%q", st.Mode, st.Healthy, st.DegradedReason)
			}
			if !tc.reaches && !strings.Contains(st.DegradedReason, "SW_VPN_LOCAL_DNS_UNRESPONSIVE") {
				t.Fatalf("reason %q", st.DegradedReason)
			}
		})
	}
}
