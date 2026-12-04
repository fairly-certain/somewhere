package multivpn

import (
	"context"
	"net"
	"runtime"
	"strings"
	"testing"
)

func TestHostInterfaceTunnelObservesLoopbackAndDials(t *testing.T) {
	loopback := "lo"
	if runtime.GOOS == "darwin" {
		loopback = "lo0"
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	tun, err := StartHostInterface(t.Context(), ProfileConfig{
		ID:      "corp-gui",
		Driver:  DriverHostInterface,
		Target:  loopback,
		Domains: []string{"corp.internal"},
	})
	if err != nil {
		t.Fatalf("StartHostInterface(%s): %v", loopback, err)
	}
	defer func() { _ = tun.Close() }()

	st := tun.Status()
	if st.Driver != DriverHostInterface || st.State != StateConnected || st.Endpoint != loopback {
		t.Fatalf("unexpected status: %+v", st)
	}
	if len(st.Addresses) == 0 {
		t.Fatalf("expected non-empty addresses on %s", loopback)
	}

	conn, err := tun.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext on %s: %v", loopback, err)
	}
	_ = conn.Close()

	if err := tun.Close(); err != nil {
		t.Fatal(err)
	}
	if got := tun.Status().State; got != StateDisconnected {
		t.Fatalf("closed status = %q, want disconnected", got)
	}
	if _, err := tun.DialContext(context.Background(), "tcp", ln.Addr().String()); err == nil {
		t.Fatal("expected error dialing closed host-interface tunnel")
	}
}

func TestHostInterfaceRejectsMissingTargetOrUnknownInterface(t *testing.T) {
	if _, err := StartHostInterface(t.Context(), ProfileConfig{ID: "corp", Driver: DriverHostInterface}); err == nil {
		t.Fatal("expected error for empty target")
	}
	if _, err := StartHostInterface(t.Context(), ProfileConfig{ID: "corp", Driver: DriverHostInterface, Target: "utun9999"}); err == nil {
		t.Fatal("expected error for nonexistent interface")
	}
}

func TestMultiConfigValidateRejectsOverlappingSyntheticPrefixesAndCollidingDomains(t *testing.T) {
	valid := MultiConfig{
		Profiles: []ProfileConfig{
			{ID: "work", Driver: DriverOpenVPN, Domains: []string{"corp-a.internal"}, SyntheticPrefix: "198.19.1.0/24"},
			{ID: "client-b", Driver: DriverHostInterface, Target: "utun4", Domains: []string{"corp-b.internal"}, SyntheticPrefix: "198.19.2.0/24"},
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	overlapCIDR := MultiConfig{
		Profiles: []ProfileConfig{
			{ID: "work", Driver: DriverOpenVPN, Domains: []string{"corp-a.internal"}, SyntheticPrefix: "198.19.0.0/16"},
			{ID: "client-b", Driver: DriverWireGuard, Domains: []string{"corp-b.internal"}, SyntheticPrefix: "198.19.1.0/24"},
		},
	}
	if err := overlapCIDR.Validate(); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("expected CIDR overlap error, got %v", err)
	}

	collidingDomain := MultiConfig{
		Profiles: []ProfileConfig{
			{ID: "work", Driver: DriverOpenVPN, Domains: []string{"shared.internal"}, SyntheticPrefix: "198.19.1.0/24"},
			{ID: "client-b", Driver: DriverWireGuard, Domains: []string{"SHARED.INTERNAL."}, SyntheticPrefix: "198.19.2.0/24"},
		},
	}
	if err := collidingDomain.Validate(); err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("expected domain collision error, got %v", err)
	}

	mgr := NewManager()
	if err := mgr.Add(overlapCIDR.Profiles[0]); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Add(overlapCIDR.Profiles[1]); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("Manager.Add should reject overlapping synthetic_prefix, got %v", err)
	}

	whitespaceOnly := ProfileConfig{ID: "ws", Driver: DriverOpenVPN, SyntheticPrefix: "   \t "}
	if err := whitespaceOnly.Validate(); err != nil {
		t.Fatalf("whitespace-only synthetic_prefix should be treated as empty, got %v", err)
	}
	paddedPrefix := ProfileConfig{ID: "padded", Driver: DriverOpenVPN, SyntheticPrefix: "  198.19.3.0/24  "}
	if err := paddedPrefix.Validate(); err != nil {
		t.Fatalf("trimmed valid synthetic_prefix rejected: %v", err)
	}
}
