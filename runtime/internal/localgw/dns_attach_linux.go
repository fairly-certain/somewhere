//go:build linux

package localgw

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	resolvedName    = "org.freedesktop.resolve1"
	resolvedManager = "org.freedesktop.resolve1.Manager"
	resolvedLink    = "org.freedesktop.resolve1.Link"
	resolvedPath    = dbus.ObjectPath("/org/freedesktop/resolve1")
)

type resolvedDomain struct {
	Name        string
	RoutingOnly bool
}

type resolvedDNS struct {
	Family  int32
	Address []byte
	Port    uint16
	Name    string
}

type linuxDNSAttachment struct {
	mu          sync.Mutex
	conn        *dbus.Conn
	owner       string
	ifIndex     int32
	ifName      string
	dnsIP       netip.Addr
	prevDomains []string
	attached    bool
	closeOnce   sync.Once
	closed      bool
}

// attachOSDNS configures per-link routing-only split DNS on systemd-resolved
// over D-Bus with readback verification. Non-stub /etc/resolv.conf setups return
// ErrUnsupportedResolver so callers degrade cleanly to proxy_only mode.
func attachOSDNS(ctx context.Context, ifName string, dnsIP netip.Addr, domains []string) (DNSHandle, error) {
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %s: %w", ifName, err)
	}
	ifIndex, err := checkedInt32(iface.Index)
	if err != nil {
		return nil, fmt.Errorf("invalid interface index for %s: %w", ifName, err)
	}

	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	conn, err := dbus.SystemBus()
	if err != nil {
		return nil, fmt.Errorf("%w: system dbus unavailable: %w", ErrUnsupportedResolver, err)
	}
	var owner string
	if err := conn.BusObject().CallWithContext(callCtx, "org.freedesktop.DBus.GetNameOwner", 0, resolvedName).Store(&owner); err != nil {
		return nil, fmt.Errorf("%w: %s unavailable: %w", ErrUnsupportedResolver, resolvedName, err)
	}
	if !strings.HasPrefix(owner, ":") {
		return nil, fmt.Errorf("%w: systemd-resolved has no unique dbus owner", ErrUnsupportedResolver)
	}

	var global map[string]dbus.Variant
	if err := conn.Object(owner, resolvedPath).CallWithContext(callCtx, "org.freedesktop.DBus.Properties.GetAll", dbus.FlagNoAutoStart, resolvedManager).Store(&global); err != nil {
		return nil, fmt.Errorf("%w: read resolved manager properties: %w", ErrUnsupportedResolver, err)
	}
	var mode string
	if v, ok := global["ResolvConfMode"]; ok {
		_ = dbus.Store([]any{v.Value()}, &mode)
	}
	if mode != "stub" && mode != "static" {
		return nil, fmt.Errorf("%w: systemd-resolved ResolvConfMode=%q (need stub or static)", ErrUnsupportedResolver, mode)
	}
	if mode == "static" && !resolvConfPointsToStub("/etc/resolv.conf") {
		return nil, fmt.Errorf("%w: /etc/resolv.conf is not using the systemd-resolved stub resolver", ErrUnsupportedResolver)
	}

	att := &linuxDNSAttachment{
		conn:    conn,
		owner:   owner,
		ifIndex: ifIndex,
		ifName:  ifName,
		dnsIP:   dnsIP.Unmap(),
	}
	if err := att.Update(callCtx, domains); err != nil {
		// Update already reverts the link using a fresh cleanup context.
		return nil, err
	}
	return att, nil
}

func (a *linuxDNSAttachment) Update(ctx context.Context, domains []string) error {
	norm := dedupSortedDomains(domains)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errors.New("systemd-resolved attachment already closed")
	}

	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	obj := a.conn.Object(a.owner, resolvedPath)
	if len(norm) == 0 {
		if err := obj.CallWithContext(callCtx, resolvedManager+".RevertLink", dbus.FlagNoAutoStart, a.ifIndex).Err; err != nil {
			return err
		}
		a.prevDomains = nil
		a.attached = false
		return nil
	}

	wasAttached := a.attached
	prev := append([]string(nil), a.prevDomains...)

	if err := a.applyAndVerifyLocked(callCtx, norm); err != nil {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cleanCancel()
		if wasAttached && len(prev) > 0 {
			// Best-effort rollback to previous domain list on hot-update failure.
			if rbErr := a.applyAndVerifyLocked(cleanCtx, prev); rbErr != nil {
				_ = obj.CallWithContext(cleanCtx, resolvedManager+".RevertLink", dbus.FlagNoAutoStart, a.ifIndex).Err
				a.prevDomains = nil
				a.attached = false
			}
		} else {
			_ = obj.CallWithContext(cleanCtx, resolvedManager+".RevertLink", dbus.FlagNoAutoStart, a.ifIndex).Err
			a.prevDomains = nil
			a.attached = false
		}
		return err
	}

	a.prevDomains = norm
	a.attached = true
	return nil
}

func (a *linuxDNSAttachment) applyAndVerifyLocked(callCtx context.Context, norm []string) error {
	obj := a.conn.Object(a.owner, resolvedPath)
	domSpecs := make([]resolvedDomain, 0, len(norm))
	for _, d := range norm {
		domSpecs = append(domSpecs, resolvedDomain{Name: d, RoutingOnly: true})
	}
	steps := []struct {
		method string
		value  any
	}{
		{"SetLinkDefaultRoute", false},
		{"SetLinkDNSSEC", "no"},
		{"SetLinkDNSOverTLS", "no"},
		{"SetLinkLLMNR", "no"},
		{"SetLinkMulticastDNS", "no"},
		{"SetLinkDNSEx", []resolvedDNS{{Family: 2, Address: a.dnsIP.AsSlice()}}},
		{"SetLinkDomains", domSpecs},
	}
	for _, step := range steps {
		if err := obj.CallWithContext(callCtx, resolvedManager+"."+step.method, dbus.FlagNoAutoStart, a.ifIndex, step.value).Err; err != nil {
			return fmt.Errorf("%s on %s (index %d): %w", step.method, a.ifName, a.ifIndex, err)
		}
	}

	// Read back link state to confirm attachment matches desired policy.
	var linkPath dbus.ObjectPath
	if err := obj.CallWithContext(callCtx, resolvedManager+".GetLink", dbus.FlagNoAutoStart, a.ifIndex).Store(&linkPath); err != nil {
		return fmt.Errorf("GetLink(%d): %w", a.ifIndex, err)
	}
	var props map[string]dbus.Variant
	if err := a.conn.Object(a.owner, linkPath).CallWithContext(callCtx, "org.freedesktop.DBus.Properties.GetAll", dbus.FlagNoAutoStart, resolvedLink).Store(&props); err != nil {
		return fmt.Errorf("readback link properties: %w", err)
	}

	var dnsBack []resolvedDNS
	var domBack []resolvedDomain
	var defRoute bool
	if v, ok := props["DNSEx"]; ok {
		_ = dbus.Store([]any{v.Value()}, &dnsBack)
	}
	if v, ok := props["Domains"]; ok {
		_ = dbus.Store([]any{v.Value()}, &domBack)
	}
	if v, ok := props["DefaultRoute"]; ok {
		_ = dbus.Store([]any{v.Value()}, &defRoute)
	}
	if defRoute || len(dnsBack) != 1 {
		return fmt.Errorf("resolved readback mismatch: defaultRoute=%v dns=%v domains=%v", defRoute, dnsBack, domBack)
	}
	addr, ok := netip.AddrFromSlice(dnsBack[0].Address)
	if !ok || addr.Unmap() != a.dnsIP {
		return fmt.Errorf("resolved readback DNS mismatch: got=%s want=%s", addr, a.dnsIP)
	}
	gotDomains := make([]string, 0, len(domBack))
	for _, d := range domBack {
		if !d.RoutingOnly {
			return fmt.Errorf("resolved readback domain %q is not routing-only", d.Name)
		}
		gotDomains = append(gotDomains, normalizeDomain(d.Name))
	}
	slices.Sort(gotDomains)
	if !slices.Equal(gotDomains, norm) {
		return fmt.Errorf("resolved readback domains mismatch: got=%v want=%v", gotDomains, norm)
	}
	return nil
}

func (a *linuxDNSAttachment) Close() error {
	var err error
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		a.prevDomains = nil
		a.attached = false
		conn := a.conn
		owner := a.owner
		ifIndex := a.ifIndex
		a.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err = conn.Object(owner, resolvedPath).CallWithContext(ctx, resolvedManager+".RevertLink", dbus.FlagNoAutoStart, ifIndex).Err
	})
	return err
}

func resolvConfPointsToStub(path string) bool {
	raw, err := os.ReadFile(path) // #nosec G304 -- checking OS /etc/resolv.conf stub mode
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "nameserver") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[1] == "127.0.0.53" || fields[1] == "127.0.0.54") {
			return true
		}
	}
	return false
}

func checkedInt32(n int) (int32, error) {
	if n < 0 || n > 0x7fffffff {
		return 0, fmt.Errorf("value %d out of int32 range", n)
	}
	return int32(n), nil
}
