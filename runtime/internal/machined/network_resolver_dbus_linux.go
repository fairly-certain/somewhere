package machined

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/godbus/dbus/v5"
)

const resolvedName = "org.freedesktop.resolve1"
const resolvedManager = "org.freedesktop.resolve1.Manager"
const resolvedLink = "org.freedesktop.resolve1.Link"
const resolvedPath = dbus.ObjectPath("/org/freedesktop/resolve1")

type resolvedDomain struct {
	Name        string
	RoutingOnly bool
}
type resolvedGlobalDomain struct {
	Index       int32
	Name        string
	RoutingOnly bool
}
type resolvedDNS struct {
	Family  int32
	Address []byte
	Port    uint16
	Name    string
}
type resolvedState struct {
	Mode                     string
	DNS                      []resolvedDNS
	Domains                  []resolvedDomain
	DefaultRoute             bool
	LLMNR, MDNS, TLS, DNSSEC string
}
type resolvedSession struct {
	conn  *dbus.Conn
	owner string
}

func bindResolved(ctx context.Context, conn *dbus.Conn, expectedUID uint64) (resolvedSession, error) {
	var owner string
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, resolvedName).Store(&owner); err != nil {
		return resolvedSession{}, err
	}
	if !strings.HasPrefix(owner, ":") {
		return resolvedSession{}, errors.New("host resolver has no unique service owner")
	}
	var uid uint32
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixUser", 0, owner).Store(&uid); err != nil {
		return resolvedSession{}, err
	}
	if uint64(uid) != expectedUID {
		return resolvedSession{}, errors.New("host resolver service runs as an unexpected user")
	}
	return resolvedSession{conn: conn, owner: owner}, nil
}
func (s resolvedSession) currentOwner(ctx context.Context) error {
	var owner string
	if err := s.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, resolvedName).Store(&owner); err != nil {
		return err
	}
	if owner != s.owner {
		return errors.New("host resolver service owner changed; retry with a fresh connection")
	}
	return nil
}
func resolvedProperty[T any](properties map[string]dbus.Variant, name string) (T, error) {
	var result T
	value, ok := properties[name]
	if !ok {
		return result, fmt.Errorf("host resolver property %s is unavailable", name)
	}
	err := dbus.Store([]any{value.Value()}, &result)
	return result, err
}
func (s resolvedSession) properties(ctx context.Context, path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
	var result map[string]dbus.Variant
	err := s.conn.Object(s.owner, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", dbus.FlagNoAutoStart, iface).Store(&result)
	return result, err
}
func (s resolvedSession) read(ctx context.Context, plan NetworkResolverPlan) (resolvedState, error) {
	if err := s.currentOwner(ctx); err != nil {
		return resolvedState{}, err
	}
	global, err := s.properties(ctx, resolvedPath, resolvedManager)
	if err != nil {
		return resolvedState{}, err
	}
	mode, err := resolvedProperty[string](global, "ResolvConfMode")
	if err != nil {
		return resolvedState{}, err
	}
	if mode != "stub" && mode != "static" {
		return resolvedState{}, errors.New("host DNS routing requires systemd-resolved stub or static resolv.conf mode")
	}
	domains, err := resolvedProperty[[]resolvedGlobalDomain](global, "Domains")
	if err != nil {
		return resolvedState{}, err
	}
	for _, domain := range domains {
		name := strings.ToLower(strings.TrimSuffix(domain.Name, "."))
		if domain.Index != plan.BridgeIndex && (name == forgeDNSDomain || strings.HasSuffix(name, "."+forgeDNSDomain)) {
			return resolvedState{}, fmt.Errorf("%w: another link or global setting owns a Forge DNS domain", ErrNetworkConflict)
		}
	}
	var path dbus.ObjectPath
	if err := s.conn.Object(s.owner, resolvedPath).CallWithContext(ctx, resolvedManager+".GetLink", dbus.FlagNoAutoStart, plan.BridgeIndex).Store(&path); err != nil {
		return resolvedState{}, err
	}
	// GetLink owns the link's opaque, encoded object path. Bind the request
	// and subsequent reads to the same authenticated unique service owner.
	component, scoped := strings.CutPrefix(string(path), "/org/freedesktop/resolve1/link/")
	if !path.IsValid() || !scoped || component == "" || strings.Contains(component, "/") {
		return resolvedState{}, ErrNetworkConflict
	}
	values, err := s.properties(ctx, path, resolvedLink)
	if err != nil {
		return resolvedState{}, err
	}
	state := resolvedState{Mode: mode}
	if state.DNS, err = resolvedProperty[[]resolvedDNS](values, "DNSEx"); err != nil {
		return state, err
	}
	if state.Domains, err = resolvedProperty[[]resolvedDomain](values, "Domains"); err != nil {
		return state, err
	}
	if state.DefaultRoute, err = resolvedProperty[bool](values, "DefaultRoute"); err != nil {
		return state, err
	}
	if state.LLMNR, err = resolvedProperty[string](values, "LLMNR"); err != nil {
		return state, err
	}
	if state.MDNS, err = resolvedProperty[string](values, "MulticastDNS"); err != nil {
		return state, err
	}
	if state.TLS, err = resolvedProperty[string](values, "DNSOverTLS"); err != nil {
		return state, err
	}
	if state.DNSSEC, err = resolvedProperty[string](values, "DNSSEC"); err != nil {
		return state, err
	}
	return state, nil
}
func resolvedDNSMatches(servers []resolvedDNS, gateway string) bool {
	if len(servers) != 1 {
		return false
	}
	address, ok := netip.AddrFromSlice(servers[0].Address)
	return ok && address.String() == gateway && servers[0].Family == 2 && (servers[0].Port == 0 || servers[0].Port == 53) && servers[0].Name == ""
}
func resolvedDomainsMatch(domains []resolvedDomain) bool {
	return len(domains) == 1 && domains[0].Name == forgeDNSDomain && domains[0].RoutingOnly
}
func resolvedReady(state resolvedState, plan NetworkResolverPlan) bool {
	return resolvedDNSMatches(state.DNS, plan.Gateway) && resolvedDomainsMatch(state.Domains) && !state.DefaultRoute && state.LLMNR == "no" && state.MDNS == "no" && state.TLS == "no" && state.DNSSEC == "no"
}
func (s resolvedSession) configure(ctx context.Context, plan NetworkResolverPlan, guard func(context.Context) error) (resolvedState, error) {
	state, err := s.read(ctx, plan)
	if err != nil {
		return state, err
	}
	if len(state.DNS) != 0 && !resolvedDNSMatches(state.DNS, plan.Gateway) || len(state.Domains) != 0 && !resolvedDomainsMatch(state.Domains) {
		return state, fmt.Errorf("%w: owned bridge has foreign DNS settings", ErrNetworkConflict)
	}
	address, err := netip.ParseAddr(plan.Gateway)
	if err != nil || !address.Is4() {
		return state, ErrNetworkConflict
	}
	steps := []struct {
		method string
		value  any
		needed bool
	}{
		{"SetLinkDefaultRoute", false, state.DefaultRoute},
		{"SetLinkDNSSEC", "no", state.DNSSEC != "no"},
		{"SetLinkDNSOverTLS", "no", state.TLS != "no"},
		{"SetLinkLLMNR", "no", state.LLMNR != "no"},
		{"SetLinkMulticastDNS", "no", state.MDNS != "no"},
		{"SetLinkDNSEx", []resolvedDNS{{Family: 2, Address: address.AsSlice()}}, !resolvedDNSMatches(state.DNS, plan.Gateway)},
		{"SetLinkDomains", []resolvedDomain{{Name: forgeDNSDomain, RoutingOnly: true}}, !resolvedDomainsMatch(state.Domains)},
	}
	for _, step := range steps {
		if !step.needed {
			continue
		}
		if err := s.currentOwner(ctx); err != nil {
			return state, err
		}
		if err := guard(ctx); err != nil {
			return state, err
		}
		// Recheck competing domains immediately before publishing our route.
		if step.method == "SetLinkDomains" {
			if _, err := s.read(ctx, plan); err != nil {
				return state, err
			}
		}
		if err := s.conn.Object(s.owner, resolvedPath).CallWithContext(ctx, resolvedManager+"."+step.method, dbus.FlagNoAutoStart, plan.BridgeIndex, step.value).Err; err != nil {
			return state, err
		}
	}
	if err := guard(ctx); err != nil {
		return state, err
	}
	state, err = s.read(ctx, plan)
	if err != nil {
		return state, err
	}
	if !resolvedReady(state, plan) {
		return state, errors.New("host resolver readback differs from the owned route")
	}
	return state, nil
}
