package localgw

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

const (
	// Slices 0..62 occupy 198.19.0.0 .. 198.19.251.255; slice 63 (198.19.252.0/22)
	// is strictly reserved for HostIP (.1) and DNSIP (.2).
	maxAllocOctet2 = 251
	minAllocOctet3 = 1
	maxAllocOctet3 = 254

	defaultAddressCooldown = 2 * time.Duration(DefaultDNSTTL) * time.Second
)

var (
	rfc2544Prefix       = netip.MustParsePrefix("198.18.0.0/15")
	tailscaleIPv6Prefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	magicDNSIP          = netip.MustParseAddr("100.100.100.100")
)

// ErrAddressPoolExhausted is returned when all synthetic IPs in slices 0..62 are in use.
var ErrAddressPoolExhausted = errors.New("localgw synthetic address pool exhausted (slices 0..62)")

// Entry binds a synthetic IPv4 address strictly to a hostname, owning profile,
// and policy generation.
type Entry struct {
	IP             netip.Addr
	Hostname       string
	OwnerProfileID string
	PolicyGen      uint64
	ResolvedIPs    []netip.Addr
}

// AddressBook allocates synthetic IPv4 addresses strictly inside slices 0..62
// (198.19.0.0/22 .. 198.19.248.0/22, never .0, never .255, never inside
// 198.19.252.0/22).
type AddressBook struct {
	mu       sync.RWMutex
	byIP     map[netip.Addr]Entry
	byHost   map[string]netip.Addr
	released map[netip.Addr]time.Time
	cooldown time.Duration
	now      func() time.Time
	nextB2   int
	nextB3   int
}

// NewAddressBook creates an empty Layer 1 AddressBook with the default cooldown.
func NewAddressBook() *AddressBook {
	return NewAddressBookWithCooldown(defaultAddressCooldown, time.Now)
}

// NewAddressBookWithCooldown creates an empty Layer 1 AddressBook that holds
// released synthetic IPs in cooldown before allowing reuse.
func NewAddressBookWithCooldown(cooldown time.Duration, now func() time.Time) *AddressBook {
	if cooldown <= 0 {
		cooldown = defaultAddressCooldown
	}
	if now == nil {
		now = time.Now
	}
	return &AddressBook{
		byIP:     make(map[netip.Addr]Entry),
		byHost:   make(map[string]netip.Addr),
		released: make(map[netip.Addr]time.Time),
		cooldown: cooldown,
		now:      now,
		nextB2:   0,
		nextB3:   minAllocOctet3,
	}
}

// Allocate returns the synthetic IPv4 address bound to (hostname, ownerProfileID).
// The address outlives the policy generation: browsers hold a looked-up address for up to
// a minute, so a new one after every reconnect or policy refresh left sites unreachable on a
// healthy VPN. A different owner retires the old address and gets a fresh one, so a stale
// caller can never be re-routed into another VPN.
func (b *AddressBook) Allocate(hostname, ownerProfileID string, policyGen uint64, resolvedIPs ...netip.Addr) (netip.Addr, error) {
	host := normalizeDomain(hostname)
	if host == "" {
		return netip.Addr{}, errors.New("hostname must not be empty")
	}

	resolvedCopy := cloneTargetIPSlice(resolvedIPs)

	b.mu.Lock()
	defer b.mu.Unlock()

	if existingIP, ok := b.byHost[host]; ok {
		if entry, found := b.byIP[existingIP]; found {
			if entry.OwnerProfileID == ownerProfileID {
				if len(resolvedCopy) > 0 || entry.PolicyGen != policyGen {
					entry.ResolvedIPs = resolvedCopy
				}
				entry.PolicyGen = policyGen
				b.byIP[existingIP] = entry
				return existingIP, nil
			}
		}
		// Another VPN owns the name now: retire the old address and quarantine it until
		// cooldown expires.
		delete(b.byIP, existingIP)
		delete(b.byHost, host)
		b.released[existingIP] = b.now().Add(b.cooldown)
	}

	ip, err := b.nextFreeIPLocked()
	if err != nil {
		// Names are kept until another VPN takes them, so a full pool starts again.
		b.clearLocked()
		return netip.Addr{}, err
	}
	b.byHost[host] = ip
	b.byIP[ip] = Entry{
		IP:             ip,
		Hostname:       host,
		OwnerProfileID: ownerProfileID,
		PolicyGen:      policyGen,
		ResolvedIPs:    resolvedCopy,
	}
	return ip, nil
}

// Lookup returns a copy of the Entry bound to ip, if any.
func (b *AddressBook) Lookup(ip netip.Addr) (Entry, bool) {
	ip = ip.Unmap()
	b.mu.RLock()
	entry, ok := b.byIP[ip]
	b.mu.RUnlock()
	if !ok {
		return Entry{}, false
	}
	entry.ResolvedIPs = cloneTargetIPSlice(entry.ResolvedIPs)
	return entry, true
}

// Rebind moves ip's mapping to its owner's current policy generation. The addresses the
// owner's DNS gave under the old policy are dropped, so the name is looked up again.
func (b *AddressBook) Rebind(ip netip.Addr, ownerProfileID string, policyGen uint64) {
	ip = ip.Unmap()
	b.mu.Lock()
	defer b.mu.Unlock()
	entry, ok := b.byIP[ip]
	if !ok || entry.OwnerProfileID != ownerProfileID || entry.PolicyGen == policyGen {
		return
	}
	entry.PolicyGen = policyGen
	entry.ResolvedIPs = nil
	b.byIP[ip] = entry
}

// Delete removes the mapping for ip if present and places ip in cooldown.
func (b *AddressBook) Delete(ip netip.Addr) {
	ip = ip.Unmap()
	b.mu.Lock()
	if entry, ok := b.byIP[ip]; ok {
		delete(b.byIP, ip)
		if cur, found := b.byHost[entry.Hostname]; found && cur == ip {
			delete(b.byHost, entry.Hostname)
		}
		b.released[ip] = b.now().Add(b.cooldown)
	}
	b.mu.Unlock()
}

// Prune removes every entry for which keep returns false and places removed IPs in cooldown.
func (b *AddressBook) Prune(keep func(Entry) bool) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	expiry := b.now().Add(b.cooldown)
	removed := 0
	for ip, entry := range b.byIP {
		if !keep(entry) {
			delete(b.byIP, ip)
			if cur, found := b.byHost[entry.Hostname]; found && cur == ip {
				delete(b.byHost, entry.Hostname)
			}
			b.released[ip] = expiry
			removed++
		}
	}
	return removed
}

// Clear invalidates all active mappings and places every active IP into cooldown
// without resetting the monotonic allocation cursor.
func (b *AddressBook) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.clearLocked()
}

func (b *AddressBook) clearLocked() {
	expiry := b.now().Add(b.cooldown)
	for ip := range b.byIP {
		b.released[ip] = expiry
	}
	clear(b.byIP)
	clear(b.byHost)
}

// Count returns the number of active synthetic IP mappings.
func (b *AddressBook) Count() int {
	b.mu.RLock()
	n := len(b.byIP)
	b.mu.RUnlock()
	return n
}

func (b *AddressBook) nextFreeIPLocked() (netip.Addr, error) {
	now := b.now()
	total := (maxAllocOctet2 + 1) * (maxAllocOctet3 - minAllocOctet3 + 1)
	for range total {
		b2 := b.nextB2
		b3 := b.nextB3
		b.nextB3++
		if b.nextB3 > maxAllocOctet3 {
			b.nextB3 = minAllocOctet3
			b.nextB2++
			if b.nextB2 > maxAllocOctet2 {
				b.nextB2 = 0
			}
		}
		// Never emit .0, .255, or anything outside slices 0..62.
		if b2 < 0 || b2 > maxAllocOctet2 || b3 < minAllocOctet3 || b3 > maxAllocOctet3 {
			continue
		}
		ip := netip.AddrFrom4([4]byte{198, 19, byte(b2), byte(b3)})
		if controlSlicePrefix.Contains(ip) || !supernetPrefix.Contains(ip) {
			continue
		}
		if _, used := b.byIP[ip]; used {
			continue
		}
		if exp, cooling := b.released[ip]; cooling {
			if now.Before(exp) {
				continue
			}
			delete(b.released, ip)
		}
		return ip, nil
	}
	return netip.Addr{}, ErrAddressPoolExhausted
}

func isSafeTargetIP(a netip.Addr) bool {
	u := a.Unmap()
	if !u.IsValid() {
		return false
	}
	if u.IsUnspecified() || u.IsLoopback() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() || u.IsMulticast() {
		return false
	}
	if u.Is4() {
		return !rfc2544Prefix.Contains(u) && u != magicDNSIP
	}
	if u.Is6() {
		return !tailscaleIPv6Prefix.Contains(u)
	}
	return false
}

func cloneTargetIPSlice(in []netip.Addr) []netip.Addr {
	if len(in) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(in))
	for _, a := range in {
		u := a.Unmap()
		if isSafeTargetIP(u) {
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
