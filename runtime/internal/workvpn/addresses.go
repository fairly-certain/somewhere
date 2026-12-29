package workvpn

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/atomicfile"
)

// AddressFile keeps hostname addresses stable across proxy restarts.
const AddressFile = StateDirectory + "/hostnames.json"

// Eviction policies for AddressBook.
const (
	EvictionLRU  = "lru"
	EvictionNone = "none"
)

const (
	defaultHighWaterPercent = 90
	defaultEvictionMinAge   = 15 * time.Minute
	hardEvictionMinAge      = 2 * proxyTTL * time.Second
	touchSaveInterval       = time.Minute
)

// AddressPoolStats summarises synthetic address book utilisation and eviction state.
type AddressPoolStats struct {
	Prefix         string     `json:"prefix"`
	Used           int        `json:"used"`
	Capacity       int        `json:"capacity"`
	UtilizationPct int        `json:"utilization_pct"`
	ActiveFlows    int        `json:"active_flows"`
	Evictions      uint64     `json:"evictions"`
	ExhaustedCount uint64     `json:"exhausted_count"`
	LastEviction   *time.Time `json:"last_eviction,omitempty"`
	LastExhausted  *time.Time `json:"last_exhausted,omitempty"`
}

// AddressEntry describes one hostname-to-synthetic-IP mapping in AddressBook.
type AddressEntry struct {
	Name        string    `json:"name"`
	Address     string    `json:"address"`
	LastUsed    time.Time `json:"last_used"`
	ActiveFlows int       `json:"active_flows"`
}

// AddressBook gives each rule name its own address inside the synthetic prefix.
// Separate addresses stop browsers reusing one connection for different hosts, and
// let the proxy recover the hostname for any TCP port from the destination address.
type AddressBook struct {
	mu               sync.Mutex
	prefix           netip.Prefix
	path             string
	byName           map[string]netip.Addr
	byAddr           map[netip.Addr]string
	lastUsed         map[string]time.Time
	active           map[netip.Addr]int
	evictions        uint64
	exhausted        uint64
	lastEviction     *time.Time
	lastExhausted    *time.Time
	lastTouchSave    time.Time
	evictionPolicy   string
	highWaterPercent int
	evictionMinAge   time.Duration
	now              func() time.Time
	onEvict          func(name string, addr netip.Addr)
}

type addressRecord struct {
	Prefix   string               `json:"prefix"`
	Names    map[string]string    `json:"names"`
	LastUsed map[string]time.Time `json:"last_used,omitempty"`
}

// LoadAddressBook reads saved assignments for prefix. An empty path keeps them in memory.
// Assignments saved for a different prefix are discarded.
func LoadAddressBook(path string, prefix netip.Prefix) (*AddressBook, error) {
	if !prefix.Addr().Is4() || prefix.Bits() < 8 || prefix.Bits() > 30 {
		return nil, errors.New("synthetic prefix must be an IPv4 range between /8 and /30")
	}
	b := &AddressBook{
		prefix:           prefix.Masked(),
		path:             path,
		byName:           map[string]netip.Addr{},
		byAddr:           map[netip.Addr]string{},
		lastUsed:         map[string]time.Time{},
		active:           map[netip.Addr]int{},
		evictionPolicy:   EvictionLRU,
		highWaterPercent: defaultHighWaterPercent,
		evictionMinAge:   defaultEvictionMinAge,
		now:              func() time.Time { return time.Now().UTC() },
	}
	if path == "" {
		return b, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	var record addressRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("invalid saved hostname addresses: %w", err)
	}
	if record.Prefix != b.prefix.String() {
		return b, nil
	}
	loadedAt := b.now()
	for name, value := range record.Names {
		addr, err := netip.ParseAddr(value)
		if err != nil || !b.usable(addr) || b.byAddr[addr] != "" || normalName(name) != name {
			return nil, errors.New("invalid saved hostname address")
		}
		b.byName[name], b.byAddr[addr] = addr, name
		if ts, ok := record.LastUsed[name]; ok && !ts.IsZero() {
			b.lastUsed[name] = ts.UTC()
		} else {
			b.lastUsed[name] = loadedAt
		}
	}
	b.lastTouchSave = loadedAt
	return b, nil
}

// SetClock overrides the clock used for LRU timestamps and eviction age checks.
func (b *AddressBook) SetClock(fn func() time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if fn == nil {
		b.now = func() time.Time { return time.Now().UTC() }
		return
	}
	b.now = fn
}

// SetEviction configures the eviction policy, high-water percentage and soft idle age.
func (b *AddressBook) SetEviction(policy string, highWaterPercent int, minAge time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if policy == EvictionNone {
		b.evictionPolicy = EvictionNone
	} else {
		b.evictionPolicy = EvictionLRU
	}
	if highWaterPercent > 0 && highWaterPercent <= 100 {
		b.highWaterPercent = highWaterPercent
	}
	if minAge >= hardEvictionMinAge {
		b.evictionMinAge = minAge
	}
}

// SetOnEvict registers an optional hook called when an idle address is evicted.
func (b *AddressBook) SetOnEvict(fn func(name string, addr netip.Addr)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.onEvict = fn
}

// usable excludes the network and broadcast addresses of the prefix.
func (b *AddressBook) usable(addr netip.Addr) bool {
	if !b.prefix.Contains(addr) {
		return false
	}
	offset := b.offset(addr)
	return offset != 0 && offset != b.size()-1
}

func (b *AddressBook) size() uint32 { return 1 << (32 - b.prefix.Bits()) }

func (b *AddressBook) offset(addr netip.Addr) uint32 {
	a, base := addr.As4(), b.prefix.Addr().As4()
	return binary.BigEndian.Uint32(a[:]) - binary.BigEndian.Uint32(base[:])
}

func (b *AddressBook) at(offset uint32) netip.Addr {
	base := b.prefix.Addr().As4()
	var a [4]byte
	binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(base[:])+offset)
	return netip.AddrFrom4(a)
}

// Assign returns the name's address, choosing and saving a new one when needed.
// A hash picks the first candidate, so a name usually keeps its address even after
// the saved table is lost. When LRU eviction is enabled and the pool reaches its
// high-water mark or capacity, idle entries older than the DNS TTL safety floor
// are reclaimed without disrupting active TCP connections.
func (b *AddressBook) Assign(name string) (netip.Addr, error) {
	name = normalName(name)
	b.mu.Lock()
	now := b.now()
	if addr, ok := b.byName[name]; ok {
		b.lastUsed[name] = now
		if b.path != "" && now.Sub(b.lastTouchSave) >= touchSaveInterval {
			if b.save() == nil {
				b.lastTouchSave = now
			}
		}
		b.mu.Unlock()
		return addr, nil
	}
	usable := b.size() - 2
	var evictedName string
	var evictedAddr netip.Addr
	var evicted bool
	if b.evictionPolicy != EvictionNone {
		switch {
		case int64(len(b.byName)) >= int64(usable):
			evictedName, evictedAddr, evicted = b.evictOldestLocked(now, b.evictionMinAge)
			if !evicted && b.evictionMinAge > hardEvictionMinAge {
				evictedName, evictedAddr, evicted = b.evictOldestLocked(now, hardEvictionMinAge)
			}
		case usable >= 10 && int64(len(b.byName))*100 >= int64(usable)*int64(b.highWaterPercent):
			evictedName, evictedAddr, evicted = b.evictOldestLocked(now, b.evictionMinAge)
		}
	}
	if int64(len(b.byName)) >= int64(usable) {
		b.exhausted++
		t := now
		b.lastExhausted = &t
		b.mu.Unlock()
		return netip.Addr{}, errors.New("synthetic prefix has no free addresses")
	}
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(name))
	for step := uint32(0); step < usable; step++ {
		addr := b.at(1 + (hash.Sum32()+step)%usable)
		if b.byAddr[addr] != "" {
			continue
		}
		b.byName[name], b.byAddr[addr], b.lastUsed[name] = addr, name, now
		if err := b.save(); err != nil {
			delete(b.byName, name)
			delete(b.byAddr, addr)
			delete(b.lastUsed, name)
			b.mu.Unlock()
			return netip.Addr{}, err
		}
		b.lastTouchSave = now
		cb := b.onEvict
		b.mu.Unlock()
		if evicted && cb != nil {
			cb(evictedName, evictedAddr)
		}
		return addr, nil
	}
	b.exhausted++
	t := now
	b.lastExhausted = &t
	b.mu.Unlock()
	return netip.Addr{}, errors.New("synthetic prefix has no free addresses")
}

// evictOldestLocked removes the least-recently-used idle entry older than minAge.
func (b *AddressBook) evictOldestLocked(now time.Time, minAge time.Duration) (string, netip.Addr, bool) {
	var oldestName string
	var oldestAddr netip.Addr
	var oldestTime time.Time
	found := false
	for name, addr := range b.byName {
		if b.active[addr] > 0 {
			continue
		}
		ts := b.lastUsed[name]
		if now.Sub(ts) < minAge {
			continue
		}
		if !found || ts.Before(oldestTime) || (ts.Equal(oldestTime) && name < oldestName) {
			oldestName, oldestAddr, oldestTime = name, addr, ts
			found = true
		}
	}
	if !found {
		return "", netip.Addr{}, false
	}
	delete(b.byName, oldestName)
	delete(b.byAddr, oldestAddr)
	delete(b.lastUsed, oldestName)
	b.evictions++
	t := now
	b.lastEviction = &t
	return oldestName, oldestAddr, true
}

// Name returns the hostname assigned to addr and refreshes its last-used timestamp.
func (b *AddressBook) Name(addr netip.Addr) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := addr.Unmap()
	name, ok := b.byAddr[a]
	if ok {
		b.lastUsed[name] = b.now()
	}
	return name, ok
}

// Acquire returns the hostname assigned to addr and pins the entry as having an active
// flow so LRU eviction and pruning will not reclaim it until Release is called.
func (b *AddressBook) Acquire(addr netip.Addr) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := addr.Unmap()
	name, ok := b.byAddr[a]
	if !ok {
		return "", false
	}
	b.active[a]++
	b.lastUsed[name] = b.now()
	return name, true
}

// Release unpins one active flow acquired with Acquire.
func (b *AddressBook) Release(addr netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := addr.Unmap()
	if n := b.active[a]; n <= 1 {
		delete(b.active, a)
	} else {
		b.active[a] = n - 1
	}
}

// Stats returns a snapshot of the pool's utilisation, active flows and eviction counters.
func (b *AddressBook) Stats() AddressPoolStats {
	b.mu.Lock()
	defer b.mu.Unlock()
	capacity := int(b.size() - 2)
	used := len(b.byName)
	pct := 0
	if capacity > 0 {
		pct = (used * 100) / capacity
	}
	flows := 0
	for _, n := range b.active {
		flows += n
	}
	var lastEvict, lastExhaust *time.Time
	if b.lastEviction != nil {
		t := *b.lastEviction
		lastEvict = &t
	}
	if b.lastExhausted != nil {
		t := *b.lastExhausted
		lastExhaust = &t
	}
	return AddressPoolStats{
		Prefix:         b.prefix.String(),
		Used:           used,
		Capacity:       capacity,
		UtilizationPct: pct,
		ActiveFlows:    flows,
		Evictions:      b.evictions,
		ExhaustedCount: b.exhausted,
		LastEviction:   lastEvict,
		LastExhausted:  lastExhaust,
	}
}

// List returns all assigned entries sorted by most-recently-used first.
func (b *AddressBook) List() []AddressEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	entries := make([]AddressEntry, 0, len(b.byName))
	for name, addr := range b.byName {
		entries = append(entries, AddressEntry{
			Name:        name,
			Address:     addr.String(),
			LastUsed:    b.lastUsed[name],
			ActiveFlows: b.active[addr],
		})
	}
	slices.SortFunc(entries, func(a, b AddressEntry) int {
		if !a.LastUsed.Equal(b.LastUsed) {
			if a.LastUsed.After(b.LastUsed) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return entries
}

// Prune removes idle entries matching pattern (empty matches all) that have been idle
// for at least olderThan. Entries with active flows are never removed.
func (b *AddressBook) Prune(olderThan time.Duration, pattern string) (int, error) {
	if pattern != "" {
		if _, err := filepath.Match(pattern, "probe"); err != nil {
			return 0, fmt.Errorf("invalid match pattern: %w", err)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	var targets []string
	for name, addr := range b.byName {
		if b.active[addr] > 0 {
			continue
		}
		if olderThan > 0 && now.Sub(b.lastUsed[name]) < olderThan {
			continue
		}
		if pattern != "" {
			matched, err := filepath.Match(pattern, name)
			if err != nil || !matched {
				continue
			}
		}
		targets = append(targets, name)
	}
	if len(targets) == 0 {
		return 0, nil
	}
	type backup struct {
		addr netip.Addr
		ts   time.Time
	}
	saved := make(map[string]backup, len(targets))
	for _, name := range targets {
		addr := b.byName[name]
		saved[name] = backup{addr: addr, ts: b.lastUsed[name]}
		delete(b.byName, name)
		delete(b.byAddr, addr)
		delete(b.lastUsed, name)
	}
	if err := b.save(); err != nil {
		for name, prev := range saved {
			b.byName[name] = prev.addr
			b.byAddr[prev.addr] = name
			b.lastUsed[name] = prev.ts
		}
		return 0, err
	}
	b.lastTouchSave = now
	return len(targets), nil
}

func (b *AddressBook) save() error {
	if b.path == "" {
		return nil
	}
	record := addressRecord{
		Prefix:   b.prefix.String(),
		Names:    make(map[string]string, len(b.byName)),
		LastUsed: make(map[string]time.Time, len(b.byName)),
	}
	for name, addr := range b.byName {
		record.Names[name] = addr.String()
		if ts, ok := b.lastUsed[name]; ok && !ts.IsZero() {
			record.LastUsed[name] = ts.UTC()
		}
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return atomicfile.Write(b.path, data, 0o600, 0o700)
}
