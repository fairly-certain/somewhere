package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// Prefix names what an identifier identifies (fixtures decision 1). Resource, workspace
// and provider-native IDs are provider-shaped strings, not kernel IDs.
type Prefix string

// The kernel's ID prefixes.
const (
	PrefixDaemon Prefix = "dmn"
)

// crockford is Crockford's base 32 alphabet, as ULIDs use it.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// maxULIDTime is the largest millisecond a 48-bit ULID timestamp holds.
const maxULIDTime = 1<<48 - 1

// IDs generates prefixed ULIDs from an injectable clock and random source. IDs from one
// generator are strictly increasing: within a millisecond the random part increments.
// It is safe for concurrent use.
type IDs struct {
	mu      sync.Mutex
	clock   func() time.Time
	random  io.Reader
	last    uint64
	entropy [10]byte
}

// NewIDs returns a generator reading time from clock and entropy from random.
func NewIDs(clock func() time.Time, random io.Reader) *IDs {
	return &IDs{clock: clock, random: random}
}

// New returns a fresh ID with the given prefix, such as op_01JBQ8M7A4C6E8G0J274N6Q8S0.
func (g *IDs) New(prefix Prefix) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ms := g.clock().UnixMilli()
	if ms < 0 || ms > maxULIDTime {
		return "", fmt.Errorf("id: time %d ms is outside the ULID range", ms)
	}
	now := uint64(ms)
	if now > g.last {
		if _, err := io.ReadFull(g.random, g.entropy[:]); err != nil {
			return "", fmt.Errorf("id: entropy: %w", err)
		}
		g.last = now
	} else if !increment(g.entropy[:]) {
		// The clock stood still or went back: keep the last millisecond and count up.
		return "", errors.New("id: random part overflowed within one millisecond")
	}
	var raw [16]byte
	binary.BigEndian.PutUint64(raw[:8], g.last<<16)
	copy(raw[6:], g.entropy[:])
	return string(prefix) + "_" + encodeULID(raw), nil
}

func increment(b []byte) bool {
	for i := len(b) - 1; i >= 0; i-- {
		b[i]++
		if b[i] != 0 {
			return true
		}
	}
	return false
}

func encodeULID(raw [16]byte) string {
	var out [26]byte
	// 128 bits as 26 five-bit groups, the first holding the top 3 bits.
	var bits uint
	var acc uint32
	pos := 25
	for i := 15; i >= 0; i-- {
		acc |= uint32(raw[i]) << bits
		bits += 8
		for bits >= 5 {
			out[pos] = crockford[acc&31]
			pos--
			acc >>= 5
			bits -= 5
		}
	}
	out[0] = crockford[acc&31]
	return string(out[:])
}

// ParseID checks that id is a kernel ID with the given prefix, as the contract's
// pattern ^<prefix>_[0-9A-HJKMNP-TV-Z]{26}$ requires and within the 128-bit ULID range,
// and returns its timestamp.
func ParseID(prefix Prefix, id string) (time.Time, error) {
	body, ok := strings.CutPrefix(id, string(prefix)+"_")
	if !ok {
		return time.Time{}, fmt.Errorf("id %q: want prefix %s_", id, prefix)
	}
	if len(body) != 26 {
		return time.Time{}, fmt.Errorf("id %q: want 26 characters after the prefix", id)
	}
	var ms uint64
	for i := range 26 {
		value := bytes.IndexByte([]byte(crockford), body[i])
		if value < 0 {
			return time.Time{}, fmt.Errorf("id %q: %q is not Crockford base 32", id, body[i])
		}
		if i == 0 && value > 7 {
			return time.Time{}, fmt.Errorf("id %q: larger than 128 bits", id)
		}
		if i < 10 {
			ms = ms<<5 | uint64(value)
		}
	}
	return time.UnixMilli(int64(ms)).UTC(), nil
}
