package kernel

import (
	"bytes"
	"fmt"
	"strings"
	"time"
)

// Prefix names what an identifier identifies.
type Prefix string

// The kernel's ID prefixes.
const (
	PrefixDaemon Prefix = "dmn"
)

// crockford is Crockford's base 32 alphabet, as ULIDs use it.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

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
