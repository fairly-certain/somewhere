package kernel

import (
	"fmt"
	"strconv"
	"strings"
)

// Cursor is one log position: (authority, epoch, seq). Its string form is opaque to
// clients, which store and return it; only the kernel parses it. The form is
// daemon:epoch:seq (fixtures decision 3).
type Cursor struct {
	Authority string
	Epoch     int64
	Seq       int64
}

func (c Cursor) String() string {
	return c.Authority + ":" + strconv.FormatInt(c.Epoch, 10) + ":" + strconv.FormatInt(c.Seq, 10)
}

// ParseCursor reads the daemon:epoch:seq form.
func ParseCursor(s string) (Cursor, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return Cursor{}, fmt.Errorf("cursor %q: not a Forge cursor", s)
	}
	if _, err := ParseID(PrefixDaemon, parts[0]); err != nil {
		return Cursor{}, fmt.Errorf("cursor %q: %w", s, err)
	}
	epoch, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || epoch < 0 {
		return Cursor{}, fmt.Errorf("cursor %q: bad epoch", s)
	}
	seq, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || seq < 0 {
		return Cursor{}, fmt.Errorf("cursor %q: bad sequence", s)
	}
	return Cursor{Authority: parts[0], Epoch: epoch, Seq: seq}, nil
}
